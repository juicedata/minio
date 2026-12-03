// Copyright 2026 Juicedata, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"bufio"
	"encoding/base64"
	"errors"
	"hash"
	"hash/crc64"
	"io"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"

	xhttp "github.com/minio/minio/cmd/http"
)

const (
	streamingUnsignedTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	amzTrailer               = "X-Amz-Trailer"
	amzChecksumCRC64NVME     = "X-Amz-Checksum-Crc64nvme"
)

var (
	crc64NVMETable               = crc64.MakeTable(0x9a6c9329ac4bc9b5) // Reflected CRC-64/NVME polynomial.
	errInvalidUnsignedTrailer    = errors.New("invalid aws-chunked body or trailer")
	errCRC64NVMEChecksumMismatch = errors.New("CRC64NVME checksum mismatch")
)

func decodedUnsignedTrailerSize(req *http.Request, auth authType) (int64, APIErrorCode) {
	// Both the permission check and signature verification use header-based SigV4.
	if auth != authTypeSigned || isRequestPresignedSignatureV4(req) {
		return 0, ErrAccessDenied
	}
	if !strings.EqualFold(req.Header.Get(amzTrailer), amzChecksumCRC64NVME) {
		return 0, ErrInvalidRequest
	}
	value := req.Header.Get(xhttp.AmzDecodedContentLength)
	if value == "" {
		return 0, ErrMissingContentLength
	}
	size, err := strconv.ParseInt(value, 10, 64)
	if err != nil || size < 0 {
		return 0, ErrInvalidRequest
	}
	return size, ErrNone
}

// unsignedChunkedReader decodes the body and publishes the declared trailer at EOF.
type unsignedChunkedReader struct {
	chunks      io.Reader
	body        *bufio.Reader
	trailer     http.Header
	trailerName string
	err         error
}

func (r *unsignedChunkedReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	n, err := r.chunks.Read(p)
	switch err {
	case nil:
		return n, nil
	case io.EOF:
		r.err = r.readTrailer()
		if r.err == nil {
			r.err = io.EOF
		}
	default:
		r.err = unsignedChunkedReadError(err)
	}
	return n, r.err
}

func (r *unsignedChunkedReader) readTrailer() error {
	// The standard chunked reader leaves trailer bytes in the shared buffer.
	line, err := r.body.ReadSlice('\n')
	if err != nil {
		return unsignedChunkedReadError(err)
	}
	field := string(line[:len(line)-1])
	if strings.HasSuffix(field, "\r") {
		field = strings.TrimSuffix(field, "\r")
	} else if err := readCRLF(r.body); err != nil {
		// S3 also accepts LF after the value, followed by two CRLFs.
		return unsignedChunkedReadError(err)
	}

	name, value, ok := strings.Cut(field, ":")
	if !ok || !strings.EqualFold(name, r.trailerName) {
		return errInvalidUnsignedTrailer
	}
	if err := readCRLF(r.body); err != nil {
		return unsignedChunkedReadError(err)
	}

	_, err = r.body.Peek(1)
	switch err {
	case io.EOF:
		r.trailer.Set(r.trailerName, strings.TrimSpace(value))
		return nil
	case nil:
		return errInvalidUnsignedTrailer
	default:
		return unsignedChunkedReadError(err)
	}
}

func unsignedChunkedReadError(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return IncompleteBody{}
	}
	return errInvalidUnsignedTrailer
}

type crc64TrailerReader struct {
	source    io.Reader
	trailer   http.Header
	sum       hash.Hash64
	remaining int64
	err       error
}

func newUnsignedTrailerReader(req *http.Request, size int64) (io.Reader, error) {
	body := bufio.NewReader(req.Body)
	req.Trailer = make(http.Header, 1)
	decoded := &unsignedChunkedReader{
		chunks:      httputil.NewChunkedReader(body),
		body:        body,
		trailer:     req.Trailer,
		trailerName: amzChecksumCRC64NVME,
	}
	verified := &crc64TrailerReader{
		source:    decoded,
		trailer:   req.Trailer,
		sum:       crc64.New(crc64NVMETable),
		remaining: size,
	}
	if size == 0 {
		// Storage can skip reading empty uploads.
		if err := verified.verifyTrailer(); err != nil {
			return nil, err
		}
	}
	return verified, nil
}

func (r *crc64TrailerReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.source.Read(p)
	if err == io.EOF && int64(n) < r.remaining {
		err = IncompleteBody{}
	}
	if err != nil && err != io.EOF {
		r.err = err
		return 0, err
	}

	r.sum.Write(p[:n])
	r.remaining -= int64(n)
	// The size-limited storage path can stop at the last byte, so complete
	// validation before returning that byte to the caller.
	if r.remaining == 0 {
		if r.err = r.verifyTrailer(); r.err != nil {
			return 0, r.err
		}
	}
	return n, nil
}

func (r *crc64TrailerReader) verifyTrailer() error {
	var extra [1]byte
	if n, err := io.ReadFull(r.source, extra[:]); n != 0 {
		return errInvalidUnsignedTrailer
	} else if err != io.EOF {
		return err
	}
	if r.trailer.Get(amzChecksumCRC64NVME) != base64.StdEncoding.EncodeToString(r.sum.Sum(nil)) {
		return errCRC64NVMEChecksumMismatch
	}
	return nil
}
