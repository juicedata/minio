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
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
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
	amzChecksumCRC32         = "X-Amz-Checksum-Crc32"
	amzChecksumCRC32C        = "X-Amz-Checksum-Crc32c"
	amzChecksumCRC64NVME     = "X-Amz-Checksum-Crc64nvme"
	amzChecksumSHA1          = "X-Amz-Checksum-Sha1"
	amzChecksumSHA256        = "X-Amz-Checksum-Sha256"
)

var (
	crc32CastagnoliTable      = crc32.MakeTable(crc32.Castagnoli)
	crc64NVMETable            = crc64.MakeTable(0x9a6c9329ac4bc9b5) // Reflected CRC-64/NVME polynomial.
	errInvalidUnsignedTrailer = errors.New("invalid aws-chunked body or trailer")
)

// trailerChecksum is one flexible-checksum algorithm an SDK may declare in X-Amz-Trailer.
type trailerChecksum struct {
	name    string // Algorithm name as S3 spells it in error messages.
	newHash func() hash.Hash
}

// trailerChecksums is keyed by the canonical trailer header name. The digest is
// sent base64-encoded; hash/crc32 and hash/crc64 sum in big-endian order as S3 expects.
var trailerChecksums = map[string]trailerChecksum{
	amzChecksumCRC32:     {"CRC32", func() hash.Hash { return crc32.NewIEEE() }},
	amzChecksumCRC32C:    {"CRC32C", func() hash.Hash { return crc32.New(crc32CastagnoliTable) }},
	amzChecksumCRC64NVME: {"CRC64NVME", func() hash.Hash { return crc64.New(crc64NVMETable) }},
	amzChecksumSHA1:      {"SHA1", sha1.New},
	amzChecksumSHA256:    {"SHA256", sha256.New},
}

// trailerChecksumMismatch reports a trailer value that does not match the payload.
type trailerChecksumMismatch struct {
	algorithm string
}

func (e trailerChecksumMismatch) Error() string {
	return fmt.Sprintf("%s checksum mismatch", e.algorithm)
}

// unsignedTrailerName returns the canonical name of the checksum trailer the
// request declares, or "" when it declares none or one we cannot verify.
func unsignedTrailerName(req *http.Request) string {
	name := http.CanonicalHeaderKey(strings.TrimSpace(req.Header.Get(amzTrailer)))
	if _, ok := trailerChecksums[name]; !ok {
		return ""
	}
	return name
}

// setUnsignedTrailerChecksum echoes the verified trailer checksum in the response.
func setUnsignedTrailerChecksum(w http.ResponseWriter, req *http.Request) {
	if name := unsignedTrailerName(req); name != "" {
		w.Header().Set(name, req.Trailer.Get(name))
	}
}

func decodedUnsignedTrailerSize(req *http.Request, auth authType) (int64, APIErrorCode) {
	// Both the permission check and signature verification use header-based SigV4.
	if auth != authTypeSigned || isRequestPresignedSignatureV4(req) {
		return 0, ErrAccessDenied
	}
	if unsignedTrailerName(req) == "" {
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

type checksumTrailerReader struct {
	source    io.Reader
	trailer   http.Header
	name      string
	algorithm string
	sum       hash.Hash
	remaining int64
	err       error
}

func newUnsignedTrailerReader(req *http.Request, size int64) (io.Reader, error) {
	name := unsignedTrailerName(req)
	checksum, ok := trailerChecksums[name]
	if !ok {
		return nil, errInvalidUnsignedTrailer
	}
	body := bufio.NewReader(req.Body)
	req.Trailer = make(http.Header, 1)
	decoded := &unsignedChunkedReader{
		chunks:      httputil.NewChunkedReader(body),
		body:        body,
		trailer:     req.Trailer,
		trailerName: name,
	}
	verified := &checksumTrailerReader{
		source:    decoded,
		trailer:   req.Trailer,
		name:      name,
		algorithm: checksum.name,
		sum:       checksum.newHash(),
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

func (r *checksumTrailerReader) Read(p []byte) (int, error) {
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

func (r *checksumTrailerReader) verifyTrailer() error {
	var extra [1]byte
	if n, err := io.ReadFull(r.source, extra[:]); n != 0 {
		return errInvalidUnsignedTrailer
	} else if err != io.EOF {
		return err
	}
	if r.trailer.Get(r.name) != base64.StdEncoding.EncodeToString(r.sum.Sum(nil)) {
		return trailerChecksumMismatch{algorithm: r.algorithm}
	}
	return nil
}
