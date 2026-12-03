/*
 * MinIO Cloud Storage, (C) 2026 MinIO, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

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
	// Reflected CRC-64/NVME polynomial, as required by hash/crc64.
	crc64NVMETable               = crc64.MakeTable(0x9a6c9329ac4bc9b5)
	errInvalidUnsignedTrailer    = errors.New("invalid aws-chunked body or CRC64NVME trailer")
	errCRC64NVMEChecksumMismatch = errors.New("CRC64NVME checksum mismatch")
)

func unsignedTrailerDecodedSize(r *http.Request, atype authType) (int64, APIErrorCode) {
	// The permission and signature checks must use the same header-based credentials.
	if atype != authTypeSigned || isRequestPresignedSignatureV4(r) {
		return 0, ErrAccessDenied
	}
	if !strings.EqualFold(r.Header.Get(amzTrailer), amzChecksumCRC64NVME) {
		return 0, ErrInvalidRequest
	}
	length := r.Header.Get(xhttp.AmzDecodedContentLength)
	if length == "" {
		return 0, ErrMissingContentLength
	}
	size, err := strconv.ParseInt(length, 10, 64)
	if err != nil || size < 0 {
		return 0, ErrInvalidRequest
	}
	return size, ErrNone
}

type unsignedChecksumTrailerReader struct {
	body          *bufio.Reader
	decoded       io.Reader
	remaining     int64
	checksum      hash.Hash64
	checksumValue string
	err           error
}

func newUnsignedChecksumTrailerReader(body io.Reader, size int64) (*unsignedChecksumTrailerReader, error) {
	buffered := bufio.NewReader(body)
	r := &unsignedChecksumTrailerReader{
		body:      buffered,
		decoded:   httputil.NewChunkedReader(buffered),
		remaining: size,
		checksum:  crc64.New(crc64NVMETable),
	}
	if size == 0 {
		// Size-limited readers and directory marker uploads may never read an empty object.
		if err := r.verifyTrailer(); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *unsignedChecksumTrailerReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := io.ReadFull(r.decoded, p)
	if err != nil {
		r.err = unsignedTrailerBodyError(err)
		return 0, r.err
	}
	r.checksum.Write(p[:n])
	r.remaining -= int64(n)
	if r.remaining == 0 {
		// Verify before returning the last bytes. The caller can stop reading
		// once it has the declared size and io.ReadFull can discard a final error.
		if r.err = r.verifyTrailer(); r.err != nil {
			return 0, r.err
		}
	}
	return n, nil
}

func (r *unsignedChecksumTrailerReader) verifyTrailer() error {
	var extra [1]byte
	n, err := io.ReadFull(r.decoded, extra[:])
	if n != 0 {
		return errInvalidUnsignedTrailer
	}
	if err != io.EOF {
		return unsignedTrailerBodyError(err)
	}
	// The chunked decoder stops at the zero chunk, leaving the trailer buffered.
	line, err := r.body.ReadSlice('\n')
	if err != nil {
		return unsignedTrailerBodyError(err)
	}
	trailer := string(line[:len(line)-1])
	if strings.HasSuffix(trailer, "\r") {
		trailer = strings.TrimSuffix(trailer, "\r")
	} else if err := readCRLF(r.body); err != nil {
		// S3 also allows the checksum line to end with LF followed by two CRLFs.
		return unsignedTrailerBodyError(err)
	}
	name, value, ok := strings.Cut(trailer, ":")
	if !ok || !strings.EqualFold(name, amzChecksumCRC64NVME) {
		return errInvalidUnsignedTrailer
	}
	if err := readCRLF(r.body); err != nil {
		return unsignedTrailerBodyError(err)
	}
	if _, err := r.body.Peek(1); err != io.EOF {
		if err != nil {
			return unsignedTrailerBodyError(err)
		}
		return errInvalidUnsignedTrailer
	}

	calculated := base64.StdEncoding.EncodeToString(r.checksum.Sum(nil))
	if strings.TrimSpace(value) != calculated {
		return errCRC64NVMEChecksumMismatch
	}
	r.checksumValue = calculated
	return nil
}

func unsignedTrailerBodyError(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return IncompleteBody{}
	}
	return errInvalidUnsignedTrailer
}
