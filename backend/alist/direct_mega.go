package alist

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

type megaChunk struct {
	index  int
	offset int64
	size   int64
}

func buildMegaChunks(fileSize int64) []megaChunk {
	if fileSize <= 0 {
		return nil
	}
	var chunks []megaChunk
	var offset int64
	var pp int64
	idx := 0
	for offset < fileSize {
		if idx < 8 {
			pp += 128 * 1024
		} else {
			pp = 1024 * 1024
		}
		size := pp
		if offset+size > fileSize {
			size = fileSize - offset
		}
		chunks = append(chunks, megaChunk{
			index:  idx,
			offset: offset,
			size:   size,
		})
		offset += size
		idx++
	}
	return chunks
}

func encryptMegaChunkCTR(block cipher.Block, nonce [8]byte, fileOffset int64, dst, src []byte) {
	var iv [16]byte
	copy(iv[:8], nonce[:])
	binary.BigEndian.PutUint64(iv[8:], uint64(fileOffset/16))
	stream := cipher.NewCTR(block, iv[:])
	stream.XORKeyStream(dst, src)
}

func computeMegaChunkMAC(block cipher.Block, nonce [8]byte, plain []byte) [16]byte {
	var iv [16]byte
	copy(iv[:8], nonce[:])
	copy(iv[8:], nonce[:])

	cbc := cipher.NewCBCEncrypter(block, iv[:])
	paddedLen := ((len(plain) + 15) / 16) * 16
	if paddedLen == 0 {
		paddedLen = 16
	}
	// Process full 16B blocks without extra allocation when possible, and pad final partial block.
	var mac [16]byte
	full := (len(plain) / 16) * 16
	if full > 0 {
		tmp := make([]byte, full)
		cbc.CryptBlocks(tmp, plain[:full])
		copy(mac[:], tmp[full-16:])
	}
	if rem := len(plain) - full; rem > 0 {
		var last [16]byte
		copy(last[:], plain[full:])
		cbc.CryptBlocks(last[:], last[:])
		copy(mac[:], last[:])
	}
	return mac
}

func condenseAndPackMegaKey(block cipher.Block, key16 [16]byte, nonce [8]byte, chunkMACs [][16]byte) string {
	var zeroIV [16]byte
	cbc := cipher.NewCBCEncrypter(block, zeroIV[:])
	var condensed [16]byte
	for i := range chunkMACs {
		cbc.CryptBlocks(condensed[:], chunkMACs[i][:])
	}
	var metaMAC [8]byte
	for i := 0; i < 4; i++ {
		metaMAC[i] = condensed[i] ^ condensed[i+4]
		metaMAC[i+4] = condensed[i+8] ^ condensed[i+12]
	}

	var fileKey [32]byte
	for i := 0; i < 8; i++ {
		fileKey[i] = key16[i] ^ nonce[i]
		fileKey[i+8] = key16[i+8] ^ metaMAC[i]
		fileKey[i+16] = nonce[i]
		fileKey[i+24] = metaMAC[i]
	}
	return base64.RawURLEncoding.EncodeToString(fileKey[:])
}

func (f *Fs) uploadMegaUL(ctx context.Context, src *uploadSource, plan DirectUploadPlan, concurrency int) (*DirectUploadMegaResult, map[string]string, error) {
	if plan.MegaUL == nil || plan.MegaUL.UploadURL == "" {
		return nil, nil, errors.New("missing mega_ul upload_url in plan")
	}
	r, err := src.UploadReader()
	if err != nil {
		return nil, nil, err
	}

	var key16 [16]byte
	var nonce [8]byte
	if _, err := rand.Read(key16[:]); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(key16[:])
	if err != nil {
		return nil, nil, err
	}

	uploadURL := strings.TrimRight(plan.MegaUL.UploadURL, "/")
	md5H := md5.New()
	sha1H := sha1.New()
	sha256H := sha256.New()

	if src.size == 0 {
		ulHandle, err := f.postMegaChunk(ctx, uploadURL+"/0", nil)
		if err != nil {
			return nil, nil, err
		}
		if ulHandle == "" {
			return nil, nil, errors.New("mega_ul returned empty upload handle for 0-byte file")
		}
		fileKeyB64 := condenseAndPackMegaKey(block, key16, nonce, nil)
		hashes := map[string]string{
			"md5":    hex.EncodeToString(md5H.Sum(nil)),
			"sha1":   hex.EncodeToString(sha1H.Sum(nil)),
			"sha256": hex.EncodeToString(sha256H.Sum(nil)),
		}
		return &DirectUploadMegaResult{UlHandle: ulHandle, FileKeyB64: fileKeyB64}, hashes, nil
	}

	chunks := buildMegaChunks(src.size)
	chunkMACs := make([][16]byte, len(chunks))

	if concurrency <= 0 {
		concurrency = 4
	}
	if plan.MegaUL.MaxConcurrency > 0 && concurrency > plan.MegaUL.MaxConcurrency {
		concurrency = plan.MegaUL.MaxConcurrency
	}

	var (
		handleMu sync.Mutex
		ulHandle string
	)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	eg, egCtx := errgroup.WithContext(runCtx)
	eg.SetLimit(concurrency)

	for _, c := range chunks {
		if err := egCtx.Err(); err != nil {
			break
		}
		plain := make([]byte, c.size)
		if _, err := io.ReadFull(r, plain); err != nil {
			cancel()
			_ = eg.Wait()
			return nil, nil, fmt.Errorf("read mega chunk %d (offset=%d size=%d): %w", c.index, c.offset, c.size, err)
		}
		_, _ = md5H.Write(plain)
		_, _ = sha1H.Write(plain)
		_, _ = sha256H.Write(plain)

		chunk := c
		eg.Go(func() error {
			chunkMACs[chunk.index] = computeMegaChunkMAC(block, nonce, plain)
			enc := make([]byte, len(plain))
			encryptMegaChunkCTR(block, nonce, chunk.offset, enc, plain)

			chunkURL := fmt.Sprintf("%s/%d", uploadURL, chunk.offset)
			var body string
			var postErr error
			for attempt := 0; attempt < 4; attempt++ {
				if egCtx.Err() != nil {
					return egCtx.Err()
				}
				body, postErr = f.postMegaChunk(egCtx, chunkURL, enc)
				if postErr == nil {
					break
				}
				if attempt < 3 {
					t := time.NewTimer(time.Duration(250<<attempt) * time.Millisecond)
					select {
					case <-t.C:
					case <-egCtx.Done():
						t.Stop()
						return egCtx.Err()
					}
				}
			}
			if postErr != nil {
				return postErr
			}
			if body != "" {
				handleMu.Lock()
				ulHandle = body
				handleMu.Unlock()
			}
			return nil
		})
	}

	if err := eg.Wait(); err != nil {
		return nil, nil, err
	}
	if ulHandle == "" {
		return nil, nil, errors.New("mega_ul did not receive completion upload handle")
	}

	fileKeyB64 := condenseAndPackMegaKey(block, key16, nonce, chunkMACs)
	hashes := map[string]string{
		"md5":    hex.EncodeToString(md5H.Sum(nil)),
		"sha1":   hex.EncodeToString(sha1H.Sum(nil)),
		"sha256": hex.EncodeToString(sha256H.Sum(nil)),
	}
	return &DirectUploadMegaResult{
		UlHandle:   ulHandle,
		FileKeyB64: fileKeyB64,
	}, hashes, nil
}

func (f *Fs) postMegaChunk(ctx context.Context, chunkURL string, payload []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, chunkURL, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.ContentLength = int64(len(payload))
	resp, err := f.directClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("mega chunk POST %s status=%d body=%s", chunkURL, resp.StatusCode, string(bodyBytes))
	}
	body := strings.TrimSpace(string(bodyBytes))
	// Only negative decimal integers are MEGA /ul/ error codes; valid 27-byte base64url completion handles can start with '-'.
	if isMegaUploadErrorCode(body) {
		return "", fmt.Errorf("mega chunk POST %s error=%s", chunkURL, body)
	}
	return body, nil
}

func isMegaUploadErrorCode(body string) bool {
	if !strings.HasPrefix(body, "-") {
		return false
	}
	code, err := strconv.Atoi(body)
	return err == nil && code < 0
}
