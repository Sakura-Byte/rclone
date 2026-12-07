package alist

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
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

const megaMaxChunkSize = 1024 * 1024

var megaChunkBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, megaMaxChunkSize)
		return &b
	},
}

func getMegaChunkBuf(size int64) (*[]byte, []byte) {
	if size <= megaMaxChunkSize {
		p := megaChunkBufPool.Get().(*[]byte)
		return p, (*p)[:size]
	}
	b := make([]byte, size)
	return nil, b
}

func putMegaChunkBuf(p *[]byte) {
	if p != nil && cap(*p) == megaMaxChunkSize {
		megaChunkBufPool.Put(p)
	}
}

var aesSbox = [256]byte{
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
}

func expandAES128RoundKeys(key [16]byte) [176]byte {
	var rk [176]byte
	copy(rk[:16], key[:])
	rcon := [10]byte{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36}
	for r := 0; r < 10; r++ {
		prev := r * 16
		cur := prev + 16
		rk[cur+0] = rk[prev+0] ^ aesSbox[rk[prev+13]] ^ rcon[r]
		rk[cur+1] = rk[prev+1] ^ aesSbox[rk[prev+14]]
		rk[cur+2] = rk[prev+2] ^ aesSbox[rk[prev+15]]
		rk[cur+3] = rk[prev+3] ^ aesSbox[rk[prev+12]]
		for i := 4; i < 16; i++ {
			rk[cur+i] = rk[prev+i] ^ rk[cur+i-4]
		}
	}
	return rk
}

func megaChunkMACBlocksGeneric(block cipher.Block, mac [16]byte, fullPlain []byte) [16]byte {
	for off := 0; off < len(fullPlain); off += 16 {
		p := fullPlain[off : off+16]
		lo := binary.LittleEndian.Uint64(mac[0:8]) ^ binary.LittleEndian.Uint64(p[0:8])
		hi := binary.LittleEndian.Uint64(mac[8:16]) ^ binary.LittleEndian.Uint64(p[8:16])
		binary.LittleEndian.PutUint64(mac[0:8], lo)
		binary.LittleEndian.PutUint64(mac[8:16], hi)
		block.Encrypt(mac[:], mac[:])
	}
	return mac
}

func computeMegaChunkMAC(block cipher.Block, nonce [8]byte, plain []byte) [16]byte {
	return computeMegaChunkMACWithRK(block, nil, nonce, plain)
}

func computeMegaChunkMACWithRK(block cipher.Block, rk *[176]byte, nonce [8]byte, plain []byte) [16]byte {
	var mac [16]byte
	if len(plain) == 0 {
		return mac
	}
	copy(mac[:8], nonce[:])
	copy(mac[8:], nonce[:])

	full := (len(plain) / 16) * 16
	if full > 0 {
		mac = megaChunkMACBlocks(block, rk, mac, plain[:full])
	}
	if rem := len(plain) - full; rem > 0 {
		var last [16]byte
		copy(last[:], plain[full:])
		mac = megaChunkMACBlocks(block, rk, mac, last[:])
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

func (f *Fs) uploadMegaUL(ctx context.Context, src *uploadSource, plan DirectUploadPlan, concurrency int, knownHashes map[string]string) (*DirectUploadMegaResult, map[string]string, error) {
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
	rk := expandAES128RoundKeys(key16)

	uploadURL := strings.TrimRight(plan.MegaUL.UploadURL, "/")
	hc := newUploadHashCollector(plan.CompleteHashes, knownHashes)

	if src.size == 0 {
		ulHandle, err := f.postMegaChunk(ctx, uploadURL+"/0", nil)
		if err != nil {
			return nil, nil, err
		}
		if ulHandle == "" {
			return nil, nil, errors.New("mega_ul returned empty upload handle for 0-byte file")
		}
		fileKeyB64 := condenseAndPackMegaKey(block, key16, nonce, nil)
		return &DirectUploadMegaResult{UlHandle: ulHandle, FileKeyB64: fileKeyB64}, hc.Sums(), nil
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
		bufPtr, plain := getMegaChunkBuf(c.size)
		if _, err := io.ReadFull(r, plain); err != nil {
			putMegaChunkBuf(bufPtr)
			cancel()
			_ = eg.Wait()
			return nil, nil, fmt.Errorf("read mega chunk %d (offset=%d size=%d): %w", c.index, c.offset, c.size, err)
		}
		hc.Write(plain)

		chunk := c
		eg.Go(func() error {
			defer putMegaChunkBuf(bufPtr)
			chunkMACs[chunk.index] = computeMegaChunkMACWithRK(block, &rk, nonce, plain)
			// Safe to encrypt in-place: plain is owned exclusively by this goroutine and never read again.
			encryptMegaChunkCTR(block, nonce, chunk.offset, plain, plain)

			chunkURL := fmt.Sprintf("%s/%d", uploadURL, chunk.offset)
			var body string
			var postErr error
			for attempt := 0; attempt < 4; attempt++ {
				if egCtx.Err() != nil {
					return egCtx.Err()
				}
				body, postErr = f.postMegaChunk(egCtx, chunkURL, plain)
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
	return &DirectUploadMegaResult{
		UlHandle:   ulHandle,
		FileKeyB64: fileKeyB64,
	}, hc.Sums(), nil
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
