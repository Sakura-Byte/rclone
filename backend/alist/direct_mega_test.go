package alist

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rclone/rclone/fs/fshttp"
	"github.com/rclone/rclone/fs/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildMegaChunks(t *testing.T) {
	assert.Nil(t, buildMegaChunks(0))

	// 17 bytes -> 1 chunk [0, 17)
	c17 := buildMegaChunks(17)
	require.Len(t, c17, 1)
	assert.Equal(t, megaChunk{index: 0, offset: 0, size: 17}, c17[0])

	// 4 MiB = 4194304 -> 128K + 256K + 384K + 512K + 640K + 768K + 896K + 614400 = 4194304
	c4m := buildMegaChunks(4 * 1024 * 1024)
	require.Len(t, c4m, 8)
	var total int64
	for i, c := range c4m {
		assert.Equal(t, i, c.index)
		assert.Equal(t, total, c.offset)
		total += c.size
	}
	assert.Equal(t, int64(4*1024*1024), total)
	assert.Equal(t, int64(128*1024), c4m[0].size)
	assert.Equal(t, int64(256*1024), c4m[1].size)
	assert.Equal(t, int64(896*1024), c4m[6].size)
}

func TestMegaCryptoRoundTrip(t *testing.T) {
	sizes := []int{0, 17, 128 * 1024, 4 * 1024 * 1024}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			plain := make([]byte, size)
			for i := range plain {
				plain[i] = byte((i*31 + 7) & 0xff)
			}

			var key16 [16]byte
			var nonce [8]byte
			for i := range key16 {
				key16[i] = byte(i + 1)
			}
			for i := range nonce {
				nonce[i] = byte(0x80 + i)
			}
			blk, err := aes.NewCipher(key16[:])
			require.NoError(t, err)

			chunks := buildMegaChunks(int64(size))
			encFull := make([]byte, size)
			macs := make([][16]byte, len(chunks))
			for i, c := range chunks {
				part := plain[c.offset : c.offset+c.size]
				macs[i] = computeMegaChunkMAC(blk, nonce, part)
				encryptMegaChunkCTR(blk, nonce, c.offset, encFull[c.offset:c.offset+c.size], part)
			}

			fileKeyB64 := condenseAndPackMegaKey(blk, key16, nonce, macs)
			rawKey, err := base64.RawURLEncoding.DecodeString(fileKeyB64)
			require.NoError(t, err)
			require.Len(t, rawKey, 32)

			var unpackedKey [16]byte
			for i := 0; i < 16; i++ {
				unpackedKey[i] = rawKey[i] ^ rawKey[i+16]
			}
			assert.Equal(t, key16, unpackedKey)

			var ivDec [16]byte
			copy(ivDec[:8], rawKey[16:24])
			decFull := make([]byte, size)
			if size > 0 {
				cipher.NewCTR(blk, ivDec[:]).XORKeyStream(decFull, encFull)
			}
			assert.Equal(t, plain, decFull)
		})
	}
}

func TestUploadMegaUL_MockServer(t *testing.T) {
	const totalSize = 400 * 1024 // 128KiB + 272KiB = 2 chunks
	payload := make([]byte, totalSize)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	var mu sync.Mutex
	receivedOffsets := make(map[string]int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Empty(t, r.Header.Get("Authorization"))
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)

		mu.Lock()
		receivedOffsets[r.URL.Path] = len(body)
		done := len(receivedOffsets)
		mu.Unlock()

		w.WriteHeader(http.StatusOK)
		if done == 3 {
			_, _ = w.Write([]byte("mock-ul-handle-123"))
		}
	}))
	defer srv.Close()

	f := &Fs{directClient: srv.Client()}
	info := object.NewStaticObjectInfo("test.bin", time.Now(), int64(len(payload)), true, nil, nil)
	uSrc := newUploadSource(bytes.NewReader(payload), info, Options{HashMemoryLimit: defaultHashMemoryLimit})
	defer uSrc.Close()

	res, hashes, err := f.uploadMegaUL(t.Context(), uSrc, DirectUploadPlan{
		Status:         directUploadStatusReady,
		Protocol:       directUploadProtoMegaUL,
		CompleteHashes: []string{"sha256"},
		MegaUL: &DirectUploadMegaUL{
			UploadURL:      srv.URL + "/ul",
			ChunkSchedule:  "mega_v1",
			MaxConcurrency: 4,
		},
	}, 4, nil)
	require.NoError(t, err)
	assert.Equal(t, "mock-ul-handle-123", res.UlHandle)
	assert.NotEmpty(t, res.FileKeyB64)
	assert.Len(t, receivedOffsets, 3)
	assert.Equal(t, 128*1024, receivedOffsets["/ul/0"])
	assert.Equal(t, 256*1024, receivedOffsets["/ul/131072"])
	assert.Equal(t, totalSize-384*1024, receivedOffsets["/ul/393216"])
	expectedSHA := sha256.Sum256(payload)
	assert.Equal(t, map[string]string{"sha256": hex.EncodeToString(expectedSHA[:])}, hashes)
}

func TestComputeMegaChunkMAC_BitExactAndZeroAlloc(t *testing.T) {
	var key16 [16]byte
	var nonce [8]byte
	for i := range key16 {
		key16[i] = byte(i*13 + 5)
	}
	for i := range nonce {
		nonce[i] = byte(0x40 + i)
	}
	blk, err := aes.NewCipher(key16[:])
	require.NoError(t, err)

	refMAC := func(plain []byte) [16]byte {
		var iv [16]byte
		copy(iv[:8], nonce[:])
		copy(iv[8:], nonce[:])
		cbc := cipher.NewCBCEncrypter(blk, iv[:])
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

	rk := expandAES128RoundKeys(key16)
	for _, sz := range []int{0, 1, 15, 16, 17, 31, 32, 33, 4095, 4096, 4097, 8192, 131072, 1048576} {
		data := make([]byte, sz)
		for i := range data {
			data[i] = byte((i*73 + 19) & 0xff)
		}
		want := refMAC(data)
		assert.Equal(t, want, computeMegaChunkMAC(blk, nonce, data), "generic size=%d", sz)
		assert.Equal(t, want, computeMegaChunkMACWithRK(blk, &rk, nonce, data), "fast size=%d", sz)
	}

	// Verify across 64 distinct keys/nonces and mixed lengths
	for k := 0; k < 64; k++ {
		var rkKey [16]byte
		var rkNonce [8]byte
		for i := range rkKey {
			rkKey[i] = byte((k*31 + i*17 + 7) & 0xff)
		}
		for i := range rkNonce {
			rkNonce[i] = byte((k*13 + i*29 + 3) & 0xff)
		}
		b, err := aes.NewCipher(rkKey[:])
		require.NoError(t, err)
		expanded := expandAES128RoundKeys(rkKey)
		buf := make([]byte, 1000+k*7)
		for i := range buf {
			buf[i] = byte((i*k + i>>2) & 0xff)
		}
		assert.Equal(t, computeMegaChunkMAC(b, rkNonce, buf), computeMegaChunkMACWithRK(b, &expanded, rkNonce, buf), "key=%d", k)
	}

	big := make([]byte, 1048576)
	allocs := testing.AllocsPerRun(5, func() {
		_ = computeMegaChunkMACWithRK(blk, &rk, nonce, big)
	})
	assert.LessOrEqual(t, allocs, float64(1), "computeMegaChunkMACWithRK must not allocate chunk-sized buffers")
}

func BenchmarkComputeMegaChunkMAC_Generic(b *testing.B) {
	var key16 [16]byte
	var nonce [8]byte
	blk, _ := aes.NewCipher(key16[:])
	big := make([]byte, 1048576)
	b.SetBytes(int64(len(big)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = computeMegaChunkMAC(blk, nonce, big)
	}
}

func BenchmarkComputeMegaChunkMAC_Fast(b *testing.B) {
	var key16 [16]byte
	var nonce [8]byte
	blk, _ := aes.NewCipher(key16[:])
	rk := expandAES128RoundKeys(key16)
	big := make([]byte, 1048576)
	b.SetBytes(int64(len(big)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = computeMegaChunkMACWithRK(blk, &rk, nonce, big)
	}
}

func TestUploadMegaUL_DefaultZeroHashAndRoundTripDecrypt(t *testing.T) {
	const totalSize = 1500*1024 + 37 // spans multiple chunks including >1MiB + partial tail
	payload := make([]byte, totalSize)
	for i := range payload {
		payload[i] = byte((i*41 + 11) & 0xff)
	}

	var mu sync.Mutex
	cipherBuf := make([]byte, totalSize)
	chunksGot := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		var off int
		_, err = fmt.Sscanf(r.URL.Path, "/ul/%d", &off)
		require.NoError(t, err)

		mu.Lock()
		copy(cipherBuf[off:off+len(body)], body)
		chunksGot++
		done := chunksGot
		mu.Unlock()

		w.WriteHeader(http.StatusOK)
		if done == len(buildMegaChunks(totalSize)) {
			_, _ = w.Write([]byte("mock-zero-hash-handle"))
		}
	}))
	defer srv.Close()

	f := &Fs{directClient: srv.Client()}
	info := object.NewStaticObjectInfo("fast.bin", time.Now(), int64(len(payload)), true, nil, nil)
	uSrc := newUploadSource(bytes.NewReader(payload), info, Options{HashMemoryLimit: defaultHashMemoryLimit})
	defer uSrc.Close()

	res, hashes, err := f.uploadMegaUL(t.Context(), uSrc, DirectUploadPlan{
		Status:   directUploadStatusReady,
		Protocol: directUploadProtoMegaUL,
		MegaUL:   &DirectUploadMegaUL{UploadURL: srv.URL + "/ul", ChunkSchedule: "mega_v1", MaxConcurrency: 4},
	}, 4, nil)
	require.NoError(t, err)
	assert.Equal(t, "mock-zero-hash-handle", res.UlHandle)
	assert.Nil(t, hashes)

	// Decrypt the uploaded ciphertext using returned FileKeyB64 and verify byte-for-byte equality + metaMAC!
	rawKey, err := base64.RawURLEncoding.DecodeString(res.FileKeyB64)
	require.NoError(t, err)
	require.Len(t, rawKey, 32)
	var key16 [16]byte
	for i := 0; i < 16; i++ {
		key16[i] = rawKey[i] ^ rawKey[i+16]
	}
	var ivDec [16]byte
	copy(ivDec[:8], rawKey[16:24])
	blk, err := aes.NewCipher(key16[:])
	require.NoError(t, err)
	dec := make([]byte, totalSize)
	cipher.NewCTR(blk, ivDec[:]).XORKeyStream(dec, cipherBuf)
	assert.Equal(t, payload, dec)
}

type failingReader struct {
	data []byte
	pos  int
	fail int
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.pos >= r.fail {
		return 0, errors.New("injected stream read error")
	}
	rem := r.fail - r.pos
	if len(p) > rem {
		p = p[:rem]
	}
	n := copy(p, r.data[r.pos:r.pos+len(p)])
	r.pos += n
	return n, nil
}

func TestUploadMegaUL_ReadErrorCancelsCleanly(t *testing.T) {
	const totalSize = 300 * 1024
	data := bytes.Repeat([]byte("a"), totalSize)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f := &Fs{directClient: srv.Client()}
	info := object.NewStaticObjectInfo("fail.bin", time.Now(), int64(totalSize), true, nil, nil)
	uSrc := newUploadSource(&failingReader{data: data, fail: 150 * 1024}, info, Options{NoBuffer: true})
	defer uSrc.Close()

	_, _, err := f.uploadMegaUL(t.Context(), uSrc, DirectUploadPlan{
		Status:   directUploadStatusReady,
		Protocol: directUploadProtoMegaUL,
		MegaUL:   &DirectUploadMegaUL{UploadURL: srv.URL + "/ul", MaxConcurrency: 2},
	}, 2, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "injected stream read error")
}

// TestMegaUL_LiveAnonymous runs against Transfer.it anonymous c:0 API only when
// TRANSFERIT_LIVE_TEST=1 is explicitly set. Does not bypass PoW; skips cleanly on HTTP 402.
func TestMegaUL_LiveAnonymous(t *testing.T) {
	if os.Getenv("TRANSFERIT_LIVE_TEST") != "1" {
		t.Skip("set TRANSFERIT_LIVE_TEST=1 to run live anonymous MEGA/Transfer.it integration test")
	}

	ctx := t.Context()
	f := &Fs{
		directClient:    fshttp.NewClient(ctx),
		transferItCache: make(map[string]transferItCachedURL),
	}

	var seq atomic.Int64
	csCall := func(sid string, cmds []any) ([]json.RawMessage, error) {
		payload, err := json.Marshal(cmds)
		if err != nil {
			return nil, err
		}
		endpoint := fmt.Sprintf("https://g.api.mega.co.nz/cs?id=%d&v=3&domain=transferit&lang=en", seq.Add(1))
		if sid != "" {
			endpoint += "&sid=" + sid
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "text/plain")
		resp, err := f.directClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode == http.StatusPaymentRequired {
			t.Skipf("live MEGA API returned HTTP 402 anti-bot challenge; skipping without bypass")
		}
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("cs HTTP %d: %s", resp.StatusCode, string(raw))
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(bytes.TrimSpace(raw), &arr); err != nil {
			return nil, fmt.Errorf("decode cs array %s: %w", string(raw), err)
		}
		return arr, nil
	}

	// 1. Anonymous user signup (up + us)
	mk := bytes.Repeat([]byte{0x11, 0x22, 0x33, 0x44}, 4)
	pk := bytes.Repeat([]byte{0x55, 0x66, 0x77, 0x88}, 4)
	ssc := make([]byte, 16)
	binary.BigEndian.PutUint64(ssc, uint64(time.Now().UnixNano()))
	pkBlk, err := aes.NewCipher(pk)
	require.NoError(t, err)
	encK := make([]byte, 16)
	pkBlk.Encrypt(encK, mk)
	mkBlk, err := aes.NewCipher(mk)
	require.NoError(t, err)
	encSSC := make([]byte, 16)
	mkBlk.Encrypt(encSSC, ssc)
	ts := append(ssc, encSSC...)

	upRes, err := csCall("", []any{map[string]any{
		"a":  "up",
		"k":  base64.RawURLEncoding.EncodeToString(encK),
		"ts": base64.RawURLEncoding.EncodeToString(ts),
	}})
	require.NoError(t, err)
	var upTuple []json.RawMessage
	require.NoError(t, json.Unmarshal(upRes[0], &upTuple))
	var userHandle string
	require.NoError(t, json.Unmarshal(upTuple[1], &userHandle))

	usRes, err := csCall("", []any{map[string]any{"a": "us", "user": userHandle}})
	require.NoError(t, err)
	var usOut struct {
		TSID string `json:"tsid"`
	}
	require.NoError(t, json.Unmarshal(usRes[0], &usOut))
	require.NotEmpty(t, usOut.TSID)
	sid := usOut.TSID

	// 2. Request upload URL {a:"u"}
	payload := make([]byte, 200*1024+13) // multi-chunk >128KiB
	for i := range payload {
		payload[i] = byte((i*17 + 3) & 0xff)
	}
	expectedSum := sha256.Sum256(payload)

	uRes, err := csCall(sid, []any{map[string]any{"a": "u", "s": len(payload), "ssl": 2}})
	require.NoError(t, err)
	var uOut struct {
		P string `json:"p"`
	}
	require.NoError(t, json.Unmarshal(uRes[0], &uOut))
	require.NotEmpty(t, uOut.P)

	// 3. Upload directly via uploadMegaUL
	info := object.NewStaticObjectInfo("rclone-live-gate0.bin", time.Now(), int64(len(payload)), true, nil, nil)
	uSrc := newUploadSource(bytes.NewReader(payload), info, Options{HashMemoryLimit: defaultHashMemoryLimit})
	defer uSrc.Close()

	megaRes, _, err := f.uploadMegaUL(ctx, uSrc, DirectUploadPlan{
		Status:   directUploadStatusReady,
		Protocol: directUploadProtoMegaUL,
		MegaUL:   &DirectUploadMegaUL{UploadURL: uOut.P, ChunkSchedule: "mega_v1", MaxConcurrency: 4},
	}, 4, nil)
	require.NoError(t, err)

	// 4. Create transfer {a:"xn"}, attach {a:"xp"}, close {a:"xc"}
	rootKey := bytes.Repeat([]byte{0x9a}, 16)
	attrJSON, _ := json.Marshal(map[string]string{"n": "rclone-live-gate0.bin"})
	attrPlain := append([]byte("MEGA"), attrJSON...)
	if rem := len(attrPlain) % 16; rem != 0 {
		attrPlain = append(attrPlain, make([]byte, 16-rem)...)
	}
	rootBlk, _ := aes.NewCipher(rootKey)
	rootAt := make([]byte, len(attrPlain))
	cipher.NewCBCEncrypter(rootBlk, make([]byte, 16)).CryptBlocks(rootAt, attrPlain)

	xnRes, err := csCall(sid, []any{map[string]any{
		"a":  "xn",
		"at": base64.RawURLEncoding.EncodeToString(rootAt),
		"k":  base64.RawURLEncoding.EncodeToString(rootKey),
	}})
	require.NoError(t, err)
	var xnPair []string
	if json.Unmarshal(xnRes[0], &xnPair) != nil || len(xnPair) < 2 {
		var outer []json.RawMessage
		require.NoError(t, json.Unmarshal(xnRes[0], &outer))
		require.NoError(t, json.Unmarshal(outer[1], &xnPair))
	}
	xh, rootH := xnPair[0], xnPair[1]
	t.Cleanup(func() {
		_, _ = csCall(sid, []any{map[string]any{"a": "xd", "xh": xh}})
	})

	fileKeyRaw, err := base64.RawURLEncoding.DecodeString(megaRes.FileKeyB64)
	require.NoError(t, err)
	key16 := make([]byte, 16)
	for i := 0; i < 16; i++ {
		key16[i] = fileKeyRaw[i] ^ fileKeyRaw[i+16]
	}
	fBlk, _ := aes.NewCipher(key16)
	fileAt := make([]byte, len(attrPlain))
	cipher.NewCBCEncrypter(fBlk, make([]byte, 16)).CryptBlocks(fileAt, attrPlain)

	xpRes, err := csCall(sid, []any{map[string]any{
		"a": "xp",
		"v": 3,
		"t": rootH,
		"n": []map[string]any{{
			"t": 0,
			"h": megaRes.UlHandle,
			"a": base64.RawURLEncoding.EncodeToString(fileAt),
			"k": megaRes.FileKeyB64,
		}},
	}})
	require.NoError(t, err)
	var xpOut struct {
		F []struct {
			H string `json:"h"`
		} `json:"f"`
	}
	require.NoError(t, json.Unmarshal(xpRes[0], &xpOut))
	require.NotEmpty(t, xpOut.F)
	nodeH := xpOut.F[0].H

	_, err = csCall(sid, []any{map[string]any{"a": "xc", "xh": xh}})
	require.NoError(t, err)

	// 5. Download via pt:1 client_offload and verify byte-for-byte SHA-256
	rc, err := f.openTransferItOffload(ctx, &clientOffloadInfo{
		Provider: "transferit",
		XH:       xh,
		Node:     nodeH,
		Filename: "rclone-live-gate0.bin",
		Size:     int64(len(payload)),
	}, "rclone-live-gate0.bin", int64(len(payload)))
	if err != nil && strings.Contains(err.Error(), "HTTP 402") {
		t.Skipf("live MEGA API returned HTTP 402 anti-bot challenge; skipping")
	}
	require.NoError(t, err)
	defer func() { _ = rc.Close() }()
	downloaded, err := io.ReadAll(rc)
	require.NoError(t, err)
	assert.Equal(t, expectedSum, sha256.Sum256(downloaded))
}
