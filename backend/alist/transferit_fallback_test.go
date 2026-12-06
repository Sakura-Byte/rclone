package alist

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rclone/rclone/fs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func meOnly(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == apiMe {
		writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
	}
}

// verifyHashcash recomputes a solution the way the MEGA API checks it.
func verifyHashcash(t *testing.T, challenge, solution string) {
	t.Helper()
	easiness, token, ok := parseHashcashHeader(challenge)
	require.True(t, ok)
	parts := strings.Split(solution, ":")
	require.Len(t, parts, 3)
	require.Equal(t, token, parts[1])
	prefix, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	tokenBytes, _ := base64.RawURLEncoding.DecodeString(token)
	slot := make([]byte, hashcashSlotSize)
	copy(slot, tokenBytes)
	buf := make([]byte, 4+hashcashReplications*hashcashSlotSize)
	copy(buf, prefix)
	for i := 0; i < hashcashReplications; i++ {
		copy(buf[4+i*hashcashSlotSize:], slot)
	}
	sum := sha256.Sum256(buf)
	threshold := uint32((((easiness & 63) << 1) + 1) << ((easiness>>6)*7 + 3))
	assert.LessOrEqual(t, binary.BigEndian.Uint32(sum[:4]), threshold)
}

func TestTransferItMintSolvesHashcash(t *testing.T) {
	const challenge = "1:255:1700000000:dGVzdHRva2VuLWZvci1oYXNoY2FzaA"
	var solved atomic.Bool
	csSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sol := r.Header.Get("X-Hashcash"); sol != "" {
			verifyHashcash(t, challenge, sol)
			solved.Store(true)
			_ = json.NewEncoder(w).Encode([]map[string]string{{"g": "https://gfs.example/dl/tok"}})
			return
		}
		w.Header().Set("X-Hashcash", challenge)
		w.WriteHeader(http.StatusPaymentRequired)
	}))
	defer csSrv.Close()

	f := newMockOpenListFs(t, meOnly, nil)
	f.transferItAPIBase = csSrv.URL
	u, err := f.mintTransferItDownloadURL(t.Context(), &clientOffloadInfo{XH: "xh", Node: "n"})
	require.NoError(t, err)
	assert.Equal(t, "https://gfs.example/dl/tok", u)
	assert.True(t, solved.Load())
}

func TestOpenFallsBackToOpenListLinkWhenOffloadFails(t *testing.T) {
	csSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[-19]")) // download limit reached
	}))
	defer csSrv.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("via-openlist"))
	}))
	defer proxy.Close()

	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
		case apiGet:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"raw_url":        proxy.URL + "/d/file.bin",
				"client_offload": clientOffloadInfo{Provider: "transferit", XH: "xh", Node: "n", Filename: "file.bin", Size: 12},
			})
		}
	}, nil)
	f.transferItAPIBase = csSrv.URL
	obj := &Object{fs: f, remote: "file.bin", size: 12}
	rc, err := obj.Open(t.Context())
	require.NoError(t, err)
	b, _ := io.ReadAll(rc)
	_ = rc.Close()
	assert.Equal(t, "via-openlist", string(b))
}

func TestTransferItOffloadRejectsIgnoredRange(t *testing.T) {
	gfs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0123456789")) // 200 with the full body despite Range
	}))
	defer gfs.Close()
	csSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{"g": gfs.URL + "/dl"}})
	}))
	defer csSrv.Close()
	f := newMockOpenListFs(t, meOnly, nil)
	f.transferItAPIBase = csSrv.URL
	_, err := f.openTransferItOffload(t.Context(), &clientOffloadInfo{XH: "xh", Node: "n", Filename: "f"}, "f", 10, &fs.RangeOption{Start: 5, End: 9})
	require.Error(t, err)
}
