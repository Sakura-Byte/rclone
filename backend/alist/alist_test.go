package alist

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/fs/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenListAliasAndTokenAuth(t *testing.T) {
	reg, err := fs.Find("openlist")
	require.NoError(t, err)
	assert.Equal(t, "openlist", reg.Name)
	assert.Equal(t, "AList / OpenList", reg.Description)

	var loginCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiLogin:
			loginCalls.Add(1)
			t.Fatal("login must not be called when token option is set")
		case apiMe:
			assert.Equal(t, "static-jwt-123", r.Header.Get("Authorization"))
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 2})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	fAny, err := reg.NewFs(t.Context(), "ol", "", configmap.Simple{
		"url":   srv.URL,
		"token": "static-jwt-123",
	})
	require.NoError(t, err)
	assert.Zero(t, loginCalls.Load())
	assert.Equal(t, "static-jwt-123", fAny.(*Fs).getToken())
}

func TestListPaginationAndFreshness(t *testing.T) {
	var listCalls atomic.Int32
	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 2})
		case apiList:
			listCalls.Add(1)
			var req struct {
				Page    int `json:"page"`
				PerPage int `json:"per_page"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, 1000, req.PerPage)

			var items []fileInfo
			switch req.Page {
			case 1:
				for i := 0; i < 1000; i++ {
					items = append(items, fileInfo{Name: fmt.Sprintf("f-%04d.txt", i), Size: int64(i)})
				}
			case 2:
				for i := 1000; i < 1250; i++ {
					items = append(items, fileInfo{Name: fmt.Sprintf("f-%04d.txt", i), Size: int64(i)})
				}
			default:
				t.Fatalf("unexpected page %d", req.Page)
			}
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"total":   1250,
				"content": items,
			})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}, nil)

	entries, err := f.List(t.Context(), "")
	require.NoError(t, err)
	assert.Len(t, entries, 1250)

	// Calling List again hits /api/fs/list instead of a stale permanent cache.
	_, err = f.List(t.Context(), "")
	require.NoError(t, err)
	assert.Equal(t, int32(4), listCalls.Load())
}

func TestObjectUpdateTargetRemote(t *testing.T) {
	var uploadedPath string
	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
		case apiPut:
			uploadedPath = r.Header.Get("File-Path")
			_, _ = io.Copy(io.Discard, r.Body)
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}, map[string]string{"direct_upload": "off"})

	obj := &Object{fs: f, remote: "dir/target-name.txt", size: 3}
	srcInfo := object.NewStaticObjectInfo("different-src-name.txt", time.Now(), 5, true, nil, nil)
	require.NoError(t, obj.Update(t.Context(), strings.NewReader("12345"), srcInfo))
	assert.Contains(t, uploadedPath, "target-name.txt")
	assert.NotContains(t, uploadedPath, "different-src-name.txt")
	assert.Equal(t, int64(5), obj.Size())
}

func TestMoveDirMoveCopy(t *testing.T) {
	var ops []string
	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
		case apiRename:
			var req map[string]string
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			ops = append(ops, fmt.Sprintf("rename:%s->%s", req["path"], req["name"]))
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		case apiMove:
			var req struct {
				SrcDir string   `json:"src_dir"`
				DstDir string   `json:"dst_dir"`
				Names  []string `json:"names"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			ops = append(ops, fmt.Sprintf("move:%s:%v->%s", req.SrcDir, req.Names, req.DstDir))
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		case apiCopy:
			var req struct {
				SrcDir string   `json:"src_dir"`
				DstDir string   `json:"dst_dir"`
				Names  []string `json:"names"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			ops = append(ops, fmt.Sprintf("copy:%s:%v->%s", req.SrcDir, req.Names, req.DstDir))
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}, nil)

	src := &Object{fs: f, remote: "a/file.txt", size: 10}

	moved1, err := f.Move(t.Context(), src, "a/renamed.txt")
	require.NoError(t, err)
	assert.Equal(t, "a/renamed.txt", moved1.Remote())

	moved2, err := f.Move(t.Context(), src, "b/newname.txt")
	require.NoError(t, err)
	assert.Equal(t, "b/newname.txt", moved2.Remote())

	require.NoError(t, f.DirMove(t.Context(), f, "dir1", "sub/dir2"))

	copied, err := f.Copy(t.Context(), src, "c/copyname.txt")
	require.NoError(t, err)
	assert.Equal(t, "c/copyname.txt", copied.Remote())

	assert.Equal(t, []string{
		"rename:/a/file.txt->renamed.txt",
		"move:/a:[file.txt]->/b",
		"rename:/b/file.txt->newname.txt",
		"move:/:[dir1]->/sub",
		"rename:/sub/dir1->dir2",
		"copy:/a:[file.txt]->/c",
		"rename:/c/file.txt->copyname.txt",
	}, ops)
}

func TestOpen_TransferItOffloadCacheAnd403Remint(t *testing.T) {
	var mintCount atomic.Int32
	var gfsCalls atomic.Int32

	var gfsURL string
	gfsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("Authorization"))
		n := gfsCalls.Add(1)
		if r.URL.Path == "/v1/payload.txt" && n == 3 {
			// Simulate expired gfs URL on 3rd download -> trigger 1x re-mint.
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("offloaded-content"))
	}))
	defer gfsSrv.Close()
	gfsURL = gfsSrv.URL

	csSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "xh-1", r.URL.Query().Get("x"))
		assert.Equal(t, "pw-1", r.URL.Query().Get("pw"))
		m := mintCount.Add(1)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode([]map[string]string{
			{"g": fmt.Sprintf("%s/v%d", gfsURL, m)},
		})
	}))
	defer csSrv.Close()

	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
		case apiGet:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"raw_url": "",
				"client_offload": clientOffloadInfo{
					Provider: "transferit",
					XH:       "xh-1",
					Node:     "node-1",
					Filename: "payload.txt",
					Size:     17,
					PWHash:   "pw-1",
				},
			})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}, nil)
	f.transferItAPIBase = csSrv.URL

	obj := &Object{fs: f, remote: "payload.txt", size: 17}

	// 1st open mints URL (mintCount=1)
	rc1, err := obj.Open(t.Context())
	require.NoError(t, err)
	b1, err := io.ReadAll(rc1)
	require.NoError(t, err)
	_ = rc1.Close()
	assert.Equal(t, []byte("offloaded-content"), b1)
	assert.Equal(t, int32(1), mintCount.Load())

	// 2nd open hits 45s cache (mintCount stays 1)
	rc2, err := obj.Open(t.Context())
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, rc2)
	_ = rc2.Close()
	assert.Equal(t, int32(1), mintCount.Load())

	// 3rd open sees 403 on /v1 -> evicts & re-mints /v2 (mintCount=2)
	rc3, err := obj.Open(t.Context())
	require.NoError(t, err)
	b3, err := io.ReadAll(rc3)
	require.NoError(t, err)
	_ = rc3.Close()
	assert.Equal(t, []byte("offloaded-content"), b3)
	assert.Equal(t, int32(2), mintCount.Load())
}

func TestTokenRenewalNoDeadlockAndSingleflight(t *testing.T) {
	reg, err := fs.Find("openlist")
	require.NoError(t, err)

	var loginCalls atomic.Int32
	var activeToken atomic.Value
	var failLogin atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiLogin:
			assert.Empty(t, r.Header.Get("Authorization"))
			if failLogin.Load() {
				writeOpenListJSON(w, http.StatusOK, 401, "invalid credentials", nil)
				return
			}
			n := loginCalls.Add(1)
			// Delay slightly so concurrent callers pile up on renewToken/loginMu.
			if n == 2 {
				time.Sleep(40 * time.Millisecond)
			}
			tok := fmt.Sprintf("tok-%d", n)
			activeToken.Store(tok)
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"token": tok})
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 2})
		case "/api/fs/direct_upload/complete":
			expected, _ := activeToken.Load().(string)
			if r.Header.Get("Authorization") != expected || expected == "tok-1" {
				// Simulate OpenList restart invalidating tok-1; only tok-2+ is accepted.
				if expected == "tok-1" {
					expected = "tok-2"
				}
				if r.Header.Get("Authorization") != expected {
					writeOpenListJSON(w, http.StatusOK, 401, "that's not even a token", nil)
					return
				}
			}
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"name": "done.bin",
				"size": 123,
			})
		case apiList:
			expected, _ := activeToken.Load().(string)
			if expected == "tok-2" || r.Header.Get("Authorization") != expected {
				// First hit with tok-2 simulates a stale token -> forces renewal to tok-3.
				if expected == "tok-2" {
					writeOpenListJSON(w, http.StatusOK, 401, "unauthorized", nil)
					return
				}
				writeOpenListJSON(w, http.StatusOK, 401, "unauthorized", nil)
				return
			}
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"total":   0,
				"content": []any{},
			})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	fAny, err := reg.NewFs(t.Context(), "ol-renew", "", configmap.Simple{
		"url":      srv.URL,
		"username": "admin",
		"password": obscure.MustObscure("secret-pass"),
	})
	require.NoError(t, err)
	f := fAny.(*Fs)
	require.Equal(t, int32(1), loginCalls.Load())
	require.Equal(t, "tok-1", f.getToken())

	// 1. 8 concurrent doAPIJSON calls get 401 for tok-1 -> renew once to tok-2 without deadlocking.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out struct {
				Name string `json:"name"`
				Size int64  `json:"size"`
			}
			err := f.doAPIJSON(t.Context(), http.MethodPost, "/api/fs/direct_upload/complete", map[string]any{"x": 1}, nil, &out)
			if err == nil && out.Name != "done.bin" {
				err = fmt.Errorf("unexpected response: %+v", out)
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, int32(2), loginCalls.Load())
	assert.Equal(t, "tok-2", f.getToken())

	// 2. doCFRequestMust sees 401 on tok-2 -> renews to tok-3 and retries cleanly.
	var listResp listResponse
	require.NoError(t, f.doCFRequestMust(t.Context(), http.MethodPost, apiList, map[string]any{"path": "/"}, &listResp))
	assert.Equal(t, int32(3), loginCalls.Load())
	assert.Equal(t, "tok-3", f.getToken())

	// 3. When apiLogin itself returns 401, doCFRequestMust returns an error promptly without looping.
	failLogin.Store(true)
	f.setToken("expired-tok")
	activeToken.Store("tok-2")
	err = f.doCFRequestMust(t.Context(), http.MethodPost, apiList, map[string]any{"path": "/"}, &listResp)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token renewal failed")
}

func TestListAndNewObjectNotFoundMapping(t *testing.T) {
	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 2})
		case apiList:
			var req struct {
				Path string `json:"path"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			switch req.Path {
			case "/missing-404":
				writeOpenListJSON(w, http.StatusOK, 404, "object not found", nil)
			case "/missing-500":
				writeOpenListJSON(w, http.StatusOK, 500, "object not found", nil)
			case "/forbidden":
				writeOpenListJSON(w, http.StatusOK, 403, "permission denied", nil)
			default:
				t.Fatalf("unexpected list path: %s", req.Path)
			}
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}, nil)

	_, err := f.List(t.Context(), "missing-404")
	require.ErrorIs(t, err, fs.ErrorDirNotFound)

	_, err = f.List(t.Context(), "missing-500")
	require.ErrorIs(t, err, fs.ErrorDirNotFound)

	_, err = f.List(t.Context(), "forbidden")
	require.Error(t, err)
	assert.NotErrorIs(t, err, fs.ErrorDirNotFound)

	_, err = f.NewObject(t.Context(), "missing-404/file.mp4")
	require.ErrorIs(t, err, fs.ErrorObjectNotFound)
}

func TestEncodingRawRoundTrip(t *testing.T) {
	reg, err := fs.Find("openlist")
	require.NoError(t, err)

	// Rclone Standard encoding represents native fullwidth slash '／' (U+FF0F) as '‛／' (U+201B U+FF0F),
	// and a literal '‛／' as '‛‛／'. With encoding=Raw, OpenList must receive the decoded native names.
	const (
		stdDir     = "[HANA_はなみん]"
		stdFile    = "[HANA_はなみん][2025-01-07][【 ASMR ‛／ 耳舐め 】].mp4"
		nativeFile = "[HANA_はなみん][2025-01-07][【 ASMR ／ 耳舐め 】].mp4"
		stdRemote  = stdDir + "/" + stdFile

		stdQuoteFile    = "literal_‛‛‛／_quote.mp4"
		nativeQuoteFile = "literal_‛／_quote.mp4"
	)

	var storageSrv *httptest.Server
	storageSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer storageSrv.Close()

	var (
		gotInitPath      string
		gotInitFileName  string
		gotServerPutPath string
		gotListPaths     []string
		gotMkdirPath     string
		gotGetPath       string
		gotRemoveDir     string
		gotRemoveNames   []string
		gotOps           []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 2})
		case apiMkdir:
			var req struct {
				Path string `json:"path"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			gotMkdirPath = req.Path
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		case "/api/fs/direct_upload/init":
			var req directUploadInitReq
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			gotInitPath = req.Path
			gotInitFileName = req.FileName
			writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
				Status:    directUploadStatusReady,
				SessionID: "sess-raw",
				Protocol:  directUploadProtoHTTPSingle,
				HTTPSingle: &DirectUploadHTTPSingle{
					Method:    http.MethodPut,
					UploadURL: storageSrv.URL + "/upload",
				},
			})
		case "/api/fs/direct_upload/complete":
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"name": gotInitFileName,
				"size": 5,
			})
		case apiPut:
			unescaped, err := url.PathUnescape(r.Header.Get("File-Path"))
			require.NoError(t, err)
			gotServerPutPath = unescaped
			_, _ = io.Copy(io.Discard, r.Body)
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		case apiList:
			var req struct {
				Path string `json:"path"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			gotListPaths = append(gotListPaths, req.Path)
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"total": 2,
				"content": []fileInfo{
					{Name: nativeFile, Size: 5},
					{Name: nativeQuoteFile, Size: 7},
				},
			})
		case apiGet:
			var req struct {
				Path string `json:"path"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			gotGetPath = req.Path
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"raw_url": storageSrv.URL + "/dl",
			})
		case apiRemove:
			var req struct {
				Dir   string   `json:"dir"`
				Names []string `json:"names"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			gotRemoveDir = req.Dir
			gotRemoveNames = req.Names
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		case apiRename:
			var req map[string]string
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			gotOps = append(gotOps, fmt.Sprintf("rename:%s->%s", req["path"], req["name"]))
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		case apiMove:
			var req struct {
				SrcDir string   `json:"src_dir"`
				DstDir string   `json:"dst_dir"`
				Names  []string `json:"names"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			gotOps = append(gotOps, fmt.Sprintf("move:%s:%v->%s", req.SrcDir, req.Names, req.DstDir))
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		case apiCopy:
			var req struct {
				SrcDir string   `json:"src_dir"`
				DstDir string   `json:"dst_dir"`
				Names  []string `json:"names"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			gotOps = append(gotOps, fmt.Sprintf("copy:%s:%v->%s", req.SrcDir, req.Names, req.DstDir))
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	fAny, err := reg.NewFs(t.Context(), "ol-raw", "/transferit/ASMR ‛／ Record", configmap.Simple{
		"url":      srv.URL,
		"token":    "tok",
		"encoding": "Raw",
	})
	require.NoError(t, err)
	f := fAny.(*Fs)

	// 1. Mkdir encodes root and dir without literal '‛'
	require.NoError(t, f.Mkdir(t.Context(), "sub ‛／ dir"))
	assert.Equal(t, "/transferit/ASMR ／ Record/sub ／ dir", gotMkdirPath)

	// 2. Direct upload Put sends clean native '／' filename (zero '‛') and preserves Standard Remote()
	srcInfo := object.NewStaticObjectInfo(stdRemote, time.Now(), 5, true, nil, nil)
	obj, err := f.Put(t.Context(), strings.NewReader("12345"), srcInfo)
	require.NoError(t, err)
	assert.Equal(t, "/transferit/ASMR ／ Record/"+stdDir, gotInitPath)
	assert.Equal(t, nativeFile, gotInitFileName)
	assert.NotContains(t, gotInitFileName, "‛")
	assert.Equal(t, stdRemote, obj.Remote())

	// 3. Server Put (direct_upload=off) sends clean native File-Path header
	fSrvAny, err := reg.NewFs(t.Context(), "ol-raw-srv", "/transferit/ASMR Record", configmap.Simple{
		"url":           srv.URL,
		"token":         "tok",
		"encoding":      "Raw",
		"direct_upload": "off",
	})
	require.NoError(t, err)
	fSrv := fSrvAny.(*Fs)
	_, err = fSrv.Put(t.Context(), strings.NewReader("12345"), srcInfo)
	require.NoError(t, err)
	assert.Equal(t, "/transferit/ASMR Record/"+stdDir+"/"+nativeFile, gotServerPutPath)

	// 4. List + NewObject convert native '／' back to Standard '‛／' (and literal '‛／' to '‛‛／')
	entries, err := f.List(t.Context(), stdDir)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.Equal(t, stdRemote, entries[0].Remote())
	assert.Equal(t, stdDir+"/"+stdQuoteFile, entries[1].Remote())
	assert.Equal(t, "/transferit/ASMR ／ Record/"+stdDir, gotListPaths[0])

	found, err := f.NewObject(t.Context(), stdRemote)
	require.NoError(t, err)
	assert.Equal(t, stdRemote, found.Remote())

	// 5. Open sends clean native path to /api/fs/get
	rc, err := found.Open(t.Context())
	require.NoError(t, err)
	_ = rc.Close()
	assert.Equal(t, "/transferit/ASMR ／ Record/"+stdDir+"/"+nativeFile, gotGetPath)

	// 6. Move, Copy, DirMove, Remove all use native paths on the wire
	moved, err := f.Move(t.Context(), found, stdDir+"/new ‛／ name.mp4")
	require.NoError(t, err)
	assert.Equal(t, stdDir+"/new ‛／ name.mp4", moved.Remote())

	copied, err := f.Copy(t.Context(), found, "other ‛／ dir/copy ‛／ name.mp4")
	require.NoError(t, err)
	assert.Equal(t, "other ‛／ dir/copy ‛／ name.mp4", copied.Remote())

	require.NoError(t, f.DirMove(t.Context(), f, "dir ‛／ 1", "dir ‛／ 2"))

	assert.Equal(t, []string{
		fmt.Sprintf("rename:/transferit/ASMR ／ Record/%s/%s->new ／ name.mp4", stdDir, nativeFile),
		fmt.Sprintf("copy:/transferit/ASMR ／ Record/%s:[%s]->/transferit/ASMR ／ Record/other ／ dir", stdDir, nativeFile),
		fmt.Sprintf("rename:/transferit/ASMR ／ Record/other ／ dir/%s->copy ／ name.mp4", nativeFile),
		"rename:/transferit/ASMR ／ Record/dir ／ 1->dir ／ 2",
	}, gotOps)

	require.NoError(t, found.Remove(t.Context()))
	assert.Equal(t, "/transferit/ASMR ／ Record/"+stdDir, gotRemoveDir)
	assert.Equal(t, []string{nativeFile}, gotRemoveNames)
}

func TestEncodingDefaultLtGtAndSpaces(t *testing.T) {
	var gotServerPutPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
		case apiPut:
			unescaped, err := url.PathUnescape(r.Header.Get("File-Path"))
			require.NoError(t, err)
			gotServerPutPath = unescaped
			_, _ = io.Copy(io.Discard, r.Body)
			writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
		case apiList:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"total": 1,
				"content": []fileInfo{
					{Name: "␠＜tag＞␠", Size: 3},
				},
			})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	// Construct via fs.NewFs so RegInfo option defaults (LtGt, LeftSpace, RightSpace, Ctl, Slash, InvalidUtf8) apply.
	remoteSpec := fmt.Sprintf(":openlist,url=%q,token=%q,direct_upload=off:", srv.URL, "tok")
	fAny, err := fs.NewFs(t.Context(), remoteSpec)
	require.NoError(t, err)
	f := fAny.(*Fs)

	info := object.NewStaticObjectInfo(" <tag> ", time.Now(), 3, true, nil, nil)
	_, err = f.Put(t.Context(), strings.NewReader("abc"), info)
	require.NoError(t, err)
	assert.Equal(t, "/␠＜tag＞␠", gotServerPutPath)

	entries, err := f.List(t.Context(), "")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, " <tag> ", entries[0].Remote())

	// Also verify connection-string override encoding=Raw via fs.NewFs sends literal '／' (no '‛').
	rawSpec := fmt.Sprintf(":openlist,url=%q,token=%q,direct_upload=off,encoding=Raw:/transferit/ASMR Record", srv.URL, "tok")
	fRawAny, err := fs.NewFs(t.Context(), rawSpec)
	require.NoError(t, err)
	fRaw := fRawAny.(*Fs)
	rawInfo := object.NewStaticObjectInfo("dir/[【 ASMR ‛／ 耳舐め 】].mp4", time.Now(), 3, true, nil, nil)
	_, err = fRaw.Put(t.Context(), strings.NewReader("abc"), rawInfo)
	require.NoError(t, err)
	assert.Equal(t, "/transferit/ASMR Record/dir/[【 ASMR ／ 耳舐め 】].mp4", gotServerPutPath)
}

func TestDoCFRequestReplaysBodyOnRetry(t *testing.T) {
	var attempts atomic.Int32
	var receivedPaths []string
	var mu sync.Mutex

	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == apiMe {
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"username": "u"}})
			return
		}
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, apiList, r.URL.Path)

		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.NotEmpty(t, raw, "retry must send full JSON body instead of drained 0-byte body")

		var req map[string]any
		require.NoError(t, json.Unmarshal(raw, &req))
		mu.Lock()
		receivedPaths = append(receivedPaths, fmt.Sprint(req["path"]))
		mu.Unlock()

		n := attempts.Add(1)
		switch n {
		case 1:
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":429,"message":"rate limited"}`))
			return
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":503,"message":"temporary error"}`))
			return
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 200,
				"data": map[string]any{
					"content": []map[string]any{
						{"name": "ok.mp4", "size": 42, "is_dir": false},
					},
					"total": 1,
				},
			})
		}
	}, nil)

	entries, err := f.List(t.Context(), "Youtube放送/❁歌ってみた❁")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "Youtube放送/❁歌ってみた❁/ok.mp4", entries[0].Remote())
	assert.Equal(t, int32(3), attempts.Load())
	assert.Equal(t, []string{
		"/Youtube放送/❁歌ってみた❁",
		"/Youtube放送/❁歌ってみた❁",
		"/Youtube放送/❁歌ってみた❁",
	}, receivedPaths)
}

func TestDoCFRequestNonReplayableBodyDoesNotCorruptRetry(t *testing.T) {
	var attempts atomic.Int32
	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == apiMe {
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"username": "u"}})
			return
		}
		attempts.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("slow down"))
	}, nil)

	// Wrap a reader so http.NewRequestWithContext cannot synthesize GetBody.
	oneShot := struct{ io.Reader }{strings.NewReader(`{"path":"/a"}`)}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.opt.URL+apiList, oneShot)
	require.NoError(t, err)
	req.ContentLength = int64(len(`{"path":"/a"}`))
	require.Nil(t, req.GetBody)

	resp, err := f.doCFRequest(req)
	require.Nil(t, resp)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "got status code 429")
	assert.NotContains(t, err.Error(), "ContentLength")
	assert.Equal(t, int32(1), attempts.Load())
}

func TestDoCFRequestDoesNotRetryCanceledContext(t *testing.T) {
	var attempts atomic.Int32
	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == apiMe {
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]any{"username": "u"}})
			return
		}
		attempts.Add(1)
		w.WriteHeader(http.StatusOK)
	}, nil)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.opt.URL+apiList, strings.NewReader(`{"path":"/"}`))
	require.NoError(t, err)

	resp, err := f.doCFRequest(req)
	require.Nil(t, resp)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int32(0), attempts.Load())
}
