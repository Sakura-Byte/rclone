package alist

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	fshash "github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/fs/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newMockOpenListFs(t *testing.T, handler http.HandlerFunc, extraCfg map[string]string) *Fs {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	m := configmap.Simple{
		"url":   srv.URL,
		"token": "openlist-secret-token",
	}
	for k, v := range extraCfg {
		m[k] = v
	}
	fAny, err := NewFs(t.Context(), "test", "", m)
	require.NoError(t, err)
	return fAny.(*Fs)
}

func writeOpenListJSON(w http.ResponseWriter, status, code int, msg string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":    code,
		"message": msg,
		"data":    data,
	})
}

func TestDirectUpload_HTTPSingleAndIsolation(t *testing.T) {
	payload := []byte("hello openlist http_single direct upload")
	var gotData []byte
	var gotAuth string
	var gotCookie string
	var completed bool

	storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		assert.Equal(t, "value", r.Header.Get("X-Custom-Header"))
		gotData, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer storageSrv.Close()

	var serverPutCalls atomic.Int32
	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
		case "/api/fs/direct_upload/init":
			var req directUploadInitReq
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, "hello.txt", req.FileName)
			writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
				Status:    directUploadStatusReady,
				SessionID: "sess-single",
				Protocol:  directUploadProtoHTTPSingle,
				HTTPSingle: &DirectUploadHTTPSingle{
					Method:    http.MethodPut,
					UploadURL: storageSrv.URL + "/upload",
					Headers:   map[string]string{"X-Custom-Header": "value"},
				},
			})
		case "/api/fs/direct_upload/complete":
			var req directUploadCompleteReq
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.Equal(t, "sess-single", req.SessionID)
			completed = true
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
				"name": "hello.txt",
				"size": len(payload),
			})
		case apiPut:
			serverPutCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}, nil)

	info := object.NewStaticObjectInfo("hello.txt", time.Now(), int64(len(payload)), true, nil, nil)
	obj, err := f.Put(t.Context(), bytes.NewReader(payload), info)
	require.NoError(t, err)
	assert.Equal(t, payload, gotData)
	assert.Empty(t, gotAuth, "3P storage CDN must never receive OpenList Authorization token")
	assert.Empty(t, gotCookie)
	assert.True(t, completed)
	assert.Zero(t, serverPutCalls.Load())
	assert.Equal(t, int64(len(payload)), obj.Size())
}

func TestDirectUpload_HTTPRangeResume(t *testing.T) {
	payload := bytes.Repeat([]byte("R"), 256*1024+123) // 3 chunks at 100KB
	var mu sync.Mutex
	uploaded := make([]byte, len(payload))
	var highWater int64 = -1
	var injectedFailure atomic.Bool

	storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cr := r.Header.Get("Content-Range")
		if strings.HasPrefix(cr, "bytes */") {
			mu.Lock()
			hw := highWater
			mu.Unlock()
			w.Header().Set("Range", "bytes=0-"+strconv.FormatInt(hw, 10))
			w.WriteHeader(http.StatusPermanentRedirect)
			return
		}
		// bytes <start>-<end>/<total>
		rng := strings.TrimPrefix(cr, "bytes ")
		slash := strings.IndexByte(rng, '/')
		dash := strings.IndexByte(rng[:slash], '-')
		start, _ := strconv.ParseInt(rng[:dash], 10, 64)
		end, _ := strconv.ParseInt(rng[dash+1:slash], 10, 64)
		body, _ := io.ReadAll(r.Body)

		mu.Lock()
		copy(uploaded[start:end+1], body)
		if end > highWater {
			highWater = end
		}
		mu.Unlock()

		// Inject a 500 error AFTER committing chunk 2 data on the server, so the 308 resume query confirms it landed.
		if start > 0 && injectedFailure.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if end+1 == int64(len(payload)) {
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusPermanentRedirect)
	}))
	defer storageSrv.Close()

	var completed bool
	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
		case "/api/fs/direct_upload/init":
			writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
				Status:    directUploadStatusReady,
				SessionID: "sess-range",
				Protocol:  directUploadProtoHTTPRange,
				HTTPRange: &DirectUploadHTTPRange{
					Method:               http.MethodPut,
					UploadURL:            storageSrv.URL + "/session",
					ChunkSize:            100 * 1024,
					ResumeQuerySupported: true,
				},
			})
		case "/api/fs/direct_upload/complete":
			completed = true
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"name": "range.bin", "size": len(payload)})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}, nil)

	info := object.NewStaticObjectInfo("range.bin", time.Now(), int64(len(payload)), true, nil, nil)
	_, err := f.Put(t.Context(), bytes.NewReader(payload), info)
	require.NoError(t, err)
	assert.True(t, injectedFailure.Load())
	assert.True(t, completed)
	assert.Equal(t, payload, uploaded)
}

func TestDirectUpload_HTTPMultipart_BatchAndRefreshAndForm(t *testing.T) {
	t.Run("concurrent_batch_and_403_refresh", func(t *testing.T) {
		payload := bytes.Repeat([]byte("M"), 250) // 3 parts of 100,100,50
		var mu sync.Mutex
		partsGot := make(map[int][]byte)
		var part2Failed403 atomic.Bool

		storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			partStr := r.URL.Query().Get("part")
			partNum, _ := strconv.Atoi(partStr)
			tokenVer := r.URL.Query().Get("ver")
			_, _ = io.Copy(io.Discard, r.Body)
			if partNum == 2 && tokenVer == "1" && part2Failed403.CompareAndSwap(false, true) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("ETag", `"etag-`+partStr+`"`)
			w.WriteHeader(http.StatusOK)
		}))
		// Re-capture body cleanly before discarding
		storageSrv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			partStr := r.URL.Query().Get("part")
			partNum, _ := strconv.Atoi(partStr)
			tokenVer := r.URL.Query().Get("ver")
			data, _ := io.ReadAll(r.Body)
			if partNum == 2 && tokenVer == "1" && part2Failed403.CompareAndSwap(false, true) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			mu.Lock()
			partsGot[partNum] = data
			mu.Unlock()
			w.Header().Set("ETag", `"etag-`+partStr+`"`)
			w.WriteHeader(http.StatusOK)
		})
		defer storageSrv.Close()

		var completedParts []DirectUploadCompletedPart
		var partURLCalls atomic.Int32
		f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case apiMe:
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
			case "/api/fs/direct_upload/init":
				writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
					Status:    directUploadStatusReady,
					SessionID: "sess-mp",
					Protocol:  directUploadProtoHTTPMultipart,
					HTTPMultipart: &DirectUploadHTTPMultipart{
						PartSize:       100,
						TotalParts:     3,
						MaxConcurrency: 3,
						PartBatchSize:  2,
						NeedETag:       true,
						Parts: []DirectUploadPartSpec{
							{PartNumber: 1, Offset: 0, Size: 100, Method: http.MethodPut, UploadURL: storageSrv.URL + "/p?part=1&ver=1"},
							{PartNumber: 2, Offset: 100, Size: 100, Method: http.MethodPut, UploadURL: storageSrv.URL + "/p?part=2&ver=1"},
						},
					},
				})
			case "/api/fs/direct_upload/part_urls":
				partURLCalls.Add(1)
				var req directUploadPartURLsReq
				require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
				var specs []DirectUploadPartSpec
				for _, pn := range req.PartNumbers {
					off := int64((pn - 1) * 100)
					sz := int64(100)
					if pn == 3 {
						sz = 50
					}
					specs = append(specs, DirectUploadPartSpec{
						PartNumber: pn,
						Offset:     off,
						Size:       sz,
						Method:     http.MethodPut,
						UploadURL:  storageSrv.URL + "/p?part=" + strconv.Itoa(pn) + "&ver=2",
					})
				}
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"parts": specs})
			case "/api/fs/direct_upload/complete":
				var req directUploadCompleteReq
				require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
				completedParts = req.Parts
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"name": "mp.bin", "size": len(payload)})
			default:
				t.Fatalf("unexpected path: %s", r.URL.Path)
			}
		}, nil)

		info := object.NewStaticObjectInfo("mp.bin", time.Now(), int64(len(payload)), true, nil, nil)
		_, err := f.Put(t.Context(), bytes.NewReader(payload), info)
		require.NoError(t, err)
		assert.True(t, part2Failed403.Load())
		assert.GreaterOrEqual(t, partURLCalls.Load(), int32(2))
		require.Len(t, completedParts, 3)
		assert.Equal(t, `"etag-1"`, completedParts[0].ETag)
		assert.Equal(t, `"etag-2"`, completedParts[1].ETag)
		assert.Equal(t, `"etag-3"`, completedParts[2].ETag)
		assert.Equal(t, payload, append(append(partsGot[1], partsGot[2]...), partsGot[3]...))
	})

	t.Run("ordered_multipart_form_data", func(t *testing.T) {
		payload := []byte("ordered-multipart-form-payload")
		var order []int
		var gotFieldA, gotMD5 string

		storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.NoError(t, r.ParseMultipartForm(1<<20))
			gotFieldA = r.FormValue("token")
			gotMD5 = r.FormValue("part_md5")
			file, _, err := r.FormFile("file")
			require.NoError(t, err)
			partBytes, _ := io.ReadAll(file)
			_ = file.Close()
			pn, _ := strconv.Atoi(r.URL.Query().Get("part"))
			order = append(order, pn)
			sum := md5.Sum(partBytes)
			assert.Equal(t, hex.EncodeToString(sum[:]), gotMD5)
			w.WriteHeader(http.StatusOK)
		}))
		defer storageSrv.Close()

		f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case apiMe:
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
			case "/api/fs/direct_upload/init":
				writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
					Status:    directUploadStatusReady,
					SessionID: "sess-form",
					Protocol:  directUploadProtoHTTPMultipart,
					HTTPMultipart: &DirectUploadHTTPMultipart{
						PartSize:       16,
						TotalParts:     2,
						MaxConcurrency: 4,
						Ordered:        true,
						NeedPartMD5:    true,
						Parts: []DirectUploadPartSpec{
							{
								PartNumber:    1,
								Offset:        0,
								Size:          16,
								Method:        http.MethodPost,
								UploadURL:     storageSrv.URL + "/f?part=1",
								FormFileField: "file",
								FormFields:    map[string]string{"token": "abc"},
								FormMD5Field:  "part_md5",
							},
							{
								PartNumber:    2,
								Offset:        16,
								Size:          int64(len(payload) - 16),
								Method:        http.MethodPost,
								UploadURL:     storageSrv.URL + "/f?part=2",
								FormFileField: "file",
								FormFields:    map[string]string{"token": "abc"},
								FormMD5Field:  "part_md5",
							},
						},
					},
				})
			case "/api/fs/direct_upload/complete":
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"name": "form.bin", "size": len(payload)})
			default:
				t.Fatalf("unexpected path: %s", r.URL.Path)
			}
		}, nil)

		info := object.NewStaticObjectInfo("form.bin", time.Now(), int64(len(payload)), true, nil, nil)
		_, err := f.Put(t.Context(), bytes.NewReader(payload), info)
		require.NoError(t, err)
		assert.Equal(t, []int{1, 2}, order)
		assert.Equal(t, "abc", gotFieldA)
	})
}

func TestDirectUpload_ProbeAndRapidDone(t *testing.T) {
	payload := []byte("rapid-upload-probe-test-bytes-with-enough-length")
	var gotProbeValues map[string]string

	f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case apiMe:
			writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
		case "/api/fs/direct_upload/init":
			writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
				Status:    directUploadStatusNeedProbe,
				SessionID: "sess-probe",
				Probes: []DirectUploadProbeSpec{
					{ID: "p_sha1", Kind: "hash", Algo: "sha1"},
					{ID: "p_gcid", Kind: "hash", Algo: "gcid"},
					{ID: "p_rmd5", Kind: "range_hash", Algo: "md5", Offset: 2, Length: 8},
					{ID: "p_rb64", Kind: "range_base64", Offset: 6, Length: 6},
				},
			})
		case "/api/fs/direct_upload/probe":
			var req directUploadProbeReq
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			gotProbeValues = req.Values
			writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
				Status:    directUploadStatusRapidDone,
				SessionID: "sess-probe",
			})
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}, nil)

	info := object.NewStaticObjectInfo("rapid.bin", time.Now(), int64(len(payload)), true, nil, nil)
	obj, err := f.Put(t.Context(), bytes.NewReader(payload), info)
	require.NoError(t, err)
	assert.Equal(t, int64(len(payload)), obj.Size())

	wantSHA1 := sha1.Sum(payload)
	wantGCID := newGCIDHash(int64(len(payload)))
	_, _ = wantGCID.Write(payload)
	wantRangeMD5 := md5.Sum(payload[2:10])
	assert.Equal(t, hex.EncodeToString(wantSHA1[:]), gotProbeValues["p_sha1"])
	assert.Equal(t, hex.EncodeToString(wantGCID.Sum(nil)), gotProbeValues["p_gcid"])
	assert.Equal(t, hex.EncodeToString(wantRangeMD5[:]), gotProbeValues["p_rmd5"])
	assert.Equal(t, base64.StdEncoding.EncodeToString(payload[6:12]), gotProbeValues["p_rb64"])
}

func TestDirectUpload_OnlyRejectsFallbackAndV1Fallback(t *testing.T) {
	t.Run("direct_upload_only_hard_fails_with_zero_server_put", func(t *testing.T) {
		var putCount atomic.Int32
		f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case apiMe:
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
			case "/api/fs/direct_upload/init":
				writeOpenListJSON(w, http.StatusOK, 501, "not implemented", nil)
			case "/api/fs/get_direct_upload_info":
				writeOpenListJSON(w, http.StatusOK, 200, "success", nil)
			case apiPut:
				putCount.Add(1)
				w.WriteHeader(http.StatusOK)
			default:
				t.Fatalf("unexpected path: %s", r.URL.Path)
			}
		}, map[string]string{"direct_upload": "only"})

		payload := []byte("must not reach server")
		info := object.NewStaticObjectInfo("strict.bin", time.Now(), int64(len(payload)), true, nil, nil)
		_, err := f.Put(t.Context(), bytes.NewReader(payload), info)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "direct_upload=only")
		assert.Zero(t, putCount.Load())
	})

	t.Run("v1_fallback_when_v2_404", func(t *testing.T) {
		payload := []byte("legacy v1 payload")
		var got []byte
		storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		}))
		defer storageSrv.Close()

		f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case apiMe:
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
			case "/api/fs/direct_upload/init":
				w.WriteHeader(http.StatusNotFound)
			case "/api/fs/get_direct_upload_info":
				assert.Equal(t, "true", r.Header.Get("Overwrite"))
				writeOpenListJSON(w, http.StatusOK, 200, "success", httpDirectUploadInfo{
					Method:    http.MethodPut,
					UploadURL: storageSrv.URL + "/v1",
					Headers:   map[string]string{"X-V1": "yes"},
				})
			default:
				t.Fatalf("unexpected path: %s", r.URL.Path)
			}
		}, nil)

		info := object.NewStaticObjectInfo("v1.txt", time.Now(), int64(len(payload)), true, nil, nil)
		_, err := f.Put(t.Context(), bytes.NewReader(payload), info)
		require.NoError(t, err)
		assert.Equal(t, payload, got)
	})
}

type mockHashProbeFs struct {
	*Fs
	features *fs.Features
	hashes   fshash.Set
}

func (m *mockHashProbeFs) Features() *fs.Features { return m.features }
func (m *mockHashProbeFs) Hashes() fshash.Set     { return m.hashes }

type mockHashProbeObj struct {
	fs        fs.Fs
	data      []byte
	hashCalls atomic.Int32
	openCalls atomic.Int32
}

func (o *mockHashProbeObj) Fs() fs.Info                                 { return o.fs }
func (o *mockHashProbeObj) Remote() string                              { return "probe.bin" }
func (o *mockHashProbeObj) ModTime(context.Context) time.Time           { return time.Now() }
func (o *mockHashProbeObj) Size() int64                                 { return int64(len(o.data)) }
func (o *mockHashProbeObj) String() string                              { return "probe.bin" }
func (o *mockHashProbeObj) Storable() bool                              { return true }
func (o *mockHashProbeObj) SetModTime(context.Context, time.Time) error { return nil }
func (o *mockHashProbeObj) Remove(context.Context) error                { return nil }
func (o *mockHashProbeObj) Open(ctx context.Context, options ...fs.OpenOption) (io.ReadCloser, error) {
	o.openCalls.Add(1)
	return io.NopCloser(bytes.NewReader(o.data)), nil
}
func (o *mockHashProbeObj) Update(context.Context, io.Reader, fs.ObjectInfo, ...fs.OpenOption) error {
	return nil
}
func (o *mockHashProbeObj) Hash(ctx context.Context, ty fshash.Type) (string, error) {
	o.hashCalls.Add(1)
	switch ty {
	case fshash.SHA1:
		sum := sha1.Sum(o.data)
		return hex.EncodeToString(sum[:]), nil
	case fshash.MD5:
		sum := md5.Sum(o.data)
		return hex.EncodeToString(sum[:]), nil
	default:
		return "", fshash.ErrUnsupported
	}
}

func TestUploadSource_SlowHashAndSinglePassProbes(t *testing.T) {
	payload := bytes.Repeat([]byte("SlowHashProbeData-"), 12000) // ~216 KiB

	t.Run("slow_hash_skips_initial_hashes_and_batches_probes_in_one_open", func(t *testing.T) {
		mf := &mockHashProbeFs{
			features: &fs.Features{SlowHash: true},
			hashes:   fshash.NewHashSet(fshash.MD5, fshash.SHA1, fshash.SHA256),
		}
		obj := &mockHashProbeObj{fs: mf, data: payload}
		src := newUploadSource(nil, obj, Options{})

		initHashes := src.InitialHashes(t.Context())
		assert.Empty(t, initHashes)
		assert.Zero(t, obj.hashCalls.Load())
		assert.Zero(t, obj.openCalls.Load())

		vals, err := src.FulfillProbes(t.Context(), []DirectUploadProbeSpec{
			{ID: "sha1", Kind: "hash", Algo: "sha1"},
			{ID: "md5", Kind: "hash", Algo: "md5"},
			{ID: "pre_sha1_128k", Kind: "range_hash", Algo: "sha1", Offset: 0, Length: 128 * 1024},
		})
		require.NoError(t, err)
		assert.EqualValues(t, 1, obj.openCalls.Load())
		assert.Zero(t, obj.hashCalls.Load())

		wantSHA1 := sha1.Sum(payload)
		wantMD5 := md5.Sum(payload)
		wantPre := sha1.Sum(payload[:128*1024])
		assert.Equal(t, hex.EncodeToString(wantSHA1[:]), vals["sha1"])
		assert.Equal(t, hex.EncodeToString(wantMD5[:]), vals["md5"])
		assert.Equal(t, hex.EncodeToString(wantPre[:]), vals["pre_sha1_128k"])
	})

	t.Run("fast_cloud_hash_only_queries_supported_hashes", func(t *testing.T) {
		mf := &mockHashProbeFs{
			features: &fs.Features{SlowHash: false},
			hashes:   fshash.NewHashSet(fshash.SHA1),
		}
		obj := &mockHashProbeObj{fs: mf, data: payload}
		src := newUploadSource(nil, obj, Options{})

		initHashes := src.InitialHashes(t.Context())
		wantSHA1 := sha1.Sum(payload)
		assert.Equal(t, map[string]string{"sha1": hex.EncodeToString(wantSHA1[:])}, initHashes)
		assert.EqualValues(t, 1, obj.hashCalls.Load())
		assert.Zero(t, obj.openCalls.Load())
	})
}

func TestDirectUpload_MegaUL_CompletionHandleLeadingDashAndErrorRetry(t *testing.T) {
	const dashHandle = "-HDUSYhVdjMuSM17bOBgEU8wc9oYp2eQkPn-"
	payload := []byte("mega-ul-completion-handle-with-leading-dash-regression")

	t.Run("accepts_base64url_handle_starting_with_dash", func(t *testing.T) {
		var completed *DirectUploadMegaResult
		storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(dashHandle))
		}))
		defer storageSrv.Close()

		f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case apiMe:
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
			case "/api/fs/direct_upload/init":
				writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
					Status:    directUploadStatusReady,
					SessionID: "sess-mega-dash",
					Protocol:  directUploadProtoMegaUL,
					MegaUL: &DirectUploadMegaUL{
						UploadURL:      storageSrv.URL + "/ul",
						ChunkSchedule:  "mega_v1",
						MaxConcurrency: 1,
					},
				})
			case "/api/fs/direct_upload/complete":
				var req directUploadCompleteReq
				require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
				completed = req.MegaResult
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
					"name": "dash.mp4",
					"size": len(payload),
				})
			default:
				t.Fatalf("unexpected path: %s", r.URL.Path)
			}
		}, map[string]string{"direct_upload": "only"})

		info := object.NewStaticObjectInfo("dash.mp4", time.Now(), int64(len(payload)), true, nil, nil)
		_, err := f.Put(t.Context(), bytes.NewReader(payload), info)
		require.NoError(t, err)
		require.NotNil(t, completed)
		assert.Equal(t, dashHandle, completed.UlHandle)
	})

	t.Run("retries_negative_integer_mega_error_code", func(t *testing.T) {
		var attempts atomic.Int32
		var completed *DirectUploadMegaResult
		storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			if attempts.Add(1) == 1 {
				_, _ = w.Write([]byte("-3"))
				return
			}
			_, _ = w.Write([]byte(dashHandle))
		}))
		defer storageSrv.Close()

		f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case apiMe:
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
			case "/api/fs/direct_upload/init":
				writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
					Status:    directUploadStatusReady,
					SessionID: "sess-mega-err",
					Protocol:  directUploadProtoMegaUL,
					MegaUL: &DirectUploadMegaUL{
						UploadURL:      storageSrv.URL + "/ul",
						ChunkSchedule:  "mega_v1",
						MaxConcurrency: 1,
					},
				})
			case "/api/fs/direct_upload/complete":
				var req directUploadCompleteReq
				require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
				completed = req.MegaResult
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{
					"name": "retry.mp4",
					"size": len(payload),
				})
			default:
				t.Fatalf("unexpected path: %s", r.URL.Path)
			}
		}, map[string]string{"direct_upload": "only"})

		info := object.NewStaticObjectInfo("retry.mp4", time.Now(), int64(len(payload)), true, nil, nil)
		_, err := f.Put(t.Context(), bytes.NewReader(payload), info)
		require.NoError(t, err)
		assert.EqualValues(t, 2, attempts.Load())
		require.NotNil(t, completed)
		assert.Equal(t, dashHandle, completed.UlHandle)
	})
}

func TestDirectUpload_OnlyNeededHashesAcrossAllEngines(t *testing.T) {
	payload := []byte("unified only-needed hash test payload across all engines")
	expectedMD5 := md5.Sum(payload)
	expectedSHA1 := sha1.Sum(payload)

	t.Run("collector_computes_only_requested_missing_algos", func(t *testing.T) {
		// Nothing requested -> zero work, nil writer, nil sums
		cNone := newUploadHashCollector(nil, nil)
		assert.Nil(t, cNone.writer)
		cNone.Write(payload)
		assert.Nil(t, cNone.Sums())

		// Request md5+sha1 when md5 is already known from source -> computes ONLY sha1
		cPartial := newUploadHashCollector([]string{"md5", "SHA1", "sha1"}, map[string]string{"md5": "precomputed"})
		cPartial.Write(payload)
		assert.Equal(t, map[string]string{"sha1": hex.EncodeToString(expectedSHA1[:])}, cPartial.Sums())
		merged := mergeHashes(map[string]string{"md5": "precomputed"}, cPartial.Sums())
		assert.Equal(t, map[string]string{
			"md5":  "precomputed",
			"sha1": hex.EncodeToString(expectedSHA1[:]),
		}, merged)
	})

	t.Run("http_single_default_skips_hashes_and_computes_only_when_requested", func(t *testing.T) {
		for _, want := range [][]string{nil, {"md5"}} {
			storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
			}))
			defer storageSrv.Close()

			var gotHashes map[string]string
			f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case apiMe:
					writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
				case "/api/fs/direct_upload/init":
					writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
						Status:         directUploadStatusReady,
						SessionID:      "sess-single-h",
						Protocol:       directUploadProtoHTTPSingle,
						CompleteHashes: want,
						HTTPSingle:     &DirectUploadHTTPSingle{Method: http.MethodPut, UploadURL: storageSrv.URL + "/u"},
					})
				case "/api/fs/direct_upload/complete":
					var req directUploadCompleteReq
					require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
					gotHashes = req.Hashes
					writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"name": "a.bin", "size": len(payload)})
				default:
					t.Fatalf("unexpected path: %s", r.URL.Path)
				}
			}, nil)

			info := object.NewStaticObjectInfo("a.bin", time.Now(), int64(len(payload)), true, nil, nil)
			_, err := f.Put(t.Context(), bytes.NewReader(payload), info)
			require.NoError(t, err)
			if len(want) == 0 {
				assert.Empty(t, gotHashes)
			} else {
				assert.Equal(t, map[string]string{"md5": hex.EncodeToString(expectedMD5[:])}, gotHashes)
			}
		}
	})

	t.Run("http_multipart_skips_unused_whole_and_part_hashes", func(t *testing.T) {
		storageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("ETag", `"e1"`)
			w.WriteHeader(http.StatusOK)
		}))
		defer storageSrv.Close()

		var gotReq directUploadCompleteReq
		f := newMockOpenListFs(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case apiMe:
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"permission": 0})
			case "/api/fs/direct_upload/init":
				writeOpenListJSON(w, http.StatusOK, 200, "success", DirectUploadPlan{
					Status:    directUploadStatusReady,
					SessionID: "sess-mp-noh",
					Protocol:  directUploadProtoHTTPMultipart,
					HTTPMultipart: &DirectUploadHTTPMultipart{
						PartSize:       int64(len(payload)),
						TotalParts:     1,
						MaxConcurrency: 1,
						NeedETag:       true,
						NeedPartMD5:    false,
						Parts: []DirectUploadPartSpec{
							{PartNumber: 1, Offset: 0, Size: int64(len(payload)), Method: http.MethodPut, UploadURL: storageSrv.URL + "/p1"},
						},
					},
				})
			case "/api/fs/direct_upload/complete":
				require.NoError(t, json.NewDecoder(r.Body).Decode(&gotReq))
				writeOpenListJSON(w, http.StatusOK, 200, "success", map[string]any{"name": "mp.bin", "size": len(payload)})
			default:
				t.Fatalf("unexpected path: %s", r.URL.Path)
			}
		}, nil)

		info := object.NewStaticObjectInfo("mp.bin", time.Now(), int64(len(payload)), true, nil, nil)
		_, err := f.Put(t.Context(), bytes.NewReader(payload), info)
		require.NoError(t, err)
		assert.Empty(t, gotReq.Hashes)
		require.Len(t, gotReq.Parts, 1)
		assert.Empty(t, gotReq.Parts[0].MD5)
	})
}
