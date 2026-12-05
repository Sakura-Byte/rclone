package alist

import (
	"bytes"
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

	"github.com/rclone/rclone/fs/config/configmap"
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
