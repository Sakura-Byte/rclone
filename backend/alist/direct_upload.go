package alist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rclone/rclone/fs"
)

const (
	directUploadStatusRapidDone = "rapid_done"
	directUploadStatusNeedProbe = "need_probe"
	directUploadStatusReady     = "ready"

	directUploadProtoHTTPSingle    = "http_single"
	directUploadProtoHTTPRange     = "http_range"
	directUploadProtoHTTPMultipart = "http_multipart"
	directUploadProtoMegaUL        = "mega_ul"
)

var directUploadCapabilities = []string{
	directUploadProtoHTTPSingle,
	directUploadProtoHTTPRange,
	directUploadProtoHTTPMultipart,
	directUploadProtoMegaUL,
}

var errFallbackServerPut = errors.New("fallback to server put")

// DirectUploadProbeSpec matches OpenList driver.DirectUploadProbeSpec.
type DirectUploadProbeSpec struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Algo   string `json:"algo,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	Length int64  `json:"length,omitempty"`
}

// DirectUploadHTTPSingle matches OpenList driver.DirectUploadHTTPSingle.
type DirectUploadHTTPSingle struct {
	Method         string            `json:"method,omitempty"`
	UploadURL      string            `json:"upload_url"`
	Headers        map[string]string `json:"headers,omitempty"`
	AcceptStatuses []int             `json:"accept_statuses,omitempty"`
}

// DirectUploadHTTPRange matches OpenList driver.DirectUploadHTTPRange.
type DirectUploadHTTPRange struct {
	Method               string            `json:"method,omitempty"`
	UploadURL            string            `json:"upload_url"`
	ChunkSize            int64             `json:"chunk_size"`
	Headers              map[string]string `json:"headers,omitempty"`
	AcceptStatuses       []int             `json:"accept_statuses,omitempty"`
	ResumeQuerySupported bool              `json:"resume_query_supported,omitempty"`
}

// DirectUploadPartSpec matches OpenList driver.DirectUploadPartSpec.
type DirectUploadPartSpec struct {
	PartNumber    int               `json:"part_number"`
	Offset        int64             `json:"offset"`
	Size          int64             `json:"size"`
	Method        string            `json:"method,omitempty"`
	UploadURL     string            `json:"upload_url"`
	Headers       map[string]string `json:"headers,omitempty"`
	FormFileField string            `json:"form_file_field,omitempty"`
	FormFields    map[string]string `json:"form_fields,omitempty"`
	FormMD5Field  string            `json:"form_md5_field,omitempty"`
	ExpiresAt     *time.Time        `json:"expires_at,omitempty"`
}

// DirectUploadHTTPMultipart matches OpenList driver.DirectUploadHTTPMultipart.
type DirectUploadHTTPMultipart struct {
	PartSize       int64                  `json:"part_size"`
	TotalParts     int                    `json:"total_parts"`
	MaxConcurrency int                    `json:"max_concurrency"`
	Ordered        bool                   `json:"ordered,omitempty"`
	PartBatchSize  int                    `json:"part_batch_size,omitempty"`
	NeedETag       bool                   `json:"need_etag,omitempty"`
	NeedPartMD5    bool                   `json:"need_part_md5,omitempty"`
	Parts          []DirectUploadPartSpec `json:"parts,omitempty"`
}

// DirectUploadMegaUL matches OpenList driver.DirectUploadMegaUL.
type DirectUploadMegaUL struct {
	UploadURL      string `json:"upload_url"`
	ChunkSchedule  string `json:"chunk_schedule"`
	MaxConcurrency int    `json:"max_concurrency"`
}

// DirectUploadPlan matches OpenList driver.DirectUploadPlan.
type DirectUploadPlan struct {
	Status         string                     `json:"status"`
	SessionID      string                     `json:"session_id,omitempty"`
	Protocol       string                     `json:"protocol,omitempty"`
	ExpiresAt      *time.Time                 `json:"expires_at,omitempty"`
	Probes         []DirectUploadProbeSpec    `json:"probes,omitempty"`
	CompleteHashes []string                   `json:"complete_hashes,omitempty"`
	HTTPSingle     *DirectUploadHTTPSingle    `json:"http_single,omitempty"`
	HTTPRange      *DirectUploadHTTPRange     `json:"http_range,omitempty"`
	HTTPMultipart  *DirectUploadHTTPMultipart `json:"http_multipart,omitempty"`
	MegaUL         *DirectUploadMegaUL        `json:"mega_ul,omitempty"`
}

// DirectUploadCompletedPart matches OpenList driver.DirectUploadCompletedPart.
type DirectUploadCompletedPart struct {
	PartNumber int    `json:"part_number"`
	ETag       string `json:"etag,omitempty"`
	MD5        string `json:"md5,omitempty"`
	Size       int64  `json:"size,omitempty"`
}

// DirectUploadMegaResult matches OpenList driver.DirectUploadMegaResult.
type DirectUploadMegaResult struct {
	UlHandle   string `json:"ul_handle"`
	FileKeyB64 string `json:"file_key_b64"`
}

type directUploadInitReq struct {
	Path         string            `json:"path"`
	FileName     string            `json:"file_name"`
	FileSize     int64             `json:"file_size"`
	ModTimeMs    int64             `json:"mod_time_ms,omitempty"`
	CreateTimeMs int64             `json:"create_time_ms,omitempty"`
	ContentType  string            `json:"content_type,omitempty"`
	Overwrite    *bool             `json:"overwrite,omitempty"`
	CanProbe     *bool             `json:"can_probe,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Hashes       map[string]string `json:"hashes,omitempty"`
}

type directUploadProbeReq struct {
	SessionID string            `json:"session_id"`
	Values    map[string]string `json:"values"`
}

type directUploadPartURLsReq struct {
	SessionID   string `json:"session_id"`
	PartNumbers []int  `json:"part_numbers"`
}

type directUploadCompleteReq struct {
	SessionID  string                      `json:"session_id"`
	Parts      []DirectUploadCompletedPart `json:"parts,omitempty"`
	MegaResult *DirectUploadMegaResult     `json:"mega_result,omitempty"`
	Hashes     map[string]string           `json:"hashes,omitempty"`
}

type directUploadAbortReq struct {
	SessionID string `json:"session_id"`
}

type httpDirectUploadInfo struct {
	UploadURL string            `json:"upload_url"`
	ChunkSize int64             `json:"chunk_size"`
	Headers   map[string]string `json:"headers"`
	Method    string            `json:"method"`
}

type apiError struct {
	HTTPStatus int
	Code       int
	Message    string
}

func (e *apiError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("openlist api error (http=%d code=%d): %s", e.HTTPStatus, e.Code, e.Message)
	}
	return fmt.Sprintf("openlist api error (http=%d code=%d)", e.HTTPStatus, e.Code)
}

func isDirectUploadUnsupported(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		return false
	}
	return ae.HTTPStatus == http.StatusNotFound ||
		ae.HTTPStatus == http.StatusNotImplemented ||
		ae.Code == http.StatusNotFound ||
		ae.Code == http.StatusNotImplemented
}

func (f *Fs) canRenewToken() bool {
	return f.opt.Token == "" && f.opt.Username != "" && f.opt.Password != ""
}

func (f *Fs) doAPIJSON(ctx context.Context, method, endpoint string, reqBody any, extraHeaders map[string]string, outData any) error {
	return f.doAPIJSONAttempt(ctx, method, endpoint, reqBody, extraHeaders, outData, false)
}

func (f *Fs) doAPIJSONAttempt(ctx context.Context, method, endpoint string, reqBody any, extraHeaders map[string]string, outData any, renewed bool) error {
	var payload []byte
	if reqBody != nil {
		var err error
		payload, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}
	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, f.opt.URL+endpoint, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := f.doCFRequest(req)
	if err != nil {
		return err
	}
	failedToken := req.Header.Get("Authorization")
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}

	var env struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	unmarshalErr := json.Unmarshal(raw, &env)
	if unmarshalErr != nil {
		if resp.StatusCode >= 400 {
			return &apiError{HTTPStatus: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
		}
		return unmarshalErr
	}

	isUnauthorized := resp.StatusCode == http.StatusUnauthorized || env.Code == http.StatusUnauthorized
	if isUnauthorized && !renewed && f.canRenewToken() {
		loginErr := f.renewToken(ctx, failedToken)
		if loginErr != nil {
			return fmt.Errorf("token renewal failed: %w", loginErr)
		}
		return f.doAPIJSONAttempt(ctx, method, endpoint, reqBody, extraHeaders, outData, true)
	}

	if resp.StatusCode >= 400 || (env.Code != 0 && env.Code != http.StatusOK) {
		return &apiError{
			HTTPStatus: resp.StatusCode,
			Code:       env.Code,
			Message:    env.Message,
		}
	}

	if outData != nil && len(env.Data) > 0 && string(bytes.TrimSpace(env.Data)) != "null" {
		if err := json.Unmarshal(env.Data, outData); err != nil {
			return err
		}
	}
	return nil
}

func (f *Fs) abortDirectUploadBestEffort(ctx context.Context, sessionID string) {
	if sessionID == "" {
		return
	}
	abortCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = f.doAPIJSON(abortCtx, http.MethodPost, "/api/fs/direct_upload/abort", directUploadAbortReq{SessionID: sessionID}, nil, nil)
}

func (f *Fs) tryLegacyV1DirectUpload(ctx context.Context, src *uploadSource, dstDir, fileName, remote string, modTime time.Time, overwrite bool) (fs.Object, error) {
	owHeader := "true"
	if !overwrite {
		owHeader = "false"
	}
	var info httpDirectUploadInfo
	err := f.doAPIJSON(ctx, http.MethodPost, "/api/fs/get_direct_upload_info", map[string]any{
		"path":      dstDir,
		"file_name": fileName,
		"file_size": src.size,
		"tool":      "HttpDirect",
	}, map[string]string{"Overwrite": owHeader}, &info)
	if err != nil {
		if isDirectUploadUnsupported(err) {
			return nil, errFallbackServerPut
		}
		return nil, err
	}
	if info.UploadURL == "" {
		return nil, errFallbackServerPut
	}

	if info.ChunkSize > 0 && src.size > info.ChunkSize {
		_, err = f.uploadHTTPRange(ctx, src, DirectUploadPlan{
			Status:   directUploadStatusReady,
			Protocol: directUploadProtoHTTPRange,
			HTTPRange: &DirectUploadHTTPRange{
				Method:    info.Method,
				UploadURL: info.UploadURL,
				ChunkSize: info.ChunkSize,
				Headers:   info.Headers,
			},
		}, nil)
	} else {
		_, err = f.uploadHTTPSingle(ctx, src, DirectUploadPlan{
			Status:   directUploadStatusReady,
			Protocol: directUploadProtoHTTPSingle,
			HTTPSingle: &DirectUploadHTTPSingle{
				Method:    info.Method,
				UploadURL: info.UploadURL,
				Headers:   info.Headers,
			},
		}, nil)
	}
	if err != nil {
		return nil, err
	}

	return &Object{
		fs:      f,
		remote:  remote,
		size:    src.size,
		modTime: modTime,
	}, nil
}

func (f *Fs) directUpload(ctx context.Context, src *uploadSource, dstDir, fileName, remote string, modTime time.Time, overwrite bool) (fs.Object, error) {
	canProbe := src.CanProbe()
	initReq := directUploadInitReq{
		Path:         dstDir,
		FileName:     fileName,
		FileSize:     src.size,
		ModTimeMs:    modTime.UnixMilli(),
		Overwrite:    &overwrite,
		CanProbe:     &canProbe,
		Capabilities: directUploadCapabilities,
		Hashes:       src.InitialHashes(ctx),
	}
	if ct := fs.MimeType(ctx, src.src); ct != "" {
		initReq.ContentType = ct
	}

	var plan DirectUploadPlan
	if err := f.doAPIJSON(ctx, http.MethodPost, "/api/fs/direct_upload/init", initReq, nil, &plan); err != nil {
		if isDirectUploadUnsupported(err) {
			return f.tryLegacyV1DirectUpload(ctx, src, dstDir, fileName, remote, modTime, overwrite)
		}
		return nil, err
	}

	const maxProbeRounds = 8
	for round := 0; plan.Status == directUploadStatusNeedProbe; round++ {
		if round >= maxProbeRounds {
			f.abortDirectUploadBestEffort(ctx, plan.SessionID)
			return nil, errors.New("exceeded maximum direct upload probe rounds")
		}
		vals, err := src.FulfillProbes(ctx, plan.Probes)
		if err != nil {
			f.abortDirectUploadBestEffort(ctx, plan.SessionID)
			return nil, err
		}
		var nextPlan DirectUploadPlan
		if err := f.doAPIJSON(ctx, http.MethodPost, "/api/fs/direct_upload/probe", directUploadProbeReq{
			SessionID: plan.SessionID,
			Values:    vals,
		}, nil, &nextPlan); err != nil {
			f.abortDirectUploadBestEffort(ctx, plan.SessionID)
			return nil, err
		}
		plan = nextPlan
	}

	if plan.Status == directUploadStatusRapidDone {
		return &Object{
			fs:      f,
			remote:  remote,
			size:    src.size,
			modTime: modTime,
		}, nil
	}
	if plan.Status != directUploadStatusReady {
		f.abortDirectUploadBestEffort(ctx, plan.SessionID)
		return nil, fmt.Errorf("unexpected direct upload plan status %q", plan.Status)
	}

	completeReq := directUploadCompleteReq{
		SessionID: plan.SessionID,
	}
	var (
		computedHashes map[string]string
		uploadErr      error
	)
	switch plan.Protocol {
	case directUploadProtoHTTPSingle:
		computedHashes, uploadErr = f.uploadHTTPSingle(ctx, src, plan, initReq.Hashes)
	case directUploadProtoHTTPRange:
		computedHashes, uploadErr = f.uploadHTTPRange(ctx, src, plan, initReq.Hashes)
	case directUploadProtoHTTPMultipart:
		completeReq.Parts, computedHashes, uploadErr = f.uploadHTTPMultipart(ctx, plan.SessionID, fileName, src, plan, f.opt.UploadConcurrency, initReq.Hashes)
	case directUploadProtoMegaUL:
		completeReq.MegaResult, computedHashes, uploadErr = f.uploadMegaUL(ctx, src, plan, f.opt.UploadConcurrency, initReq.Hashes)
	default:
		uploadErr = fmt.Errorf("unsupported direct upload protocol %q", plan.Protocol)
	}
	if uploadErr != nil {
		f.abortDirectUploadBestEffort(ctx, plan.SessionID)
		return nil, uploadErr
	}
	completeReq.Hashes = mergeHashes(initReq.Hashes, computedHashes)

	var completedObj struct {
		Name     string    `json:"name"`
		Size     int64     `json:"size"`
		Modified time.Time `json:"modified"`
	}
	if err := f.doAPIJSON(ctx, http.MethodPost, "/api/fs/direct_upload/complete", completeReq, nil, &completedObj); err != nil {
		f.abortDirectUploadBestEffort(ctx, plan.SessionID)
		return nil, err
	}

	objMod := modTime
	if !completedObj.Modified.IsZero() {
		objMod = completedObj.Modified
	}
	objSize := src.size
	if completedObj.Size > 0 || src.size == 0 {
		objSize = completedObj.Size
	}
	obj := &Object{
		fs:      f,
		remote:  remote,
		size:    objSize,
		modTime: objMod,
	}
	if completeReq.Hashes != nil {
		obj.md5sum = completeReq.Hashes["md5"]
		obj.sha1sum = completeReq.Hashes["sha1"]
		obj.sha256sum = completeReq.Hashes["sha256"]
	}
	return obj, nil
}
