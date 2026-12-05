package alist

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

func sleepRetry(ctx context.Context, attempt int) error {
	t := time.NewTimer(time.Duration(250<<attempt) * time.Millisecond)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func statusAccepted(status int, accept []int, defaults ...int) bool {
	if len(accept) > 0 {
		for _, s := range accept {
			if status == s {
				return true
			}
		}
		return false
	}
	if len(defaults) > 0 {
		for _, s := range defaults {
			if status == s {
				return true
			}
		}
		return false
	}
	return status >= 200 && status < 300
}

func applyDirectHeaders(req *http.Request, headers map[string]string) {
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
}

func readLimitBody(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 4096))
	return strings.TrimSpace(string(b))
}

func (f *Fs) uploadHTTPSingle(ctx context.Context, src *uploadSource, plan DirectUploadPlan) (map[string]string, error) {
	spec := plan.HTTPSingle
	if spec == nil || spec.UploadURL == "" {
		return nil, errors.New("missing http_single spec or upload_url")
	}
	r, err := src.UploadReader()
	if err != nil {
		return nil, err
	}
	method := strings.TrimSpace(spec.Method)
	if method == "" {
		method = http.MethodPut
	}

	md5H := md5.New()
	sha1H := sha1.New()
	sha256H := sha256.New()

	var body io.Reader
	if src.size == 0 {
		body = http.NoBody
	} else {
		body = io.TeeReader(r, io.MultiWriter(md5H, sha1H, sha256H))
	}

	req, err := http.NewRequestWithContext(ctx, method, spec.UploadURL, body)
	if err != nil {
		return nil, err
	}
	if src.size >= 0 {
		req.ContentLength = src.size
	}
	applyDirectHeaders(req, spec.Headers)
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/octet-stream")
	}

	resp, err := f.directClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if !statusAccepted(resp.StatusCode, spec.AcceptStatuses, 200, 201, 202, 204) {
		return nil, fmt.Errorf("http_single %s status=%d body=%s", method, resp.StatusCode, readLimitBody(resp.Body))
	}
	return map[string]string{
		"md5":    hex.EncodeToString(md5H.Sum(nil)),
		"sha1":   hex.EncodeToString(sha1H.Sum(nil)),
		"sha256": hex.EncodeToString(sha256H.Sum(nil)),
	}, nil
}

func (f *Fs) queryHTTPRangeResume(ctx context.Context, spec *DirectUploadHTTPRange, totalSize int64) (confirmedEnd int64, finalized bool, ok bool) {
	method := strings.TrimSpace(spec.Method)
	if method == "" {
		method = http.MethodPut
	}
	req, err := http.NewRequestWithContext(ctx, method, spec.UploadURL, http.NoBody)
	if err != nil {
		return -1, false, false
	}
	req.ContentLength = 0
	applyDirectHeaders(req, spec.Headers)
	req.Header.Set("Content-Range", fmt.Sprintf("bytes */%d", totalSize))

	resp, err := f.directClient.Do(req)
	if err != nil {
		return -1, false, false
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		return totalSize - 1, true, true
	}
	if resp.StatusCode != http.StatusPermanentRedirect {
		return -1, false, false
	}
	rng := strings.TrimSpace(resp.Header.Get("Range"))
	if !strings.HasPrefix(rng, "bytes=") {
		return -1, false, true
	}
	parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
	if len(parts) != 2 {
		return -1, false, true
	}
	end, parseErr := strconv.ParseInt(parts[1], 10, 64)
	if parseErr != nil {
		return -1, false, true
	}
	return end, false, true
}

func (f *Fs) uploadHTTPRange(ctx context.Context, src *uploadSource, plan DirectUploadPlan) (map[string]string, error) {
	spec := plan.HTTPRange
	if spec == nil || spec.UploadURL == "" {
		return nil, errors.New("missing http_range spec or upload_url")
	}
	r, err := src.UploadReader()
	if err != nil {
		return nil, err
	}
	method := strings.TrimSpace(spec.Method)
	if method == "" {
		method = http.MethodPut
	}
	chunkSize := spec.ChunkSize
	if chunkSize <= 0 {
		chunkSize = 10 * 1024 * 1024
	}

	md5H := md5.New()
	sha1H := sha1.New()
	sha256H := sha256.New()

	if src.size == 0 {
		req, err := http.NewRequestWithContext(ctx, method, spec.UploadURL, http.NoBody)
		if err != nil {
			return nil, err
		}
		req.ContentLength = 0
		applyDirectHeaders(req, spec.Headers)
		resp, err := f.directClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if !statusAccepted(resp.StatusCode, spec.AcceptStatuses, 200, 201, 202, 204, 308) {
			return nil, fmt.Errorf("http_range empty upload status=%d body=%s", resp.StatusCode, readLimitBody(resp.Body))
		}
		return map[string]string{
			"md5":    hex.EncodeToString(md5H.Sum(nil)),
			"sha1":   hex.EncodeToString(sha1H.Sum(nil)),
			"sha256": hex.EncodeToString(sha256H.Sum(nil)),
		}, nil
	}

	buf := make([]byte, chunkSize)
	for offset := int64(0); offset < src.size; {
		want := chunkSize
		if rem := src.size - offset; rem < want {
			want = rem
		}
		chunk := buf[:want]
		if _, err := io.ReadFull(r, chunk); err != nil {
			return nil, fmt.Errorf("http_range read offset=%d len=%d: %w", offset, want, err)
		}
		_, _ = md5H.Write(chunk)
		_, _ = sha1H.Write(chunk)
		_, _ = sha256H.Write(chunk)

		var lastErr error
		landed := false
		for attempt := 0; attempt < 4; attempt++ {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			req, err := http.NewRequestWithContext(ctx, method, spec.UploadURL, bytes.NewReader(chunk))
			if err != nil {
				return nil, err
			}
			req.ContentLength = want
			applyDirectHeaders(req, spec.Headers)
			req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, offset+want-1, src.size))
			if req.Header.Get("Content-Type") == "" {
				req.Header.Set("Content-Type", "application/octet-stream")
			}

			resp, err := f.directClient.Do(req)
			if err != nil {
				lastErr = err
				if spec.ResumeQuerySupported {
					if confirmedEnd, finalized, ok := f.queryHTTPRangeResume(ctx, spec, src.size); ok && (finalized || confirmedEnd+1 >= offset+want) {
						landed = true
						break
					}
				}
			} else {
				status := resp.StatusCode
				errBody := ""
				if !statusAccepted(status, spec.AcceptStatuses, 200, 201, 202, 308) {
					errBody = readLimitBody(resp.Body)
				} else {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				}
				_ = resp.Body.Close()

				if statusAccepted(status, spec.AcceptStatuses, 200, 201, 202, 308) {
					landed = true
					break
				}
				lastErr = fmt.Errorf("http_range offset=%d status=%d body=%s", offset, status, errBody)
				transient := status == http.StatusTooManyRequests || status >= 500
				if !transient {
					return nil, lastErr
				}
				if spec.ResumeQuerySupported {
					if confirmedEnd, finalized, ok := f.queryHTTPRangeResume(ctx, spec, src.size); ok && (finalized || confirmedEnd+1 >= offset+want) {
						landed = true
						break
					}
				}
			}
			if attempt < 3 {
				if err := sleepRetry(ctx, attempt); err != nil {
					return nil, err
				}
			}
		}
		if !landed {
			return nil, lastErr
		}
		offset += want
	}

	return map[string]string{
		"md5":    hex.EncodeToString(md5H.Sum(nil)),
		"sha1":   hex.EncodeToString(sha1H.Sum(nil)),
		"sha256": hex.EncodeToString(sha256H.Sum(nil)),
	}, nil
}

func (f *Fs) fetchPartSpecs(ctx context.Context, sessionID string, partNumbers []int) ([]DirectUploadPartSpec, error) {
	var respData struct {
		Parts []DirectUploadPartSpec `json:"parts"`
	}
	err := f.doAPIJSON(ctx, http.MethodPost, "/api/fs/direct_upload/part_urls", directUploadPartURLsReq{
		SessionID:   sessionID,
		PartNumbers: partNumbers,
	}, nil, &respData)
	if err != nil {
		return nil, err
	}
	return respData.Parts, nil
}

func buildMultipartPartBody(partSpec DirectUploadPartSpec, fileName string, data []byte, partMD5Hex string) ([]byte, string, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	keys := make([]string, 0, len(partSpec.FormFields))
	for k := range partSpec.FormFields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := mw.WriteField(k, partSpec.FormFields[k]); err != nil {
			return nil, "", err
		}
	}
	if partSpec.FormMD5Field != "" {
		if err := mw.WriteField(partSpec.FormMD5Field, partMD5Hex); err != nil {
			return nil, "", err
		}
	}
	fw, err := mw.CreateFormFile(partSpec.FormFileField, fileName)
	if err != nil {
		return nil, "", err
	}
	if _, err := fw.Write(data); err != nil {
		return nil, "", err
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}
	return body.Bytes(), mw.FormDataContentType(), nil
}

func (f *Fs) uploadHTTPMultipart(ctx context.Context, sessionID, fileName string, src *uploadSource, plan DirectUploadPlan, concurrency int) ([]DirectUploadCompletedPart, map[string]string, error) {
	spec := plan.HTTPMultipart
	if spec == nil {
		return nil, nil, errors.New("missing http_multipart spec in plan")
	}
	partSize := spec.PartSize
	if partSize <= 0 {
		partSize = 10 * 1024 * 1024
	}
	totalParts := spec.TotalParts
	if totalParts <= 0 && src.size > 0 {
		totalParts = int((src.size + partSize - 1) / partSize)
	}
	batchSize := spec.PartBatchSize
	if batchSize <= 0 {
		batchSize = 16
	}

	var specMu sync.Mutex
	var batchMu sync.Mutex
	specsByNum := make(map[int]DirectUploadPartSpec, len(spec.Parts))
	for _, p := range spec.Parts {
		specsByNum[p.PartNumber] = p
	}

	getPartSpec := func(callCtx context.Context, partNum int, forceRefresh bool) (DirectUploadPartSpec, error) {
		if !forceRefresh {
			specMu.Lock()
			ps, ok := specsByNum[partNum]
			specMu.Unlock()
			if ok && (ps.ExpiresAt == nil || time.Until(*ps.ExpiresAt) >= 15*time.Second) {
				return ps, nil
			}
		}

		batchMu.Lock()
		defer batchMu.Unlock()

		if !forceRefresh {
			specMu.Lock()
			ps, ok := specsByNum[partNum]
			specMu.Unlock()
			if ok && (ps.ExpiresAt == nil || time.Until(*ps.ExpiresAt) >= 15*time.Second) {
				return ps, nil
			}
		}

		var nums []int
		if forceRefresh {
			nums = []int{partNum}
		} else {
			end := partNum + batchSize - 1
			if totalParts > 0 && end > totalParts {
				end = totalParts
			}
			for n := partNum; n <= end; n++ {
				nums = append(nums, n)
			}
		}
		fetched, err := f.fetchPartSpecs(callCtx, sessionID, nums)
		if err != nil {
			return DirectUploadPartSpec{}, err
		}
		specMu.Lock()
		for _, ps := range fetched {
			specsByNum[ps.PartNumber] = ps
		}
		ps, ok := specsByNum[partNum]
		specMu.Unlock()
		if !ok || ps.UploadURL == "" {
			return DirectUploadPartSpec{}, fmt.Errorf("missing signed part spec for part %d", partNum)
		}
		return ps, nil
	}

	uploadOnePart := func(callCtx context.Context, partNum int, data []byte) (DirectUploadCompletedPart, error) {
		var partMD5Hex string
		if spec.NeedPartMD5 || true {
			sum := md5.Sum(data)
			partMD5Hex = hex.EncodeToString(sum[:])
		}

		var lastErr error
		refreshedOnAuth := false
		for attempt := 0; attempt < 4; attempt++ {
			if callCtx.Err() != nil {
				return DirectUploadCompletedPart{}, callCtx.Err()
			}
			ps, err := getPartSpec(callCtx, partNum, false)
			if err != nil {
				return DirectUploadCompletedPart{}, err
			}
			method := strings.TrimSpace(ps.Method)
			if method == "" {
				if ps.FormFileField != "" {
					method = http.MethodPost
				} else {
					method = http.MethodPut
				}
			}

			var reqBody io.Reader
			var contentLen int64
			var formCT string
			if ps.FormFileField != "" {
				payload, ct, err := buildMultipartPartBody(ps, fileName, data, partMD5Hex)
				if err != nil {
					return DirectUploadCompletedPart{}, err
				}
				formCT = ct
				contentLen = int64(len(payload))
				reqBody = bytes.NewReader(payload)
			} else if len(data) == 0 {
				reqBody = http.NoBody
				contentLen = 0
			} else {
				reqBody = bytes.NewReader(data)
				contentLen = int64(len(data))
			}

			req, err := http.NewRequestWithContext(callCtx, method, ps.UploadURL, reqBody)
			if err != nil {
				return DirectUploadCompletedPart{}, err
			}
			req.ContentLength = contentLen
			applyDirectHeaders(req, ps.Headers)
			if formCT != "" {
				req.Header.Set("Content-Type", formCT)
			}

			resp, err := f.directClient.Do(req)
			if err != nil {
				lastErr = err
			} else {
				status := resp.StatusCode
				etag := strings.TrimSpace(resp.Header.Get("ETag"))
				var errBody string
				if status < 200 || status >= 300 {
					errBody = readLimitBody(resp.Body)
				} else {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				}
				_ = resp.Body.Close()

				if status >= 200 && status < 300 {
					completed := DirectUploadCompletedPart{
						PartNumber: partNum,
						ETag:       etag,
						Size:       int64(len(data)),
					}
					if spec.NeedPartMD5 {
						completed.MD5 = partMD5Hex
					}
					return completed, nil
				}

				if (status == http.StatusUnauthorized || status == http.StatusForbidden) && !refreshedOnAuth {
					refreshedOnAuth = true
					if _, refErr := getPartSpec(callCtx, partNum, true); refErr != nil {
						return DirectUploadCompletedPart{}, fmt.Errorf("refresh part %d URL after %d: %w", partNum, status, refErr)
					}
					attempt--
					continue
				}

				lastErr = fmt.Errorf("part %d upload %s status=%d body=%s", partNum, method, status, errBody)
				if status != http.StatusTooManyRequests && status < 500 {
					return DirectUploadCompletedPart{}, lastErr
				}
			}

			if attempt < 3 {
				if err := sleepRetry(callCtx, attempt); err != nil {
					return DirectUploadCompletedPart{}, err
				}
			}
		}
		return DirectUploadCompletedPart{}, lastErr
	}

	r, err := src.UploadReader()
	if err != nil {
		return nil, nil, err
	}
	md5H := md5.New()
	sha1H := sha1.New()
	sha256H := sha256.New()

	if totalParts == 0 {
		return nil, map[string]string{
			"md5":    hex.EncodeToString(md5H.Sum(nil)),
			"sha1":   hex.EncodeToString(sha1H.Sum(nil)),
			"sha256": hex.EncodeToString(sha256H.Sum(nil)),
		}, nil
	}

	if concurrency <= 0 {
		concurrency = 4
	}
	if spec.MaxConcurrency > 0 && concurrency > spec.MaxConcurrency {
		concurrency = spec.MaxConcurrency
	}
	if spec.Ordered || concurrency < 1 {
		concurrency = 1
	}

	completed := make([]DirectUploadCompletedPart, totalParts)

	if concurrency == 1 {
		buf := make([]byte, partSize)
		offset := int64(0)
		for partNum := 1; partNum <= totalParts; partNum++ {
			want := partSize
			if ps, ok := specsByNum[partNum]; ok && ps.Size > 0 {
				want = ps.Size
			} else if rem := src.size - offset; rem < want {
				want = rem
			}
			if want < 0 {
				want = 0
			}
			if int64(cap(buf)) < want {
				buf = make([]byte, want)
			}
			partData := buf[:want]
			if want > 0 {
				if _, err := io.ReadFull(r, partData); err != nil {
					return nil, nil, fmt.Errorf("read multipart part %d: %w", partNum, err)
				}
				_, _ = md5H.Write(partData)
				_, _ = sha1H.Write(partData)
				_, _ = sha256H.Write(partData)
			}
			offset += want
			res, err := uploadOnePart(ctx, partNum, partData)
			if err != nil {
				return nil, nil, err
			}
			completed[partNum-1] = res
		}
	} else {
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		eg, egCtx := errgroup.WithContext(runCtx)
		eg.SetLimit(concurrency)

		offset := int64(0)
		for partNum := 1; partNum <= totalParts; partNum++ {
			if err := egCtx.Err(); err != nil {
				break
			}
			want := partSize
			if ps, ok := specsByNum[partNum]; ok && ps.Size > 0 {
				want = ps.Size
			} else if rem := src.size - offset; rem < want {
				want = rem
			}
			if want < 0 {
				want = 0
			}
			partData := make([]byte, want)
			if want > 0 {
				if _, err := io.ReadFull(r, partData); err != nil {
					cancel()
					_ = eg.Wait()
					return nil, nil, fmt.Errorf("read multipart part %d: %w", partNum, err)
				}
				_, _ = md5H.Write(partData)
				_, _ = sha1H.Write(partData)
				_, _ = sha256H.Write(partData)
			}
			offset += want

			pn := partNum
			dataCopy := partData
			eg.Go(func() error {
				res, err := uploadOnePart(egCtx, pn, dataCopy)
				if err != nil {
					return err
				}
				completed[pn-1] = res
				return nil
			})
		}
		if err := eg.Wait(); err != nil {
			return nil, nil, err
		}
	}

	sort.Slice(completed, func(i, j int) bool {
		return completed[i].PartNumber < completed[j].PartNumber
	})
	return completed, map[string]string{
		"md5":    hex.EncodeToString(md5H.Sum(nil)),
		"sha1":   hex.EncodeToString(sha1H.Sum(nil)),
		"sha256": hex.EncodeToString(sha256H.Sum(nil)),
	}, nil
}
