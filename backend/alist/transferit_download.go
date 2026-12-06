package alist

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rclone/rclone/fs"
)

const (
	defaultTransferItAPIBase = "https://g.api.mega.co.nz"
	transferItCacheTTL       = 45 * time.Second
)

type clientOffloadInfo struct {
	Provider string `json:"provider"`
	XH       string `json:"xh"`
	Node     string `json:"node"`
	Filename string `json:"filename"`
	Size     int64  `json:"size"`
	PWHash   string `json:"pw_hash"`
}

type transferItCachedURL struct {
	url       string
	expiresAt time.Time
}

func transferItCacheKey(info *clientOffloadInfo) string {
	return info.XH + "\x00" + info.Node + "\x00" + info.PWHash
}

func (f *Fs) evictTransferItCache(info *clientOffloadInfo) {
	if info == nil {
		return
	}
	f.transferItCacheMu.Lock()
	delete(f.transferItCache, transferItCacheKey(info))
	f.transferItCacheMu.Unlock()
}

func (f *Fs) mintTransferItDownloadURL(ctx context.Context, info *clientOffloadInfo) (string, error) {
	if info == nil || info.XH == "" || info.Node == "" {
		return "", errors.New("incomplete transferit client_offload metadata")
	}

	key := transferItCacheKey(info)
	now := time.Now()
	f.transferItCacheMu.Lock()
	if cached, ok := f.transferItCache[key]; ok && now.Before(cached.expiresAt) {
		f.transferItCacheMu.Unlock()
		return cached.url, nil
	}
	f.transferItCacheMu.Unlock()

	apiBase := strings.TrimRight(f.transferItAPIBase, "/")
	if apiBase == "" {
		apiBase = defaultTransferItAPIBase
	}

	seq := f.transferItSeq.Add(1)
	q := url.Values{}
	q.Set("id", fmt.Sprintf("%d", seq))
	q.Set("v", "3")
	q.Set("domain", "transferit")
	q.Set("lang", "en")
	q.Set("x", info.XH)
	if info.PWHash != "" {
		q.Set("pw", info.PWHash)
	}
	endpoint := apiBase + "/cs?" + q.Encode()

	payload, err := json.Marshal([]any{map[string]any{
		"a":   "g",
		"n":   info.Node,
		"pt":  1,
		"g":   1,
		"ssl": 2,
	}})
	if err != nil {
		return "", err
	}

	var (
		raw      []byte
		resp     *http.Response
		solution string
	)
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "text/plain")
		if solution != "" {
			req.Header.Set("X-Hashcash", solution)
		}
		resp, err = f.directClient.Do(req)
		if err != nil {
			return "", err
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if err != nil {
			return "", err
		}
		challenge := resp.Header.Get("X-Hashcash")
		if resp.StatusCode != http.StatusPaymentRequired || challenge == "" || attempt >= 2 {
			break
		}
		// Rate-limited with a proof-of-work challenge: solve it and retry.
		if solution, err = solveHashcash(ctx, challenge); err != nil {
			return "", fmt.Errorf("transferit X-Hashcash: %w", err)
		}
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("transferit mint download URL HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] != '[' {
		var topErr int
		if json.Unmarshal(trimmed, &topErr) == nil && topErr < 0 {
			return "", fmt.Errorf("transferit API error code %d", topErr)
		}
		return "", fmt.Errorf("unexpected transferit response: %s", string(trimmed))
	}

	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil || len(arr) == 0 {
		return "", fmt.Errorf("decode transferit g response array: %w", err)
	}
	var itemErr int
	if json.Unmarshal(arr[0], &itemErr) == nil && itemErr < 0 {
		return "", fmt.Errorf("transferit g error code %d", itemErr)
	}
	var gRes struct {
		G string `json:"g"`
	}
	if err := json.Unmarshal(arr[0], &gRes); err != nil {
		return "", fmt.Errorf("decode transferit g result: %w", err)
	}
	if gRes.G == "" {
		return "", errors.New("transferit g response missing download URL")
	}

	f.transferItCacheMu.Lock()
	f.transferItCache[key] = transferItCachedURL{
		url:       gRes.G,
		expiresAt: time.Now().Add(transferItCacheTTL),
	}
	f.transferItCacheMu.Unlock()
	return gRes.G, nil
}

func (f *Fs) openTransferItOffload(ctx context.Context, info *clientOffloadInfo, fallbackName string, size int64, options ...fs.OpenOption) (io.ReadCloser, error) {
	fileName := info.Filename
	if fileName == "" {
		fileName = fallbackName
	}
	if info.Size > 0 && size == 0 {
		size = info.Size
	}

	var lastStatus int
	for attempt := 0; attempt < 2; attempt++ {
		gfsURL, err := f.mintTransferItDownloadURL(ctx, info)
		if err != nil {
			return nil, err
		}
		targetURL := strings.TrimRight(gfsURL, "/") + "/" + url.PathEscape(fileName)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, err
		}
		fs.FixRangeOption(options, size)
		fs.OpenOptionAddHTTPHeaders(req.Header, options)
		if size == 0 {
			delete(req.Header, "Range")
		}
		req.Header.Set("Accept-Encoding", "identity")

		resp, err := f.directClient.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusOK && req.Header.Get("Range") != "" {
			// The server ignored our Range: returning this body would hand the caller the wrong bytes.
			_ = resp.Body.Close()
			return nil, errors.New("transferit direct download ignored the Range header")
		}
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent {
			return resp.Body, nil
		}
		lastStatus = resp.StatusCode
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusForbidden && attempt == 0 {
			f.evictTransferItCache(info)
			continue
		}
		return nil, fmt.Errorf("transferit direct download failed: HTTP %d", resp.StatusCode)
	}
	return nil, fmt.Errorf("transferit direct download failed: HTTP %d", lastStatus)
}
