// Package alist implements an rclone backend for AList and OpenList
package alist

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/configstruct"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/fs/fshttp"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/lib/encoder"
	"github.com/rclone/rclone/lib/pacer"
	"github.com/rclone/rclone/lib/rest"
)

const (
	defaultPacerMinSleep   = fs.Duration(50 * time.Millisecond)
	maxSleep               = fs.Duration(2 * time.Second)
	decayConstant          = 2 // bigger for slower decay, exponential
	defaultHashMemoryLimit = 16 * fs.Mebi
	// API endpoint constants.
	apiLogin  = "/api/auth/login/hash"
	apiList   = "/api/fs/list"
	apiPut    = "/api/fs/put"
	apiMkdir  = "/api/fs/mkdir"
	apiRemove = "/api/fs/remove"
	apiGet    = "/api/fs/get"
	apiMe     = "/api/me"
	apiRename = "/api/fs/rename"
	apiMove   = "/api/fs/move"
	apiCopy   = "/api/fs/copy"
	apiLink   = "/api/fs/link"
)

func init() {
	fs.Register(&fs.RegInfo{
		Name:        "alist",
		Aliases:     []string{"openlist"},
		Description: "AList / OpenList",
		NewFs:       NewFs,
		Options: []fs.Option{
			{
				Name:     "url",
				Help:     "URL of the AList server",
				Required: true,
			},
			{
				Name:     "username",
				Help:     "Username for AList",
				Required: false,
			},
			{
				Name:       "password",
				Help:       "Password for AList",
				Required:   false,
				IsPassword: true,
			},
			{
				Name:     "root_path",
				Help:     "Root path within the AList server",
				Required: false,
				Default:  "/",
			},
			{
				Name:     "cf_server",
				Help:     "URL of the Cloudflare server",
				Required: false,
				Default:  "",
			},
			{
				Name:     "pacer_min_sleep",
				Help:     "Minimum sleep time between API requests",
				Advanced: true,
				Default:  defaultPacerMinSleep,
			},
			{
				Name:     "otp_code",
				Help:     "Two-factor authentication code",
				Default:  "",
				Advanced: true,
			},
			{
				Name:     "meta_pass",
				Help:     "Meta password for listing",
				Default:  "",
				Advanced: true,
			},
			{
				Name:     config.ConfigEncoding,
				Help:     config.ConfigEncodingHelp,
				Advanced: true,
				Default: (encoder.EncodeLtGt |
					encoder.EncodeLeftSpace |
					encoder.EncodeCtl |
					encoder.EncodeSlash |
					encoder.EncodeRightSpace |
					encoder.EncodeInvalidUtf8),
			},
			{
				Name:     "user_agent",
				Help:     "Custom User-Agent string to use (overridden by Cloudflare if cf_server is set)",
				Advanced: true,
				Default:  "",
			},
			{
				Name:       "token",
				Help:       "Static OpenList / AList API JWT token (skips username/password login if set)",
				IsPassword: true,
				Advanced:   true,
			},
			{
				Name:    "direct_upload",
				Help:    "Direct upload mode to bypass OpenList server bandwidth (auto, only, off)",
				Default: "auto",
				Examples: []fs.OptionExample{
					{
						Value: "auto",
						Help:  "Use direct upload when supported, otherwise fall back to server upload",
					},
					{
						Value: "only",
						Help:  "Require direct upload; fail instead of sending bytes through the OpenList server",
					},
					{
						Value: "off",
						Help:  "Disable direct upload and always upload through the OpenList server",
					},
				},
			},
			{
				Name:     "upload_concurrency",
				Help:     "Concurrency for direct multipart and MEGA chunk uploads",
				Default:  4,
				Advanced: true,
			},
			{
				Name:     "hash_memory_limit",
				Help:     "Max file size to buffer in memory when probing non-seekable streams before spilling to temp file",
				Default:  defaultHashMemoryLimit,
				Advanced: true,
			},
			{
				Name:     "no_buffer",
				Help:     "Disable buffering non-seekable streams for direct upload hash/range probes",
				Default:  false,
				Advanced: true,
			},
			{
				Name:     "use_link_api",
				Help:     "Use admin /api/fs/link endpoint to resolve direct download URLs when available",
				Default:  false,
				Advanced: true,
			},
		},
	})
}

// Options defines the configuration for this backend.
type Options struct {
	URL               string               `config:"url"`
	Username          string               `config:"username"`
	Password          string               `config:"password"`
	Token             string               `config:"token"`
	PacerMinSleep     fs.Duration          `config:"pacer_min_sleep"`
	OTPCode           string               `config:"otp_code"`
	MetaPass          string               `config:"meta_pass"`
	RootPath          string               `config:"root_path"`
	CfServer          string               `config:"cf_server"`
	UserAgent         string               `config:"user_agent"`
	DirectUpload      string               `config:"direct_upload"`
	UploadConcurrency int                  `config:"upload_concurrency"`
	HashMemoryLimit   fs.SizeSuffix        `config:"hash_memory_limit"`
	NoBuffer          bool                 `config:"no_buffer"`
	UseLinkAPI        bool                 `config:"use_link_api"`
	Enc               encoder.MultiEncoder `config:"encoding"`
}

// Fs represents a remote AList / OpenList server.
type Fs struct {
	name     string
	root     string
	absRoot  string
	opt      Options
	features *fs.Features
	token    string
	tokenMu  sync.Mutex
	loginMu  sync.Mutex
	srv      *rest.Client
	pacer    *fs.Pacer

	userPermission int
	// cfCookies and cfCookieExpiry store Cloudflare cookies per host.
	cfCookies      map[string]*http.Cookie
	cfCookieExpiry map[string]time.Time
	cfUserAgent    string
	cfMu           sync.Mutex

	// httpClient talks to OpenList; directClient is isolated for 3P storage CDNs.
	httpClient   *http.Client
	directClient *http.Client

	transferItCacheMu sync.Mutex
	transferItCache   map[string]transferItCachedURL
	transferItAPIBase string
	transferItSeq     atomic.Int64
}

// API response structures.
type loginResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Token string `json:"token"`
	} `json:"data"`
}

type meResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Permission int `json:"permission"`
	} `json:"data"`
}

type fileInfo struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	IsDir    bool      `json:"is_dir"`
	Modified time.Time `json:"modified"`
	HashInfo *struct {
		MD5    string `json:"md5,omitempty"`
		SHA1   string `json:"sha1,omitempty"`
		SHA256 string `json:"sha256,omitempty"`
	} `json:"hash_info"`
	RawURL string `json:"raw_url"`
}

type listResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Content []fileInfo `json:"content"`
		Total   int        `json:"total"`
	} `json:"data"`
}

type requestResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Object describes an AList object.
type Object struct {
	fs        *Fs
	remote    string
	size      int64
	modTime   time.Time
	md5sum    string
	sha1sum   string
	sha256sum string
}

// Name of the remote (as passed into NewFs)
func (f *Fs) Name() string {
	return f.name
}

// Root of the remote (as passed into NewFs)
func (f *Fs) Root() string {
	return f.root
}

// Features returns the Fs features
func (f *Fs) Features() *fs.Features {
	return f.features
}

func (o *Object) Fs() fs.Info {
	return o.fs
}

// newClientWithPacer creates an HTTP client using fs.AddConfig to override the
// User-Agent from Options.
func newClientWithPacer(ctx context.Context, opt *Options) *http.Client {
	newCtx, ci := fs.AddConfig(ctx)
	ci.UserAgent = opt.UserAgent
	return fshttp.NewClient(newCtx)
}

// NewFs constructs an Fs from the path, container:path.
func NewFs(ctx context.Context, name, root string, m configmap.Mapper) (fs.Fs, error) {
	opt := new(Options)
	if err := configstruct.Set(m, opt); err != nil {
		return nil, err
	}

	// Ensure URL does not end with '/'
	opt.URL = strings.TrimSuffix(opt.URL, "/")
	// Compute native server root path (encoded with opt.Enc).
	encodedRoot := opt.Enc.FromStandardPath(root)
	if !strings.HasPrefix(encodedRoot, "/") {
		encodedRoot = "/" + encodedRoot
	}
	// Ensure root starts with '/'
	if !strings.HasPrefix(root, "/") {
		root = "/" + root
	}
	// Incorporate root_path if provided.
	if opt.RootPath != "" && opt.RootPath != "/" {
		root = path.Join(opt.RootPath, root)
		encodedRoot = path.Join(opt.RootPath, encodedRoot)
	}

	f := &Fs{
		name:            name,
		root:            root,
		absRoot:         encodedRoot,
		opt:             *opt,
		cfCookies:       make(map[string]*http.Cookie),
		cfCookieExpiry:  make(map[string]time.Time),
		transferItCache: make(map[string]transferItCachedURL),
	}

	// --- Early UA setting ---
	// If a CF server is configured, attempt to update the user agent early
	// by calling the /get-ua endpoint. If that fails, log a warning and proceed.
	if f.opt.CfServer != "" {
		if err := f.fetchUserAgent(ctx); err != nil {
			fs.Infof(ctx, "Warning: failed to fetch CF user agent: %v", err)
		} else {
			fs.Infof(ctx, "Using CF user agent: %s", f.cfUserAgent)
		}
	}

	client := newClientWithPacer(ctx, opt)
	f.httpClient = client
	f.directClient = fshttp.NewClient(ctx)
	f.srv = rest.NewClient(client).SetRoot(opt.URL)
	f.pacer = fs.NewPacer(ctx, pacer.NewDefault(pacer.MinSleep(opt.PacerMinSleep), pacer.MaxSleep(maxSleep), pacer.DecayConstant(decayConstant)))

	// Use static token if provided, else login with credentials.
	if f.opt.Token != "" {
		if revealed, err := obscure.Reveal(f.opt.Token); err == nil && revealed != "" {
			f.token = revealed
		} else {
			f.token = f.opt.Token
		}
	} else if f.opt.Username != "" && f.opt.Password != "" {
		if err := f.login(ctx); err != nil {
			return nil, err
		}
	} else {
		f.token = ""
	}

	// Retrieve user permissions.
	var meResp meResponse
	err := f.doCFRequestMust(ctx, "GET", apiMe, nil, &meResp)
	// If that fails and a CF server is set, try to fetch CF cookie and retry.
	if err != nil && f.opt.CfServer != "" {
		if fetchErr := f.fetchCloudflare(ctx, f.opt.URL); fetchErr == nil {
			err = f.doCFRequestMust(ctx, "GET", apiMe, nil, &meResp)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve user permissions: %w", err)
	}
	f.userPermission = meResp.Data.Permission

	// Set supported hash types.
	f.features = (&fs.Features{
		CanHaveEmptyDirectories: true,
	}).Fill(ctx, f)

	return f, nil
}

// makePasswordHash returns a sha256 hash of the password with a fixed suffix.
func (f *Fs) makePasswordHash(password string) string {
	password += "-https://github.com/alist-org/alist"
	hash := sha256.Sum256([]byte(password))
	return hex.EncodeToString(hash[:])
}

// login performs authentication and stores the token.
func (f *Fs) login(ctx context.Context) error {
	if f.opt.Username == "" || f.opt.Password == "" {
		return nil
	}
	pw, err := obscure.Reveal(f.opt.Password)
	if err != nil {
		return fmt.Errorf("password decode failed - did you obscure it?: %w", err)
	}
	data := map[string]string{
		"username": f.opt.Username,
		"password": f.makePasswordHash(pw),
		"otpcode":  f.opt.OTPCode,
	}
	var loginResp loginResponse
	if err := f.doCFRequestMustAttempt(ctx, "POST", apiLogin, data, &loginResp, true); err != nil {
		return err
	}
	f.setToken(loginResp.Data.Token)
	return nil
}

// domainMatch checks if a host matches a cookie domain according to RFC 6265
// A domain matches if it is equal to or a subdomain of the cookie domain
func (f *Fs) domainMatch(host, cookieDomain string) bool {
	// If domain is empty, it only matches the exact host
	if cookieDomain == "" {
		return host == cookieDomain
	}

	// Remove leading dot from cookie domain if present
	if strings.HasPrefix(cookieDomain, ".") {
		cookieDomain = cookieDomain[1:]
	}

	// Check for exact match
	if host == cookieDomain {
		return true
	}

	// Check if host is a subdomain of cookieDomain
	return strings.HasSuffix(host, "."+cookieDomain)
}

// findCookiesForHost returns all matching cookies for the given host
func (f *Fs) findCookiesForHost(host string) []*http.Cookie {
	var cookies []*http.Cookie
	now := time.Now()

	for domain, cookie := range f.cfCookies {
		// Check if cookie is expired
		expiry, ok := f.cfCookieExpiry[domain]
		if !ok || now.After(expiry) {
			continue
		}

		// Check domain match
		if f.domainMatch(host, domain) {
			cookies = append(cookies, cookie)
		}
	}
	return cookies
}

// ----------------------------------------------------------------------------
// doCFRequest is our single function for all HTTP requests. It:
// - Adds an Authorization token if the request URL host matches the API host.
// - Adds any available Cloudflare cookie for the request host.
// - Chooses the proper client: if the target host equals the API host use f.srv, otherwise use f.httpClient.
// - Checks for Cloudflare challenge responses and, if detected, refreshes the cookie and retries the request.
// ----------------------------------------------------------------------------
func (f *Fs) getToken() string {
	f.tokenMu.Lock()
	tok := f.token
	f.tokenMu.Unlock()
	return tok
}

func (f *Fs) setToken(tok string) {
	f.tokenMu.Lock()
	f.token = tok
	f.tokenMu.Unlock()
}

func (f *Fs) renewToken(ctx context.Context, failedToken string) error {
	f.loginMu.Lock()
	defer f.loginMu.Unlock()
	if cur := f.getToken(); cur != "" && cur != failedToken {
		return nil
	}
	return f.login(ctx)
}

var errNonReplayableBody = errors.New("request body cannot be replayed on retry")

// cloneRequestForAttempt creates a shallow clone of req with an independent
// Header map and, whenever req.GetBody is available, a freshly reset Body so
// retries never send an already-drained reader.
func cloneRequestForAttempt(req *http.Request, attempt int) (*http.Request, error) {
	clone := req.Clone(req.Context())
	if req.Body == nil || req.Body == http.NoBody {
		return clone, nil
	}
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, fmt.Errorf("reset request body: %w", err)
		}
		clone.Body = body
		return clone, nil
	}
	if attempt == 0 {
		return clone, nil
	}
	return nil, errNonReplayableBody
}

func (f *Fs) doRequestWithPacer(req *http.Request, clientFunc func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	var resp *http.Response
	attempt := 0
	canRetryBody := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	err := f.pacer.Call(func() (bool, error) {
		attemptReq, cloneErr := cloneRequestForAttempt(req, attempt)
		attempt++
		if cloneErr != nil {
			return false, cloneErr
		}
		r, reqErr := clientFunc(attemptReq)
		retry, retryErr := shouldRetry(req.Context(), r, reqErr)
		if retryErr != nil {
			if r != nil && r.Body != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
				_ = r.Body.Close()
			}
			if !canRetryBody {
				return false, retryErr
			}
			return retry, retryErr
		}
		resp = r
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (f *Fs) doCFRequest(req *http.Request) (*http.Response, error) {
	return f.doCFRequestAttempt(req, false)
}

func (f *Fs) doCFRequestAttempt(req *http.Request, retried bool) (*http.Response, error) {
	// If the request URL host is the same as our API host, add the token (if available).
	apiBase, err := url.Parse(f.opt.URL)
	if err == nil && req.URL.Host == apiBase.Host && !strings.HasSuffix(req.URL.Path, apiLogin) {
		if tok := f.getToken(); tok != "" {
			req.Header.Set("Authorization", tok)
		}
	}

	// Add Cloudflare cookie for this request's host if available.
	if f.opt.CfServer != "" {
		f.cfMu.Lock()
		host := req.URL.Host
		matchingCookies := f.findCookiesForHost(host)

		// If no matching cookies or the first one is about to expire, refresh
		if len(matchingCookies) == 0 || time.Now().After(f.cfCookieExpiry[matchingCookies[0].Domain].Add(-1*time.Minute)) {
			if err := f.fetchCloudflare(req.Context(), req.URL.String()); err != nil {
				f.cfMu.Unlock()
				return nil, fmt.Errorf("failed to refresh CF cookies: %w", err)
			}
			matchingCookies = f.findCookiesForHost(host)
		}

		// Add all matching cookies to the request
		for _, cookie := range matchingCookies {
			req.AddCookie(cookie)
		}
		f.cfMu.Unlock()
	}

	// Choose the appropriate HTTP client.
	var clientFunc func(*http.Request) (*http.Response, error)
	if err == nil && req.URL.Host == apiBase.Host {
		clientFunc = f.srv.Do
	} else {
		clientFunc = f.httpClient.Do
	}

	// Perform the request with pacer, resetting replayable request bodies per attempt.
	resp, err := f.doRequestWithPacer(req, clientFunc)
	if err != nil {
		return nil, err
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	_ = resp.Body.Close()

	// Check for a Cloudflare challenge page.
	if resp.StatusCode == http.StatusForbidden && f.opt.CfServer != "" && !retried {
		if req.Body == nil || req.Body == http.NoBody || req.GetBody != nil {
			f.cfMu.Lock()
			if err := f.fetchCloudflare(req.Context(), req.URL.String()); err != nil {
				f.cfMu.Unlock()
				return nil, fmt.Errorf("failed to refresh CF cookies on 403: %w", err)
			}
			f.cfMu.Unlock()
			newReq, err := cloneRequestForAttempt(req, 1)
			if err != nil {
				return nil, err
			}
			newReq.Header.Del("Cookie")
			return f.doCFRequestAttempt(newReq, true)
		}
	}

	resp.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
	return resp, nil
}

// shouldRetry returns true if err != nil (excluding context cancellation/deadline)
// or the HTTP status code is 429 or 5xx.
func shouldRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || (ctx != nil && ctx.Err() != nil) {
			return false, err
		}
		return true, err
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return true, fmt.Errorf("got status code %d", resp.StatusCode)
	}
	return false, nil
}

// doCFRequestStream works like doCFRequest but streams the response body without loading it all into memory.
// It still handles Cloudflare challenge responses by checking for a 403 status code.
func (f *Fs) doCFRequestStream(req *http.Request) (*http.Response, error) {
	return f.doCFRequestStreamAttempt(req, false)
}

func (f *Fs) doCFRequestStreamAttempt(req *http.Request, retried bool) (*http.Response, error) {
	// Add the Authorization token if the request is to our API host.
	apiBase, err := url.Parse(f.opt.URL)
	if err == nil && req.URL.Host == apiBase.Host {
		if tok := f.getToken(); tok != "" {
			req.Header.Set("Authorization", tok)
		}
	}
	// Add Cloudflare cookie if available.
	if f.opt.CfServer != "" {
		f.cfMu.Lock()
		host := req.URL.Host
		matchingCookies := f.findCookiesForHost(host)

		// If no matching cookies or the first one is about to expire, refresh
		if len(matchingCookies) == 0 || (len(matchingCookies) > 0 &&
			time.Now().After(f.cfCookieExpiry[matchingCookies[0].Domain].Add(-1*time.Minute))) {
			if err := f.fetchCloudflare(req.Context(), req.URL.String()); err != nil {
				f.cfMu.Unlock()
				return nil, fmt.Errorf("failed to refresh CF cookies: %w", err)
			}
			matchingCookies = f.findCookiesForHost(host)
		}

		// Add all matching cookies to the request
		for _, cookie := range matchingCookies {
			req.AddCookie(cookie)
		}
		f.cfMu.Unlock()
	}
	// Choose the appropriate HTTP client.
	var clientFunc func(*http.Request) (*http.Response, error)
	if err == nil && req.URL.Host == apiBase.Host {
		clientFunc = f.srv.Do
	} else {
		clientFunc = f.httpClient.Do
	}

	// Issue the request using pacer, resetting replayable request bodies per attempt.
	resp, err := f.doRequestWithPacer(req, clientFunc)
	if err != nil {
		return nil, err
	}

	// If we get a Cloudflare challenge (HTTP 403), force a refresh once.
	if resp.StatusCode == http.StatusForbidden && f.opt.CfServer != "" && !retried {
		if req.Body == nil || req.Body == http.NoBody || req.GetBody != nil {
			// Read the body (since it's expected to be a challenge page and is small)
			_, err := io.ReadAll(resp.Body)
			if err != nil {
				_ = resp.Body.Close()
				return nil, err
			}
			_ = resp.Body.Close()
			// Refresh CF cookies.
			f.cfMu.Lock()
			if err := f.fetchCloudflare(req.Context(), req.URL.String()); err != nil {
				f.cfMu.Unlock()
				return nil, fmt.Errorf("failed to refresh CF cookies on 403: %w", err)
			}
			f.cfMu.Unlock()
			newReq, err := cloneRequestForAttempt(req, 1)
			if err != nil {
				return nil, err
			}
			newReq.Header.Del("Cookie")
			// Retry using streaming.
			return f.doCFRequestStreamAttempt(newReq, true)
		}
	}

	// No buffering: return the response as-is so that the caller can stream the body.
	return resp, nil
}

// doCFRequestMust is a helper that performs an HTTP request via doCFRequest and unmarshals the JSON response into "response".
// It returns an error if the HTTP request or JSON unmarshalling fails or if the response indicates an error.
func (f *Fs) doCFRequestMust(ctx context.Context, method, endpoint string, data interface{}, response interface{}) error {
	return f.doCFRequestMustAttempt(ctx, method, endpoint, data, response, false)
}

func (f *Fs) doCFRequestMustAttempt(ctx context.Context, method, endpoint string, data interface{}, response interface{}, renewed bool) error {
	var reqBody io.Reader
	if data != nil {
		jsonData, err := json.Marshal(data)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(jsonData)
	}
	req, err := http.NewRequestWithContext(ctx, method, f.opt.URL+endpoint, reqBody)
	if err != nil {
		return err
	}
	// Set common headers.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	resp, err := f.doCFRequest(req)
	if err != nil {
		return err
	}
	failedToken := req.Header.Get("Authorization")
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fs.Errorf(ctx, "Failed to close response body: %v", err)
		}
	}()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(bodyBytes, response); err != nil {
		return err
	}
	// Check for error codes in common response types.
	if err := f.handleResponse(response); err != nil {
		// If unauthorized, try to renew token once and retry (when username/password are used).
		if err.Error() == "unauthorized access" && !renewed && f.canRenewToken() {
			loginErr := f.renewToken(ctx, failedToken)
			if loginErr != nil {
				return fmt.Errorf("token renewal failed: %w", loginErr)
			}
			return f.doCFRequestMustAttempt(ctx, method, endpoint, data, response, true)
		}
		return err
	}
	return nil
}

// handleResponse examines the API response for error codes.
func (f *Fs) handleResponse(response interface{}) error {
	switch response.(type) {
	case *loginResponse, *listResponse, *requestResponse:
		v := reflect.ValueOf(response).Elem()
		code := v.FieldByName("Code").Int()
		message := v.FieldByName("Message").String()
		if code != 200 {
			if code == 401 {
				return fmt.Errorf("unauthorized access")
			}
			return fmt.Errorf("request failed: %s", message)
		}
	default:
		// No action needed.
	}
	return nil
}

func isAListNotFound(code int, message string, err error) bool {
	if code == http.StatusNotFound {
		return true
	}
	msg := strings.ToLower(strings.TrimSpace(message))
	if msg == "" && err != nil {
		msg = strings.ToLower(err.Error())
	}
	return strings.Contains(msg, "object not found") || strings.Contains(msg, "no such file or directory")
}

// absPath converts a standard-encoded remote path to the native AList/OpenList server path.
func (f *Fs) absPath(remote string) string {
	if remote == "" || remote == "." {
		return f.absRoot
	}
	return path.Join(f.absRoot, f.opt.Enc.FromStandardPath(remote))
}

// splitAbsPath splits a standard-encoded remote into its native server parent directory and base name.
func (f *Fs) splitAbsPath(remote string) (dirPath, baseName string) {
	trimmed := strings.TrimSuffix(remote, "/")
	if trimmed == "" || trimmed == "." {
		return path.Dir(f.absRoot), path.Base(f.absRoot)
	}
	dir, base := path.Split(trimmed)
	dir = strings.TrimSuffix(dir, "/")
	return f.absPath(dir), f.opt.Enc.FromStandardName(base)
}

// fileInfoToDirEntry converts a fileInfo instance to a fs.DirEntry.
func (f *Fs) fileInfoToDirEntry(item fileInfo, dir string) fs.DirEntry {
	remote := path.Join(dir, f.opt.Enc.ToStandardName(item.Name))
	if item.IsDir {
		return fs.NewDir(remote, item.Modified)
	}
	var md5sum, sha1sum, sha256sum string
	if item.HashInfo != nil {
		md5sum = item.HashInfo.MD5
		sha1sum = item.HashInfo.SHA1
		sha256sum = item.HashInfo.SHA256
	}
	return &Object{
		fs:        f,
		remote:    remote,
		size:      item.Size,
		modTime:   item.Modified,
		md5sum:    md5sum,
		sha1sum:   sha1sum,
		sha256sum: sha256sum,
	}
}

// List lists the objects and directories in dir across all pages.
func (f *Fs) List(ctx context.Context, dir string) (entries fs.DirEntries, err error) {
	if dir == "." {
		dir = ""
	}
	const perPage = 1000
	fullPath := f.absPath(dir)
	for page := 1; ; page++ {
		data := map[string]interface{}{
			"path":     fullPath,
			"per_page": perPage,
			"page":     page,
			"password": f.opt.MetaPass,
		}
		if page == 1 && f.userPermission == 2 {
			data["refresh"] = true
		}
		var listResp listResponse
		if err = f.doCFRequestMust(ctx, "POST", apiList, data, &listResp); err != nil {
			if isAListNotFound(int(listResp.Code), listResp.Message, err) {
				return nil, fs.ErrorDirNotFound
			}
			return nil, err
		}
		for _, item := range listResp.Data.Content {
			entries = append(entries, f.fileInfoToDirEntry(item, dir))
		}
		if len(listResp.Data.Content) == 0 ||
			len(listResp.Data.Content) < perPage ||
			(listResp.Data.Total > 0 && len(entries) >= listResp.Data.Total) {
			break
		}
	}
	return entries, nil
}

// Put uploads an object to the remote.
func (f *Fs) Put(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	return f.put(ctx, in, src, src.Remote(), true, options...)
}

func (f *Fs) put(ctx context.Context, in io.Reader, src fs.ObjectInfo, remote string, overwrite bool, options ...fs.OpenOption) (fs.Object, error) {
	directMode := strings.ToLower(strings.TrimSpace(f.opt.DirectUpload))
	if directMode == "" {
		directMode = "auto"
	}

	modTime := src.ModTime(ctx)
	size := src.Size()

	if directMode != "off" {
		uSrc := newUploadSource(in, src, f.opt)
		defer uSrc.Close()

		dstDir, fileName := f.splitAbsPath(remote)

		obj, err := f.directUpload(ctx, uSrc, dstDir, fileName, remote, modTime, overwrite)
		if err == nil {
			return obj, nil
		}
		if !errors.Is(err, errFallbackServerPut) {
			return nil, err
		}
		if directMode == "only" {
			return nil, fmt.Errorf("direct_upload=only: server or storage does not support direct upload: %w", err)
		}

		reader, rErr := uSrc.UploadReader()
		if rErr != nil {
			return nil, rErr
		}
		return f.doServerPut(ctx, reader, uSrc.size, remote, modTime)
	}

	return f.doServerPut(ctx, in, size, remote, modTime)
}

// doServerPut streams the object directly through /api/fs/put using the raw HTTP
// client (avoiding doCFRequest, which discards request bodies on 403 retries).
func (f *Fs) doServerPut(ctx context.Context, in io.Reader, size int64, remote string, modTime time.Time) (fs.Object, error) {
	var body io.Reader = in
	if size == 0 {
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, f.opt.URL+apiPut, body)
	if err != nil {
		return nil, err
	}
	if tok := f.getToken(); tok != "" {
		req.Header.Set("Authorization", tok)
	}
	if f.opt.CfServer != "" {
		f.cfMu.Lock()
		for _, cookie := range f.findCookiesForHost(req.URL.Host) {
			req.AddCookie(cookie)
		}
		f.cfMu.Unlock()
	}
	req.Header.Set("File-Path", url.PathEscape(f.absPath(remote)))
	req.Header.Set("Content-Type", "application/octet-stream")
	if size >= 0 {
		req.Header.Set("Content-Length", strconv.FormatInt(size, 10))
		req.ContentLength = size
	}
	req.Header.Set("last-modified", strconv.FormatInt(modTime.UnixMilli(), 10))

	resp, err := f.srv.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fs.Errorf(ctx, "Failed to close response body: %v", err)
		}
	}()
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var uploadResp struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(bodyBytes, &uploadResp); err != nil {
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("upload failed (http %d): %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
		}
		return nil, err
	}
	if uploadResp.Code != 200 {
		return nil, fmt.Errorf("upload failed: %s", uploadResp.Message)
	}
	return &Object{
		fs:      f,
		remote:  remote,
		size:    size,
		modTime: modTime,
	}, nil
}

// Mkdir creates a directory.
func (f *Fs) Mkdir(ctx context.Context, dir string) error {
	data := map[string]string{
		"path": f.absPath(dir),
	}
	var mkdirResp requestResponse
	return f.doCFRequestMust(ctx, "POST", apiMkdir, data, &mkdirResp)
}

// Rmdir removes an empty directory.
func (f *Fs) Rmdir(ctx context.Context, dir string) error {
	return f.purgeDir(ctx, dir, false)
}

// purgeDir removes the directory.
func (f *Fs) purgeDir(ctx context.Context, dir string, recursive bool) error {
	names := []string{"."}
	data := map[string]interface{}{
		"dir":   f.absPath(dir),
		"names": names,
	}
	var removeResp requestResponse
	return f.doCFRequestMust(ctx, "POST", apiRemove, data, &removeResp)
}

// Object methods.

func (o *Object) Remote() string {
	return o.remote
}

func (o *Object) Size() int64 {
	return o.size
}

func (o *Object) ModTime(ctx context.Context) time.Time {
	return o.modTime
}

func (o *Object) SetModTime(ctx context.Context, t time.Time) error {
	return fs.ErrorCantSetModTime
}

func (o *Object) Hashes() hash.Set {
	return hash.NewHashSet(hash.MD5, hash.SHA1, hash.SHA256)
}

func (o *Object) Storable() bool {
	return true
}

// Open retrieves the download URL (or Transfer.it client_offload) and streams the content.
func (o *Object) Open(ctx context.Context, options ...fs.OpenOption) (io.ReadCloser, error) {
	fullPath := o.fs.absPath(o.remote)
	var getData struct {
		RawURL        string             `json:"raw_url"`
		ClientOffload *clientOffloadInfo `json:"client_offload"`
	}
	if err := o.fs.doAPIJSON(ctx, http.MethodPost, apiGet, map[string]string{
		"path":     fullPath,
		"password": o.fs.opt.MetaPass,
	}, nil, &getData); err != nil {
		return nil, err
	}

	if getData.ClientOffload != nil && strings.EqualFold(getData.ClientOffload.Provider, "transferit") {
		fallbackName := o.fs.opt.Enc.FromStandardName(path.Base(o.remote))
		rc, err := o.fs.openTransferItOffload(ctx, getData.ClientOffload, fallbackName, o.size, options...)
		if err == nil || getData.RawURL == "" || ctx.Err() != nil {
			return rc, err
		}
		// Direct Transfer.it access failed (rate limit, expired link, ...): fall back to OpenList's own link.
		fs.Debugf(o, "Transfer.it direct download failed, falling back to OpenList link: %v", err)
	}

	downloadURL := getData.RawURL
	var extraHeaders http.Header
	if o.fs.opt.UseLinkAPI {
		var linkData struct {
			URL    string      `json:"url"`
			Header http.Header `json:"header"`
		}
		if err := o.fs.doAPIJSON(ctx, http.MethodPost, apiLink, map[string]string{
			"path": fullPath,
		}, nil, &linkData); err == nil && linkData.URL != "" {
			downloadURL = linkData.URL
			extraHeaders = linkData.Header
		}
	}
	if downloadURL == "" {
		return nil, errors.New("failed to open object: empty download URL")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return nil, err
	}
	for k, vals := range extraHeaders {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	fs.FixRangeOption(options, o.size)
	fs.OpenOptionAddHTTPHeaders(req.Header, options)
	if o.size == 0 {
		delete(req.Header, "Range")
	}

	var response *http.Response
	apiBase, apiErr := url.Parse(o.fs.opt.URL)
	targetURL, urlErr := url.Parse(downloadURL)
	if apiErr == nil && urlErr == nil && targetURL.Host != "" && targetURL.Host != apiBase.Host {
		// External CDN/storage URL: use isolated directClient so OpenList auth/CF cookies never leak.
		response, err = o.fs.directClient.Do(req)
	} else {
		response, err = o.fs.doCFRequestStream(req)
	}
	if err != nil {
		return nil, err
	}
	if response.StatusCode != 200 && response.StatusCode != 206 {
		_ = response.Body.Close()
		return nil, fmt.Errorf("failed to open object: status code %d", response.StatusCode)
	}
	return response.Body, nil
}

func (o *Object) Update(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) error {
	updated, err := o.fs.put(ctx, in, src, o.remote, true, options...)
	if err != nil {
		return err
	}
	if updatedObj, ok := updated.(*Object); ok {
		o.size = updatedObj.size
		o.modTime = updatedObj.modTime
		o.md5sum = updatedObj.md5sum
		o.sha1sum = updatedObj.sha1sum
		o.sha256sum = updatedObj.sha256sum
	}
	return nil
}

func (o *Object) Remove(ctx context.Context) error {
	dir, name := o.fs.splitAbsPath(o.remote)
	data := map[string]interface{}{
		"dir":   dir,
		"names": []string{name},
	}
	var removeResp requestResponse
	return o.fs.doCFRequestMust(ctx, "POST", apiRemove, data, &removeResp)
}

func (o *Object) Hash(ctx context.Context, ty hash.Type) (string, error) {
	switch ty {
	case hash.MD5:
		return o.md5sum, nil
	case hash.SHA1:
		return o.sha1sum, nil
	case hash.SHA256:
		return o.sha256sum, nil
	default:
		return "", hash.ErrUnsupported
	}
}

func (o *Object) String() string {
	return fmt.Sprintf("AList Object: %s", o.remote)
}

func (f *Fs) Hashes() hash.Set {
	return hash.NewHashSet(hash.MD5, hash.SHA1, hash.SHA256)
}

func (f *Fs) Precision() time.Duration {
	return time.Second
}

func (f *Fs) NewObject(ctx context.Context, remote string) (fs.Object, error) {
	dir := path.Dir(remote)
	entries, err := f.List(ctx, dir)
	if err != nil {
		if errors.Is(err, fs.ErrorDirNotFound) {
			return nil, fs.ErrorObjectNotFound
		}
		return nil, err
	}
	for _, entry := range entries {
		if entry.Remote() == remote {
			if obj, ok := entry.(*Object); ok {
				return obj, nil
			}
		}
	}
	return nil, fs.ErrorObjectNotFound
}

func (f *Fs) String() string {
	return f.name
}

func (f *Fs) sameInstance(src fs.Info) (*Fs, bool) {
	srcFs, ok := src.(*Fs)
	if !ok || srcFs.opt.URL != f.opt.URL {
		return nil, false
	}
	return srcFs, true
}

func (f *Fs) renameFullPath(ctx context.Context, fullPath, newName string) error {
	return f.doAPIJSON(ctx, http.MethodPost, apiRename, map[string]string{
		"path": fullPath,
		"name": newName,
	}, nil, nil)
}

func (f *Fs) moveFullPath(ctx context.Context, srcDir, dstDir, name string) error {
	return f.doAPIJSON(ctx, http.MethodPost, apiMove, map[string]any{
		"src_dir":   srcDir,
		"dst_dir":   dstDir,
		"names":     []string{name},
		"overwrite": true,
	}, nil, nil)
}

// Move moves src to this remote under remote using server-side rename/move.
func (f *Fs) Move(ctx context.Context, src fs.Object, remote string) (fs.Object, error) {
	srcObj, ok := src.(*Object)
	if !ok {
		return nil, fs.ErrorCantMove
	}
	srcFs, ok := f.sameInstance(src.Fs())
	if !ok {
		return nil, fs.ErrorCantMove
	}
	srcDir, srcBase := srcFs.splitAbsPath(srcObj.remote)
	dstDir, dstBase := f.splitAbsPath(remote)
	srcFull := path.Join(srcDir, srcBase)
	dstFull := path.Join(dstDir, dstBase)

	switch {
	case srcFull == dstFull:
		// No-op
	case srcDir == dstDir:
		if err := f.renameFullPath(ctx, srcFull, dstBase); err != nil {
			return nil, err
		}
	case srcBase == dstBase:
		if err := f.moveFullPath(ctx, srcDir, dstDir, srcBase); err != nil {
			return nil, err
		}
	default:
		if err := f.moveFullPath(ctx, srcDir, dstDir, srcBase); err != nil {
			return nil, err
		}
		if err := f.renameFullPath(ctx, path.Join(dstDir, srcBase), dstBase); err != nil {
			return nil, err
		}
	}

	return &Object{
		fs:        f,
		remote:    remote,
		size:      srcObj.size,
		modTime:   srcObj.modTime,
		md5sum:    srcObj.md5sum,
		sha1sum:   srcObj.sha1sum,
		sha256sum: srcObj.sha256sum,
	}, nil
}

// DirMove moves src, srcRemote to this remote at dstRemote using server-side rename/move.
func (f *Fs) DirMove(ctx context.Context, src fs.Fs, srcRemote, dstRemote string) error {
	srcFs, ok := f.sameInstance(src)
	if !ok {
		return fs.ErrorCantDirMove
	}
	srcFull := srcFs.absPath(srcRemote)
	dstFull := f.absPath(dstRemote)
	if srcFull == "/" || dstFull == "/" {
		return fs.ErrorCantDirMove
	}
	if srcFull == dstFull {
		return nil
	}
	srcDir, srcBase := srcFs.splitAbsPath(srcRemote)
	dstDir, dstBase := f.splitAbsPath(dstRemote)

	if srcDir == dstDir {
		return f.renameFullPath(ctx, srcFull, dstBase)
	}
	if err := f.moveFullPath(ctx, srcDir, dstDir, srcBase); err != nil {
		return err
	}
	if srcBase != dstBase {
		return f.renameFullPath(ctx, path.Join(dstDir, srcBase), dstBase)
	}
	return nil
}

// Copy copies src to this remote under remote using server-side copy.
func (f *Fs) Copy(ctx context.Context, src fs.Object, remote string) (fs.Object, error) {
	srcObj, ok := src.(*Object)
	if !ok {
		return nil, fs.ErrorCantCopy
	}
	srcFs, ok := f.sameInstance(src.Fs())
	if !ok {
		return nil, fs.ErrorCantCopy
	}
	srcDir, srcBase := srcFs.splitAbsPath(srcObj.remote)
	dstDir, dstBase := f.splitAbsPath(remote)
	srcFull := path.Join(srcDir, srcBase)
	dstFull := path.Join(dstDir, dstBase)

	if srcFull == dstFull {
		return srcObj, nil
	}
	if srcDir == dstDir && srcBase != dstBase {
		// Same-directory copy+rename cannot be expressed safely without clobbering src.
		return nil, fs.ErrorCantCopy
	}
	if err := f.doAPIJSON(ctx, http.MethodPost, apiCopy, map[string]any{
		"src_dir":   srcDir,
		"dst_dir":   dstDir,
		"names":     []string{srcBase},
		"overwrite": true,
	}, nil, nil); err != nil {
		return nil, err
	}
	if srcBase != dstBase {
		if err := f.renameFullPath(ctx, path.Join(dstDir, srcBase), dstBase); err != nil {
			return nil, err
		}
	}
	return &Object{
		fs:        f,
		remote:    remote,
		size:      srcObj.size,
		modTime:   srcObj.modTime,
		md5sum:    srcObj.md5sum,
		sha1sum:   srcObj.sha1sum,
		sha256sum: srcObj.sha256sum,
	}, nil
}

// Check the interfaces are satisfied.
var (
	_ fs.Fs       = (*Fs)(nil)
	_ fs.Mover    = (*Fs)(nil)
	_ fs.DirMover = (*Fs)(nil)
	_ fs.Copier   = (*Fs)(nil)
	_ fs.Object   = (*Object)(nil)
)

// fetchCloudflare contacts the CF server to obtain cookies (and optionally a user agent)
// for the given targetURL.
func (f *Fs) fetchCloudflare(ctx context.Context, targetURL string) error {
	reqURL := fmt.Sprintf("%s/get-cookies?url=%s", f.opt.CfServer, url.QueryEscape(targetURL))
	resp, err := http.Get(reqURL)
	if err != nil {
		return err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fs.Errorf(ctx, "Failed to close response body in fetchCloudflare: %v", err)
		}
	}()

	// Decode the JSON response into a map.
	// For example, the response might be: {"cf_clearance": "cookie_value"}
	var cookieMap map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&cookieMap); err != nil {
		return err
	}
	if len(cookieMap) == 0 {
		return fmt.Errorf("no cookies received from cf_server")
	}

	// Retrieve the first (and presumably only) cookie from the map.
	var cookieName, cookieValue string
	for k, v := range cookieMap {
		cookieName = k
		cookieValue = v
		break
	}

	// Parse the target URL to extract the host (for use as the cookie domain).
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return err
	}
	host := parsed.Host

	// Set the cookie's expiry to 30 minutes from now.
	expiry := time.Now().Add(30 * time.Minute)

	// Create the cookie with default Domain (the host), Path "/", and the computed expiry.
	cfCookie := &http.Cookie{
		Name:    cookieName,
		Value:   cookieValue,
		Domain:  host,
		Path:    "/",
		Expires: expiry,
	}

	// Save the cookie and its expiry keyed by host.
	f.cfCookies[host] = cfCookie
	f.cfCookieExpiry[host] = expiry

	return nil
}

// fetchUserAgent retrieves the user agent from the CF server's /get-ua endpoint.
// It uses http.DefaultClient because this is a one-off call during initialization.
func (f *Fs) fetchUserAgent(ctx context.Context) error {
	reqURL := fmt.Sprintf("%s/get-ua", f.opt.CfServer)
	req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			fs.Errorf(ctx, "Failed to close response body in fetchUserAgent: %v", err)
		}
	}()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var data struct {
		UserAgent string `json:"user_agent"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal(bodyBytes, &data); err != nil {
		return err
	}
	if data.Error != "" {
		return fmt.Errorf("cfserver error: %s", data.Error)
	}
	f.cfUserAgent = data.UserAgent
	f.opt.UserAgent = data.UserAgent
	return nil
}
