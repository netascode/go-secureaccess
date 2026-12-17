// Package secureaccess is a Cisco Secure Access REST client library for Go.
package secureaccess

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
	"golang.org/x/time/rate"
)

const (
	DefaultMaxRetries           int     = 3
	DefaultBackoffMinDelay      int     = 2
	DefaultBackoffMaxDelay      int     = 60
	DefaultBackoffDelayFactor   float64 = 3
	DefaultMaxAPICallsPerSecond int     = 5
	DefaultMaxRateLimitRetries  int     = 10
	// MaxRetryAfterDelay is the longest Retry-After the client waits for.
	MaxRetryAfterDelay time.Duration = 5 * time.Minute
)

// Client is an HTTP Secure Access client.
// Use secureaccess.NewClient to initiate a client. A Client is safe for
// concurrent use and must not be copied: share the *Client returned by
// NewClient instead.
type Client struct {
	// HttpClient is the *http.Client used for API requests.
	HttpClient *http.Client
	// url is the Secure Access API gateway, eg. https://api.sse.cisco.com
	url string
	// key is the Secure Access API key
	key string
	// secret is the Secure Access API secret
	secret string
	// accessToken is the current access token
	accessToken string
	// userAgent is the HTTP User-Agent string
	UserAgent string

	// MaxRetries is the maximum number of retries
	MaxRetries int
	// MaxRateLimitRetries is the maximum number of retries of a request
	// rejected by rate limiting (429 with Retry-After). These retries do not
	// count toward MaxRetries.
	MaxRateLimitRetries int
	// BackoffMinDelay is the minimum delay between two retries (in seconds)
	BackoffMinDelay int
	// BackoffMaxDelay is the maximum delay between two retries (in seconds)
	BackoffMaxDelay int
	// BackoffDelayFactor is the backoff delay factor (multiplier for exponential backoff)
	BackoffDelayFactor float64

	// authenticationMutex guards accessToken.
	authenticationMutex sync.RWMutex
	// authSem lets one authentication run at a time. It is a channel rather
	// than a mutex, so that requests waiting for it can give up when their
	// context is done.
	authSem chan struct{}
	// expirationTime is the timestamp of the authentication token expiration
	// Token expiration time is one hour by default. Not tracking this explicitly.
	// Refresh will happen after failed request
	// expirationTime time.Time

	// configErrs collects validation errors raised by modifiers.
	configErrs []error

	// gate makes sure that either readers or writers are active at a time.
	gate *modeGate

	// limiter paces outgoing API requests to routes whose per-second limit is
	// not known yet. Authentication requests are not paced.
	limiter *rate.Limiter

	// routes holds the rate limit state of each API route.
	routes *routeRegistry

	// reports holds the Reports API prefix discovered by the first successful
	// /reports request.
	reports *reportsPrefix
}

// NewClient creates a new Secure Access HTTP client.
// Pass modifiers in to modify the behavior of the client, e.g.
//
//	client, _ := NewClient("https://api.sse.cisco.com", "key", "secret", RequestTimeout(120*time.Second), MaxRetries(5))
func NewClient(url, key, secret string, mods ...func(*Client)) (*Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: false}
	tr.Proxy = http.ProxyFromEnvironment

	httpClient := http.Client{
		Timeout:   60 * time.Second,
		Transport: tr,
	}

	client := &Client{
		HttpClient:          &httpClient,
		url:                 strings.TrimRight(url, "/"),
		UserAgent:           "go-secureaccess netascode",
		key:                 key,
		secret:              secret,
		MaxRetries:          DefaultMaxRetries,
		MaxRateLimitRetries: DefaultMaxRateLimitRetries,
		BackoffMinDelay:     DefaultBackoffMinDelay,
		BackoffMaxDelay:     DefaultBackoffMaxDelay,
		BackoffDelayFactor:  DefaultBackoffDelayFactor,
		limiter:             rate.NewLimiter(rate.Limit(DefaultMaxAPICallsPerSecond), 1),
		routes:              newRouteRegistry(),
		gate:                newModeGate(),
		reports:             &reportsPrefix{},
		authSem:             make(chan struct{}, 1),
	}

	// Apply all modifiers to the client before performing cross-field validation.
	for _, mod := range mods {
		mod(client)
	}

	// Cross-field validation.
	if client.BackoffMinDelay > client.BackoffMaxDelay {
		client.configErrs = append(client.configErrs, fmt.Errorf(
			"BackoffMinDelay (%d) must not be greater than BackoffMaxDelay (%d)",
			client.BackoffMinDelay, client.BackoffMaxDelay))
	}

	if len(client.configErrs) > 0 {
		errs := errors.Join(client.configErrs...)
		client.configErrs = nil
		return nil, fmt.Errorf("invalid client configuration: %w", errs)
	}

	return client, nil
}

// CustomHttpClient replaces the default HTTP client with a custom one. Options
// passed after it, such as Insecure and RequestTimeout, modify httpClient.
func CustomHttpClient(httpClient *http.Client) func(*Client) {
	return func(client *Client) {
		if httpClient == nil {
			client.configErrs = append(client.configErrs,
				fmt.Errorf("CustomHttpClient: HTTP client must not be nil"))
			return
		}
		client.HttpClient = httpClient
	}
}

// Insecure determines if insecure https connections are allowed. Default value is false.
// With a custom HTTP client, its Transport must be nil or an *http.Transport.
func Insecure(x bool) func(*Client) {
	return func(client *Client) {
		if client.HttpClient == nil {
			return // reported by CustomHttpClient
		}
		switch tr := client.HttpClient.Transport.(type) {
		case *http.Transport:
			if tr.TLSClientConfig == nil {
				tr.TLSClientConfig = &tls.Config{}
			}
			tr.TLSClientConfig.InsecureSkipVerify = x
		case nil:
			// A nil Transport means http.DefaultTransport, which verifies
			// certificates.
			if !x {
				return
			}
			def, ok := http.DefaultTransport.(*http.Transport)
			if !ok {
				client.configErrs = append(client.configErrs, fmt.Errorf(
					"Insecure: http.DefaultTransport is a %T, not an *http.Transport", http.DefaultTransport))
				return
			}
			insecure := def.Clone()
			insecure.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			client.HttpClient.Transport = insecure
		default:
			client.configErrs = append(client.configErrs, fmt.Errorf(
				"Insecure: the HTTP client's Transport is a %T, not an *http.Transport", tr))
		}
	}
}

// RequestTimeout modifies the HTTP request timeout from the default of 60 seconds.
func RequestTimeout(x time.Duration) func(*Client) {
	return func(client *Client) {
		if client.HttpClient == nil {
			return // reported by CustomHttpClient
		}
		client.HttpClient.Timeout = x
	}
}

// UserAgent modifies the HTTP user agent string. Default value is 'go-secureaccess netascode'.
func UserAgent(x string) func(*Client) {
	return func(client *Client) {
		client.UserAgent = x
	}
}

// MaxRetries modifies the maximum number of retries from the default of 3.
// A value of 0 disables retries.
func MaxRetries(x int) func(*Client) {
	return func(client *Client) {
		if x < 0 {
			client.configErrs = append(client.configErrs,
				fmt.Errorf("MaxRetries must be >= 0, got %d", x))
			return
		}
		client.MaxRetries = x
	}
}

// MaxRateLimitRetries modifies the maximum number of retries of a request
// rejected by rate limiting (429 with Retry-After) from the default of 10.
// A value of 0 disables these retries.
func MaxRateLimitRetries(x int) func(*Client) {
	return func(client *Client) {
		if x < 0 {
			client.configErrs = append(client.configErrs,
				fmt.Errorf("MaxRateLimitRetries must be >= 0, got %d", x))
			return
		}
		client.MaxRateLimitRetries = x
	}
}

// BackoffMinDelay modifies the minimum delay between two retries, in seconds,
// from the default of 2. A value of 0 retries without delay.
func BackoffMinDelay(x int) func(*Client) {
	return func(client *Client) {
		if x < 0 {
			client.configErrs = append(client.configErrs,
				fmt.Errorf("BackoffMinDelay must be >= 0 seconds, got %d", x))
			return
		}
		client.BackoffMinDelay = x
	}
}

// BackoffMaxDelay modifies the maximum delay between two retries, in seconds,
// from the default of 60. It must not be smaller than BackoffMinDelay.
func BackoffMaxDelay(x int) func(*Client) {
	return func(client *Client) {
		if x < 0 {
			client.configErrs = append(client.configErrs,
				fmt.Errorf("BackoffMaxDelay must be >= 0 seconds, got %d", x))
			return
		}
		client.BackoffMaxDelay = x
	}
}

// BackoffDelayFactor modifies the backoff delay factor from the default of 3.
// It must be >= 1: a smaller factor would make each successive retry wait less
// than the one before it.
func BackoffDelayFactor(x float64) func(*Client) {
	return func(client *Client) {
		if math.IsNaN(x) || math.IsInf(x, 0) || x < 1 {
			client.configErrs = append(client.configErrs,
				fmt.Errorf("BackoffDelayFactor must be a finite number >= 1, got %v", x))
			return
		}
		client.BackoffDelayFactor = x
	}
}

// NewReq creates a new Req request for this client.
//
// The context governs the entire lifetime of the request once it is passed to
// Do: connection setup, rate limiting, retries and backoff, and reading the
// response body. Do takes its context from the request, so ctx must outlive the
// Do call.
func (client *Client) NewReq(ctx context.Context, method, uri string, body io.Reader, mods ...func(*Req)) (Req, error) {
	httpReq, err := http.NewRequestWithContext(ctx, method, client.url+uri, body)
	if err != nil {
		return Req{}, fmt.Errorf("failed to create %s request: %w", method, err)
	}
	req := Req{
		HttpReq:    httpReq,
		LogPayload: true,
	}

	for _, mod := range mods {
		mod(&req)
	}

	if req.RequestID == "" {
		req.RequestID = generateRequestID(8)
	}

	return req, nil
}

// Do makes a request.
// Requests for Do are built outside of the client, e.g.
//
//	req, err := client.NewReq(ctx, "GET", "/policies/v2/rules", nil)
//	res, err := client.Do(req)
//
// Like http.Client.Do, the context comes from the request rather than from a
// separate parameter, so there is only ever one context in play. Do reads and
// closes the request body, and otherwise leaves req.HttpReq unchanged: it
// sends a copy.
//
// Read requests (GET, HEAD, OPTIONS) and write requests never run at the same
// time (see modeGate).
func (client *Client) Do(req Req) (Res, error) {
	if req.HttpReq == nil {
		return Res{}, fmt.Errorf("invalid request: HttpReq is nil, use Client.NewReq to build a request")
	}

	ctx := req.HttpReq.Context()

	// Retain the request body across multiple attempts.
	var body []byte
	if req.HttpReq.Body != nil {
		var err error
		body, err = io.ReadAll(req.HttpReq.Body)
		_ = req.HttpReq.Body.Close()
		if err != nil {
			return Res{}, fmt.Errorf("failed to read request body: %w", err)
		}
	}

	// Work on a copy, so that the caller's request is not modified.
	req.HttpReq = req.HttpReq.Clone(ctx)

	if err := client.Authenticate(ctx, ""); err != nil {
		return Res{}, err
	}

	setDefaultHeader(req.HttpReq.Header, "Content-Type", "application/json")
	setDefaultHeader(req.HttpReq.Header, "Accept", "application/json")
	setDefaultHeader(req.HttpReq.Header, "User-Agent", client.UserAgent)

	mode := gateModeOf(req.HttpReq.Method)
	release, err := client.gate.acquire(ctx, mode)
	if err != nil {
		return Res{RequestID: req.RequestID}, fmt.Errorf("waiting for %s access: %w", mode, err)
	}
	defer release()

	if isReportsPath(req.HttpReq.URL.Path) {
		return client.doReports(ctx, req, body)
	}

	return client.doWithRetries(ctx, req, body)
}

// doWithRetries sends the request, retrying and reauthenticating as needed.
// The returned Res carries the HTTP status code of the last response in
// StatusCode, or 0 if no response was received, and the request ID.
func (client *Client) doWithRetries(ctx context.Context, req Req, body []byte) (Res, error) {
	// Save current auth token. In case of 401, we can check if the token has changed in the meantime
	accessToken, err := client.currentToken(ctx)
	if err != nil {
		return Res{RequestID: req.RequestID}, err
	}
	req.HttpReq.Header.Set("Authorization", "Bearer "+accessToken)
	reauthenticated := false

	key := req.RateLimitKey
	if key == "" {
		key = routeKey(req.HttpReq.URL.Path)
	}
	bucket := client.routes.get(key)

	var res Res
	rateLimitRetries := 0

	for attempts := 0; ; attempts++ {
		httpRes, probe, err := client.do(ctx, req, body, bucket)
		if err != nil {
			if probe {
				bucket.endProbe(0, nil)
			}
			if ok := client.backoff(ctx, attempts); !ok {
				log.Printf("[ERROR] [ReqID: %s] HTTP Connection error occurred: %+v", req.RequestID, err)
				log.Printf("[DEBUG] [ReqID: %s] Exit from Do method", req.RequestID)
				return Res{RequestID: req.RequestID}, err
			} else {
				log.Printf("[ERROR] [ReqID: %s] HTTP Connection failed: %s, retries: %v", req.RequestID, err, attempts)
				continue
			}
		}

		// Update the route before reading the body, so requests waiting for
		// this one are released (or held) as soon as possible.
		bucket.observe(httpRes.StatusCode, httpRes.Header)
		if probe {
			bucket.endProbe(httpRes.StatusCode, httpRes.Header)
		}

		bodyBytes, err := io.ReadAll(httpRes.Body)
		_ = httpRes.Body.Close()
		if err != nil {
			if ok := client.backoff(ctx, attempts); !ok {
				log.Printf("[ERROR] [ReqID: %s] Cannot decode response body: %+v", req.RequestID, err)
				log.Printf("[DEBUG] [ReqID: %s] Exit from Do method", req.RequestID)
				return Res{RequestID: req.RequestID}, err
			} else {
				log.Printf("[ERROR] [ReqID: %s] Cannot decode response body: %s, retries: %v", req.RequestID, err, attempts)
				continue
			}
		}

		res = Res{
			Result:     gjson.ParseBytes(bodyBytes),
			StatusCode: httpRes.StatusCode,
			RequestID:  req.RequestID,
		}

		log.Printf("[DEBUG] [ReqID: %s] HTTP Response Headers (StatusCode %d): %s", req.RequestID, httpRes.StatusCode, formatHeaders(httpRes.Header))
		if req.LogPayload {
			log.Printf("[DEBUG] [ReqID: %s] HTTP Response (StatusCode %d): %s", req.RequestID, httpRes.StatusCode, redactPayload(res.Raw))
		}

		if httpRes.StatusCode >= 200 && httpRes.StatusCode <= 299 {
			log.Printf("[DEBUG] [ReqID: %s] Exit from Do method", req.RequestID)
			break
		}

		// Rate limited: observe holds every request to this route until
		// Retry-After, as retrying earlier only extends the block. These
		// retries have their own budget and do not count toward MaxRetries.
		if wait, ok := retryAfter(httpRes.Header); ok && httpRes.StatusCode == http.StatusTooManyRequests {
			if wait > MaxRetryAfterDelay {
				log.Printf("[ERROR] [ReqID: %s] HTTP Request failed: StatusCode %v, Retry-After %v exceeds maximum of %v", req.RequestID, httpRes.StatusCode, wait, MaxRetryAfterDelay)
				return res, fmt.Errorf("HTTP Request failed: StatusCode %v, Retry-After %v exceeds maximum of %v", httpRes.StatusCode, wait, MaxRetryAfterDelay)
			}
			if rateLimitRetries >= client.MaxRateLimitRetries {
				log.Printf("[ERROR] [ReqID: %s] HTTP Request failed: StatusCode %v, rate limit retries exhausted (%d)", req.RequestID, httpRes.StatusCode, rateLimitRetries)
				return res, fmt.Errorf("HTTP Request failed: StatusCode %v, rate limit retries exhausted (%d)", httpRes.StatusCode, rateLimitRetries)
			}
			rateLimitRetries++
			log.Printf("[WARNING] [ReqID: %s] HTTP Request rate limited: rate limit retries %v, holding route %s for %v (Retry-After: %q)", req.RequestID, rateLimitRetries, bucket.key, wait, httpRes.Header.Get("Retry-After"))
			attempts-- // not a MaxRetries attempt
			continue
		}

		// Expired token: the client does not track token expiry, so a 401 is
		// what triggers a refresh. The first refresh of a request does not
		// count toward MaxRetries, so that even with MaxRetries(0) an expired
		// token is replaced instead of failing every later request.
		if httpRes.StatusCode == http.StatusUnauthorized && (!reauthenticated || attempts < client.MaxRetries) {
			log.Printf("[DEBUG] [ReqID: %s] Invalid session detected. Reauthenticating...", req.RequestID)
			if err := client.Authenticate(ctx, accessToken); err != nil {
				log.Printf("[ERROR] [ReqID: %s] HTTP Request failed: StatusCode 401: reauthentication failed: %s", req.RequestID, err)
				return res, fmt.Errorf("HTTP Request failed: StatusCode 401: reauthentication failed: %w", err)
			}
			if !reauthenticated {
				reauthenticated = true
				attempts-- // not a MaxRetries attempt
			}
			// Save authentication token in case next 401 is received
			accessToken, err = client.currentToken(ctx)
			if err != nil {
				return res, err
			}
			req.HttpReq.Header.Set("Authorization", "Bearer "+accessToken)
			continue
		}

		// Check the retry budget only; each branch below does its own waiting.
		if attempts >= client.MaxRetries {
			log.Printf("[ERROR] [ReqID: %s] HTTP Request failed: StatusCode %v", req.RequestID, httpRes.StatusCode)
			log.Printf("[DEBUG] [ReqID: %s] Exit from Do method", req.RequestID)
			return res, fmt.Errorf("HTTP Request failed: StatusCode %v", httpRes.StatusCode)
		} else if isRetryableStatus(httpRes.StatusCode) {
			if wait, ok := retryAfter(httpRes.Header); ok {
				if wait > MaxRetryAfterDelay {
					log.Printf("[ERROR] [ReqID: %s] HTTP Request failed: StatusCode %v, Retry-After %v exceeds maximum of %v", req.RequestID, httpRes.StatusCode, wait, MaxRetryAfterDelay)
					return res, fmt.Errorf("HTTP Request failed: StatusCode %v, Retry-After %v exceeds maximum of %v", httpRes.StatusCode, wait, MaxRetryAfterDelay)
				}
				wait = jitter(wait)
				log.Printf("[WARNING] [ReqID: %s] HTTP Request failed: retries %v, StatusCode %v, waiting %v (Retry-After: %q)", req.RequestID, attempts, httpRes.StatusCode, wait, httpRes.Header.Get("Retry-After"))
				if !sleepCtx(ctx, wait) {
					return res, fmt.Errorf("HTTP Request failed: %w", ctx.Err())
				}
			} else {
				if !client.backoff(ctx, attempts) {
					return res, fmt.Errorf("HTTP Request failed: %w", ctx.Err())
				}
			}
			continue
		}

		// In case any previous conditions don't `continue`, return error
		log.Printf("[ERROR] [ReqID: %s] HTTP Request failed: StatusCode %v", req.RequestID, httpRes.StatusCode)
		log.Printf("[DEBUG] [ReqID: %s] Exit from Do method", req.RequestID)
		return res, fmt.Errorf("HTTP Request failed: StatusCode %v", httpRes.StatusCode)

	}
	return res, nil
}

// do sends req once the route allows it. probe reports that it is the single
// request sent after a hold; the caller must then call bucket.endProbe.
func (client *Client) do(ctx context.Context, req Req, body []byte, bucket *routeBucket) (res *http.Response, probe bool, err error) {
	probe, err = bucket.wait(ctx, client.limiter)
	if err != nil {
		return nil, false, fmt.Errorf("rate limiter: %w", err)
	}

	// A fresh body for each attempt, with its length known, so that it is not
	// sent chunked.
	if len(body) == 0 {
		req.HttpReq.Body = http.NoBody
		req.HttpReq.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
	} else {
		req.HttpReq.Body = io.NopCloser(bytes.NewReader(body))
		req.HttpReq.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	req.HttpReq.ContentLength = int64(len(body))

	if req.LogPayload {
		log.Printf("[DEBUG] [ReqID: %s] HTTP Request: %s, %s, %s", req.RequestID, req.HttpReq.Method, req.HttpReq.URL, redactPayload(string(body)))
	} else {
		log.Printf("[DEBUG] [ReqID: %s] HTTP Request: %s, %s", req.RequestID, req.HttpReq.Method, req.HttpReq.URL)
	}

	res, err = client.HttpClient.Do(req.HttpReq)
	return res, probe, err
}

// Get makes a GET request and returns a GJSON result.
// It does the exact request it is told to do, without pagination.
func (client *Client) Get(ctx context.Context, path string, mods ...func(*Req)) (Res, error) {
	return client.get(ctx, path, mods...)
}

// GetAllWithPaginator makes GET requests with the given Paginator, built by one
// of the New*Pagination constructors, and returns all items as a single plain
// JSON array. An empty collection returns []. An error is returned when the
// items cannot be found in the response. A nil Paginator disables pagination:
// a single request is made and its response must be a plain array, otherwise
// an error is returned.
//
// Read access is held for all pages, so no write request runs between them.
// The Paginator must therefore not make write requests: they would fail.
func (client *Client) GetAllWithPaginator(ctx context.Context, path string, paginate Paginator, mods ...func(*Req)) (Res, error) {
	release, err := client.gate.acquire(ctx, modeRead)
	if err != nil {
		return Res{}, fmt.Errorf("waiting for read access: %w", err)
	}
	defer release()
	// The page requests run under this read access, instead of waiting for
	// their own (and possibly behind a write that waits for this one).
	ctx = client.gate.withHold(ctx, modeRead)

	// Track all page requests under a single ID. Prepending builds a new slice,
	// so the caller's mods are never modified, and a RequestID passed by the
	// caller comes later and wins.
	mods = append([]func(*Req){RequestID(generateRequestID(8))}, mods...)

	if paginate == nil {
		res, err := client.get(ctx, path, mods...)
		if err != nil {
			return res, err
		}
		if !res.IsArray() {
			return res, fmt.Errorf("unexpected non-array response (type %s)", res.Type)
		}
		return res, nil
	}

	return paginate(ctx, client, path, mods...)
}

// get makes a GET request and returns a GJSON result.
// It does the exact request it is told to do.
// Results will be the raw data structure as returned by the API.
func (client *Client) get(ctx context.Context, path string, mods ...func(*Req)) (Res, error) {
	req, err := client.NewReq(ctx, "GET", path, nil, mods...)
	if err != nil {
		return Res{}, err
	}
	return client.Do(req)
}

// Delete makes a DELETE request.
func (client *Client) Delete(ctx context.Context, path string, mods ...func(*Req)) (Res, error) {
	req, err := client.NewReq(ctx, "DELETE", path, nil, mods...)
	if err != nil {
		return Res{}, err
	}
	return client.Do(req)
}

// DeleteWithBody makes a DELETE request with a request body.
func (client *Client) DeleteWithBody(ctx context.Context, path, data string, mods ...func(*Req)) (Res, error) {
	req, err := client.NewReq(ctx, "DELETE", path, strings.NewReader(data), mods...)
	if err != nil {
		return Res{}, err
	}
	return client.Do(req)
}

// Post makes a POST request and returns a GJSON result.
func (client *Client) Post(ctx context.Context, path, data string, mods ...func(*Req)) (Res, error) {
	req, err := client.NewReq(ctx, "POST", path, strings.NewReader(data), mods...)
	if err != nil {
		return Res{}, err
	}
	return client.Do(req)
}

// Put makes a PUT request and returns a GJSON result.
func (client *Client) Put(ctx context.Context, path, data string, mods ...func(*Req)) (Res, error) {
	req, err := client.NewReq(ctx, "PUT", path, strings.NewReader(data), mods...)
	if err != nil {
		return Res{}, err
	}
	return client.Do(req)
}

// Patch makes a PATCH request and returns a GJSON result.
func (client *Client) Patch(ctx context.Context, path, data string, mods ...func(*Req)) (Res, error) {
	req, err := client.NewReq(ctx, "PATCH", path, strings.NewReader(data), mods...)
	if err != nil {
		return Res{}, err
	}
	return client.Do(req)
}

// AccessToken returns the current token
func (client *Client) AccessToken() string {
	client.authenticationMutex.RLock()
	defer client.authenticationMutex.RUnlock()

	return client.accessToken
}

// Authenticate assures the token is there and is valid.
// currentAccessToken is the token used in the request. This helps to
// determine, if accessToken needs refreshing or has already been refreshed by other thread.
// currentAccessToken can be an empty string.
//
// One authentication runs at a time. Callers waiting for it, like the one
// running it, return when ctx is done.
func (client *Client) Authenticate(ctx context.Context, currentAccessToken string) error {
	// Fast path: a token is present and the caller did not report it invalid.
	if currentAccessToken == "" && client.AccessToken() != "" {
		return nil
	}

	select {
	case client.authSem <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("authentication: %w", ctx.Err())
	}
	defer func() { <-client.authSem }()

	client.authenticationMutex.Lock()
	if client.accessToken != "" && (currentAccessToken == "" || currentAccessToken != client.accessToken) {
		// Present and not reported invalid, or already refreshed by
		// another request while this one waited: nothing to do.
		client.authenticationMutex.Unlock()
		return nil
	}
	// No accessToken or current accessToken is invalid - do the authentication
	// Whatever we have is invalid, so clear it before attempting authentication
	client.accessToken = ""
	client.authenticationMutex.Unlock()

	token, err := client.requestToken(ctx)
	if err != nil {
		return err
	}
	client.authenticationMutex.Lock()
	client.accessToken = token
	client.authenticationMutex.Unlock()
	return nil
}

// currentToken returns the access token, authenticating first if there is
// none, e.g. because another request's authentication failed or is running.
func (client *Client) currentToken(ctx context.Context) (string, error) {
	for {
		if token := client.AccessToken(); token != "" {
			return token, nil
		}
		if err := client.Authenticate(ctx, ""); err != nil {
			return "", err
		}
	}
}

// requestToken requests a new access token, retrying as configured.
func (client *Client) requestToken(ctx context.Context) (string, error) {
	body := strings.NewReader("grant_type=client_credentials")
	req, err := client.NewReq(ctx, "POST", "/auth/v2/token", body, NoLogPayload)
	if err != nil {
		log.Printf("[ERROR] Authentication failed: %v", err)
		return "", err
	}
	req.HttpReq.Header.Set("User-Agent", client.UserAgent)
	req.HttpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.HttpReq.Header.Set("Accept", "application/json")
	req.HttpReq.SetBasicAuth(client.key, client.secret)

	for attempts := 0; ; attempts++ {
		req.HttpReq.Body, err = req.HttpReq.GetBody()
		if err != nil {
			return "", err
		}
		httpRes, err := client.HttpClient.Do(req.HttpReq)
		if err != nil {
			if !client.backoff(ctx, attempts) {
				log.Printf("[ERROR] Authentication failed: HTTP Connection error occurred: %+v", err)
				return "", fmt.Errorf("authentication failed: %w", err)
			}
			log.Printf("[ERROR] Authentication failed: HTTP Connection failed: %s, retries: %v", err, attempts)
			continue
		}
		bodyBytes, _ := io.ReadAll(httpRes.Body)
		_ = httpRes.Body.Close()

		if httpRes.StatusCode == 200 {
			token := gjson.GetBytes(bodyBytes, "access_token").String()
			if token == "" {
				return "", fmt.Errorf("authentication failed: access token not found in response")
			}
			// Token expiration time is one hour by default. Not tracking this
			// explicitly: a 401 triggers the refresh (see doWithRetries).
			log.Printf("[DEBUG] Authentication successful")
			return token, nil
		}

		if attempts >= client.MaxRetries {
			log.Printf("[ERROR] Authentication failed: retries: %v, StatusCode %v, response body: %s", attempts, httpRes.StatusCode, string(bodyBytes))
			return "", fmt.Errorf("authentication failed: retries: %v, statuscode: %v, response body: %s", attempts, httpRes.StatusCode, string(bodyBytes))
		} else if isRetryableStatus(httpRes.StatusCode) {
			if wait, ok := retryAfter(httpRes.Header); ok {
				if wait > MaxRetryAfterDelay {
					log.Printf("[ERROR] Authentication failed: StatusCode %v, Retry-After %v exceeds maximum of %v", httpRes.StatusCode, wait, MaxRetryAfterDelay)
					return "", fmt.Errorf("authentication failed: statuscode: %v, Retry-After %v exceeds maximum of %v", httpRes.StatusCode, wait, MaxRetryAfterDelay)
				}
				// Never retry immediately: wait at least the minimum backoff delay.
				wait = max(wait, time.Duration(client.BackoffMinDelay)*time.Second)
				log.Printf("[WARNING] Authentication failed: retries: %v, StatusCode %v, waiting %v (Retry-After: %q)", attempts, httpRes.StatusCode, wait, httpRes.Header.Get("Retry-After"))
				if !sleepCtx(ctx, wait) {
					return "", fmt.Errorf("authentication: %w", ctx.Err())
				}
			} else {
				if !client.backoff(ctx, attempts) {
					return "", fmt.Errorf("authentication: %w", ctx.Err())
				}
			}
			continue
		}

		log.Printf("[ERROR] Authentication failed: retries: %v, StatusCode %v, response body: %s", attempts, httpRes.StatusCode, string(bodyBytes))
		return "", fmt.Errorf("authentication failed: retries: %v, statuscode: %v, response body: %s", attempts, httpRes.StatusCode, string(bodyBytes))
	}
}

// backoff waits following an exponential backoff algorithm.
// It reports whether the caller should retry: false means the retry budget is
// exhausted, or ctx was cancelled before or during the wait.
func (client *Client) backoff(ctx context.Context, attempts int) bool {
	log.Printf("[DEBUG] Beginning backoff method: attempt %v of %v", attempts, client.MaxRetries)
	if attempts >= client.MaxRetries {
		log.Printf("[DEBUG] Exit from backoff method with return value false")
		return false
	}

	// Do not start a wait that is already pointless.
	if err := ctx.Err(); err != nil {
		log.Printf("[DEBUG] Exit from backoff method with return value false: %v", err)
		return false
	}

	minDelay := time.Duration(client.BackoffMinDelay) * time.Second
	maxDelay := time.Duration(client.BackoffMaxDelay) * time.Second

	min := float64(minDelay)
	backoff := min * math.Pow(client.BackoffDelayFactor, float64(attempts))
	if backoff > float64(maxDelay) {
		backoff = float64(maxDelay)
	}
	backoff = (rand.Float64()/2+0.5)*(backoff-min) + min
	backoffDuration := time.Duration(backoff)
	log.Printf("[TRACE] Starting sleeping for %v", backoffDuration.Round(time.Second))

	if sleepCtx(ctx, backoffDuration) {
		log.Printf("[DEBUG] Exit from backoff method with return value true")
		return true
	}
	log.Printf("[DEBUG] Exit from backoff method with return value false: %v", ctx.Err())
	return false
}
