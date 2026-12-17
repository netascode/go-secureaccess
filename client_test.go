package secureaccess

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

// tokenServer starts a server issuing the tokens tok1, tok2, ... and passing
// all other requests to handler. It returns the number of tokens issued.
func tokenServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var auths atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/v2/token" {
			n := auths.Add(1)
			_, _ = w.Write([]byte(`{"access_token":"tok` + strconv.Itoa(int(n)) + `"}`))
			return
		}
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &auths
}

// An expired token is replaced even when retries are disabled.
func TestExpiredTokenRefreshedWithoutRetries(t *testing.T) {
	srv, auths := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer tok1" { // expired
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	})
	client := newTestClient(t, srv.URL) // MaxRetries(0)

	for i := range 3 {
		if _, err := client.Get(context.Background(), "/x"); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if n := auths.Load(); n != 2 {
		t.Errorf("got %d token requests, want 2", n)
	}
}

// A 401 that persists after reauthentication fails the request instead of
// reauthenticating forever.
func TestPersistent401Fails(t *testing.T) {
	srv, auths := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	client := newTestClient(t, srv.URL) // MaxRetries(0)

	res, err := client.Get(context.Background(), "/x")
	if err == nil || res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("got status %d, err %v, want a 401 error", res.StatusCode, err)
	}
	if n := auths.Load(); n != 2 {
		t.Errorf("got %d token requests, want 2", n)
	}
}

// Requests waiting for another request's authentication give up when their
// context is done.
func TestAuthenticationWaitRespectsContext(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/v2/token" {
			<-release
			_, _ = w.Write([]byte(`{"access_token":"t"}`))
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	client := newTestClient(t, srv.URL)

	go func() { _, _ = client.Get(context.Background(), "/a") }() // blocks in authentication
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := client.Get(ctx, "/b")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got err %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("returned after %v, want right after the 100ms deadline", d)
	}
}

func TestHTTPClientOptions(t *testing.T) {
	t.Run("insecure default client", func(t *testing.T) {
		c, err := NewClient("https://x", "k", "s", Insecure(true), RequestTimeout(5*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if !c.HttpClient.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify {
			t.Error("InsecureSkipVerify not set")
		}
		if c.HttpClient.Timeout != 5*time.Second {
			t.Errorf("timeout %v, want 5s", c.HttpClient.Timeout)
		}
	})
	t.Run("custom client with nil transport", func(t *testing.T) {
		hc := &http.Client{}
		if _, err := NewClient("https://x", "k", "s", CustomHttpClient(hc), Insecure(false)); err != nil {
			t.Fatal(err)
		}
		if hc.Transport != nil {
			t.Error("Insecure(false) replaced the nil transport")
		}
		if _, err := NewClient("https://x", "k", "s", CustomHttpClient(hc), Insecure(true)); err != nil {
			t.Fatal(err)
		}
		if tr, ok := hc.Transport.(*http.Transport); !ok || !tr.TLSClientConfig.InsecureSkipVerify {
			t.Errorf("got transport %#v, want an insecure *http.Transport", hc.Transport)
		}
	})
	t.Run("custom transport without TLS config", func(t *testing.T) {
		tr := &http.Transport{}
		if _, err := NewClient("https://x", "k", "s", CustomHttpClient(&http.Client{Transport: tr}), Insecure(true)); err != nil {
			t.Fatal(err)
		}
		if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
			t.Error("InsecureSkipVerify not set")
		}
	})
	t.Run("custom transport of another type", func(t *testing.T) {
		hc := &http.Client{Transport: roundTripperFunc(nil)}
		if _, err := NewClient("https://x", "k", "s", CustomHttpClient(hc), Insecure(true)); err == nil {
			t.Error("got no error")
		}
	})
	t.Run("nil custom client", func(t *testing.T) {
		if _, err := NewClient("https://x", "k", "s", CustomHttpClient(nil), Insecure(true), RequestTimeout(time.Second)); err == nil {
			t.Error("got no error")
		}
	})
	t.Run("user agent", func(t *testing.T) {
		c, err := NewClient("https://x", "k", "s", UserAgent("ua/1"))
		if err != nil {
			t.Fatal(err)
		}
		if c.UserAgent != "ua/1" {
			t.Errorf("got %q", c.UserAgent)
		}
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBackoffDelayFactorValidation(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0.5} {
		if _, err := NewClient("https://x", "k", "s", BackoffDelayFactor(f)); err == nil {
			t.Errorf("BackoffDelayFactor(%v): got no error", f)
		}
	}
	c, err := NewClient("https://x", "k", "s", BackoffDelayFactor(1))
	if err != nil {
		t.Fatal(err)
	}
	if c.BackoffDelayFactor != 1 {
		t.Errorf("got %v", c.BackoffDelayFactor)
	}
}

// Do sends a copy of the request: the caller's request keeps its URL and
// headers. Headers set by the caller are kept, not duplicated, and a body of
// unknown length is sent with a Content-Length.
func TestDoRequestHandling(t *testing.T) {
	type seen struct {
		contentType      []string
		userAgent        string
		contentLength    int64
		transferEncoding []string
		body             string
	}
	var got seen
	srv, _ := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = seen{r.Header.Values("Content-Type"), r.UserAgent(), r.ContentLength, r.TransferEncoding, string(b)}
		_, _ = w.Write([]byte(`{}`))
	})
	client := newTestClient(t, srv.URL)

	// iotest.OneByteReader hides the length from http.NewRequest.
	body := iotest.OneByteReader(strings.NewReader(`{"a":1}`))
	req, err := client.NewReq(context.Background(), "POST", "/x", body)
	if err != nil {
		t.Fatal(err)
	}
	req.HttpReq.Header.Set("Content-Type", "application/merge-patch+json")
	if _, err := client.Do(req); err != nil {
		t.Fatal(err)
	}

	if len(got.contentType) != 1 || got.contentType[0] != "application/merge-patch+json" {
		t.Errorf("server got Content-Type %q, want the caller's only", got.contentType)
	}
	if got.userAgent != client.UserAgent {
		t.Errorf("server got User-Agent %q", got.userAgent)
	}
	if got.contentLength != 7 || len(got.transferEncoding) != 0 || got.body != `{"a":1}` {
		t.Errorf("server got Content-Length %d, Transfer-Encoding %q, body %q", got.contentLength, got.transferEncoding, got.body)
	}
	if h := req.HttpReq.Header.Get("Authorization"); h != "" {
		t.Errorf("caller's request got Authorization %q", h)
	}
	if h := req.HttpReq.Header.Values("Accept"); len(h) != 0 {
		t.Errorf("caller's request got Accept %q", h)
	}
}

// Do on a Reports API path leaves the caller's request URL unchanged.
func TestDoReportsLeavesRequestURL(t *testing.T) {
	srv, _ := newTestServer(t, http.StatusForbidden, "/reports.eu/v2/x")
	client := newTestClient(t, srv.URL)
	req, err := client.NewReq(context.Background(), "GET", "/reports/v2/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(req); err != nil {
		t.Fatal(err)
	}
	if p := req.HttpReq.URL.Path; p != "/reports/v2/x" {
		t.Errorf("caller's request path changed to %q", p)
	}
}

func TestRequestMethods(t *testing.T) {
	var method, body string
	srv, _ := tokenServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		method, body = r.Method, string(b)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	client := newTestClient(t, srv.URL)
	ctx := context.Background()

	tests := []struct {
		name   string
		call   func() (Res, error)
		method string
		body   string
	}{
		{"Get", func() (Res, error) { return client.Get(ctx, "/x") }, "GET", ""},
		{"Post", func() (Res, error) { return client.Post(ctx, "/x", `{"p":1}`) }, "POST", `{"p":1}`},
		{"Put", func() (Res, error) { return client.Put(ctx, "/x", `{"u":1}`) }, "PUT", `{"u":1}`},
		{"Patch", func() (Res, error) { return client.Patch(ctx, "/x", `{"a":1}`) }, "PATCH", `{"a":1}`},
		{"Delete", func() (Res, error) { return client.Delete(ctx, "/x") }, "DELETE", ""},
		{"DeleteWithBody", func() (Res, error) { return client.DeleteWithBody(ctx, "/x", `[1]`) }, "DELETE", `[1]`},
	}
	for _, tt := range tests {
		res, err := tt.call()
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if method != tt.method || body != tt.body || !res.Get("ok").Bool() || res.StatusCode != 200 {
			t.Errorf("%s: server got %s %q, client got %d %s", tt.name, method, body, res.StatusCode, res.Raw)
		}
	}
}

func TestRequestIDOption(t *testing.T) {
	client, _ := NewClient("https://x", "k", "s")
	req, err := client.NewReq(context.Background(), "GET", "/x", nil, RequestID("abc"))
	if err != nil {
		t.Fatal(err)
	}
	if req.RequestID != "abc" {
		t.Errorf("got %q", req.RequestID)
	}
}

func TestRedactPayload(t *testing.T) {
	tests := []struct{ in, want string }{
		{``, ``},
		{`not json`, `not json`},
		{`[1,2]`, `[1,2]`},
		{
			`{"name": "t1", "passphrase": "s3cret", "nested": {"client_secret": "x", "API-Key": 5}, "list": [{"preSharedKey": "k"}], "id": 7}`,
			`{"name":"t1","passphrase":"[REDACTED]","nested":{"client_secret":"[REDACTED]","API-Key":"[REDACTED]"},"list":[{"preSharedKey":"[REDACTED]"}],"id":7}`,
		},
		{`{"auth": {"password": {"value": "p"}}}`, `{"auth":{"password":"[REDACTED]"}}`},
	}
	for _, tt := range tests {
		if got := redactPayload(tt.in); got != tt.want {
			t.Errorf("redactPayload(%s)\n got %s\nwant %s", tt.in, got, tt.want)
		}
	}
}

func TestJitter(t *testing.T) {
	for _, d := range []time.Duration{0, 2 * time.Second, 30 * time.Second} {
		spread := max(d/5, time.Second)
		for range 100 {
			if j := jitter(d); j < d || j >= d+spread {
				t.Fatalf("jitter(%v) = %v, want in [%v, %v)", d, j, d, d+spread)
			}
		}
	}
}

func TestIsRetryableStatus(t *testing.T) {
	for code, want := range map[int]bool{200: false, 400: false, 401: false, 404: false, 429: true, 500: true, 503: true, 599: true} {
		if got := isRetryableStatus(code); got != want {
			t.Errorf("isRetryableStatus(%d) = %v, want %v", code, got, want)
		}
	}
}

// The insecure option affects the TLS handshake with a self-signed server.
func TestInsecureConnectsToSelfSigned(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"t"}`))
	}))
	t.Cleanup(srv.Close)

	strict, _ := NewClient(srv.URL, "k", "s", MaxRetries(0))
	if err := strict.Authenticate(context.Background(), ""); err == nil {
		t.Error("strict client: got no TLS error")
	}
	insecure, _ := NewClient(srv.URL, "k", "s", MaxRetries(0), Insecure(true))
	if err := insecure.Authenticate(context.Background(), ""); err != nil {
		t.Errorf("insecure client: %v", err)
	}
}
