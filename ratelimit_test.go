package secureaccess

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func TestRouteKey(t *testing.T) {
	tests := []struct {
		path, want string
	}{
		{"/deployments/v2/sites", "/deployments/v2/sites"},
		{"/deployments/v2/sites/123", "/deployments/v2/sites"},
		{"/policies/v2/objects/networkObjects/9f8e7d6c-1234-4abc-8def-0123456789ab", "/policies/v2/objects/networkObjects"},
		{"/deployments/v2/ztna/profiles/123/userMappings", "/deployments/v2/ztna/profiles/*/userMappings"},
		{"/deployments/v2/ztna/profiles/default-profile/userMappings", "/deployments/v2/ztna/profiles/*/userMappings"},
		{"/deployments/v2/ztna/profiles/default-profile/privateSteering/destinations/42", "/deployments/v2/ztna/profiles/*/privateSteering/destinations"},
		{"/deployments/v2/ztna/profiles/123", "/deployments/v2/ztna/profiles"},
		{"/deployments/v2/deviceSettings/SWGEnabled/list", "/deployments/v2/deviceSettings/SWGEnabled/list"},
		{"/reports.eu/v2/categories", "/reports.eu/v2/categories"},
		{"/deployments/v2/networks/ipv6", "/deployments/v2/networks/ipv6"},
		{"/policies/v2/applications/o365/rules", "/policies/v2/applications/o365/rules"},
		{"/deployments/v2/roamingcomputers/a1b2c3d4e5", "/deployments/v2/roamingcomputers"},
	}
	for _, tt := range tests {
		if got := routeKey(tt.path); got != tt.want {
			t.Errorf("routeKey(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

// rateLimitServer starts a server that authenticates every token request and
// answers all other requests with handler, recording when each request
// arrived.
type rateLimitServer struct {
	*httptest.Server
	mu       sync.Mutex
	arrivals map[string][]time.Time
}

func newRateLimitServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) *rateLimitServer {
	t.Helper()
	s := &rateLimitServer{arrivals: map[string][]time.Time{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/v2/token" {
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":3600}`))
			return
		}
		s.mu.Lock()
		s.arrivals[r.URL.Path] = append(s.arrivals[r.URL.Path], time.Now())
		s.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *rateLimitServer) arrivalsOf(path string) []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Time(nil), s.arrivals[path]...)
}

// A 429 holds every request to the same route (including requests with an
// explicit RateLimitKey for it) until Retry-After, but not other routes.
func TestRateLimitHoldIsSharedPerRoute(t *testing.T) {
	var limited atomic.Bool
	sent429 := make(chan time.Time, 1)
	srv := newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/deployments/v2/sites" && limited.CompareAndSwap(false, true) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			sent429 <- time.Now()
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	client := newTestClient(t, srv.URL)
	ctx := context.Background()

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	run := func(path string, mods ...func(*Req)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := client.Get(ctx, path, mods...)
			errs <- err
		}()
	}

	run("/deployments/v2/sites")
	limitedAt := <-sent429
	// Let the client process the 429 before sending the other requests.
	time.Sleep(100 * time.Millisecond)
	run("/deployments/v2/sites/123")
	run("/deployments/v2/other", RateLimitKey("/deployments/v2/sites"))
	run("/deployments/v2/networks")
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	held := append(srv.arrivalsOf("/deployments/v2/sites")[1:], srv.arrivalsOf("/deployments/v2/sites/123")...)
	held = append(held, srv.arrivalsOf("/deployments/v2/other")...)
	if len(held) != 3 {
		t.Fatalf("got %d requests to the held route after the 429, want 3", len(held))
	}
	for _, at := range held {
		if d := at.Sub(limitedAt); d < time.Second {
			t.Errorf("request to the held route sent %v after the 429, want at least 1s", d)
		}
	}
	if got := srv.arrivalsOf("/deployments/v2/networks"); len(got) != 1 || got[0].Sub(limitedAt) > 500*time.Millisecond {
		t.Errorf("request to another route was held: %v", got)
	}
}

// Rate limit retries have their own budget and do not use up MaxRetries.
func TestRateLimitRetriesBudget(t *testing.T) {
	newServer := func(failures int32) *rateLimitServer {
		var count atomic.Int32
		return newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
			if count.Add(1) <= failures {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{}`))
		})
	}

	// newTestClient sets MaxRetries(0).
	srv := newServer(3)
	client := newTestClient(t, srv.URL)
	if _, err := client.Get(context.Background(), "/deployments/v2/sites"); err != nil {
		t.Fatalf("three 429s with MaxRetries(0): %v", err)
	}

	srv = newServer(3)
	client = newTestClient(t, srv.URL)
	MaxRateLimitRetries(2)(client)
	_, err := client.Get(context.Background(), "/deployments/v2/sites")
	if err == nil || !strings.Contains(err.Error(), "rate limit retries exhausted") {
		t.Fatalf("three 429s with MaxRateLimitRetries(2): got %v, want rate limit retries exhausted", err)
	}
	if got := len(srv.arrivalsOf("/deployments/v2/sites")); got != 3 {
		t.Errorf("got %d requests, want 3", got)
	}
}

func TestRetryAfterAboveMaximumFails(t *testing.T) {
	srv := newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "301")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	client := newTestClient(t, srv.URL)
	_, err := client.Get(context.Background(), "/deployments/v2/sites")
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("got %v, want Retry-After exceeds maximum", err)
	}
	if got := len(srv.arrivalsOf("/deployments/v2/sites")); got != 1 {
		t.Errorf("got %d requests, want 1", got)
	}
}

// Requests to a route are spaced evenly a little below its advertised
// per-second limit.
func TestPerSecondLimitSpacesRequests(t *testing.T) {
	for _, tt := range []struct {
		perSecond string
		min, max  time.Duration
	}{
		// 10 requests, each 1/(0.8*limit) after the previous one: the first
		// one waits an interval after the response the limit was learned
		// from.
		{"5", 2400 * time.Millisecond, 2900 * time.Millisecond},
		{"20", 600 * time.Millisecond, 900 * time.Millisecond},
	} {
		var mu sync.Mutex
		var arrivals []time.Time
		srv := newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			arrivals = append(arrivals, time.Now())
			mu.Unlock()
			w.Header().Set("X-RateLimit-Limit-Second", tt.perSecond)
			_, _ = w.Write([]byte(`{}`))
		})
		client := newTestClient(t, srv.URL)
		ctx := context.Background()
		if _, err := client.Get(ctx, "/policies/v2/objects/networkObjects"); err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		var wg sync.WaitGroup
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := client.Get(ctx, "/policies/v2/objects/networkObjects/1"); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if d := time.Since(start); d < tt.min || d > tt.max {
			t.Errorf("limit %s/s: 10 requests took %v, want between %v and %v", tt.perSecond, d, tt.min, tt.max)
		}

		// No two requests closer than 90% of the interval.
		limit, _ := strconv.Atoi(tt.perSecond)
		interval := time.Duration(float64(time.Second) / (float64(limit) * perSecondPacing))
		mu.Lock()
		for i := 1; i < len(arrivals); i++ {
			if d := arrivals[i].Sub(arrivals[i-1]); d < interval*9/10 {
				t.Errorf("limit %s/s: request %d sent %v after the previous one, want at least %v", tt.perSecond, i, d, interval)
			}
		}
		mu.Unlock()
	}
}

// A successful response that reports a used up limit holds the route until
// RateLimit-Reset, so the next request does not get a 429.
func TestRemainingZeroHoldsRoute(t *testing.T) {
	var first atomic.Bool
	srv := newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
		if first.CompareAndSwap(false, true) {
			w.Header().Set("X-RateLimit-Remaining-Minute", "0")
			w.Header().Set("RateLimit-Reset", "1")
		}
		_, _ = w.Write([]byte(`{}`))
	})
	client := newTestClient(t, srv.URL)
	ctx := context.Background()
	for range 2 {
		if _, err := client.Get(ctx, "/deployments/v2/sites"); err != nil {
			t.Fatal(err)
		}
	}
	got := srv.arrivalsOf("/deployments/v2/sites")
	if d := got[1].Sub(got[0]); d < 900*time.Millisecond {
		t.Errorf("second request sent %v after the first, want about 1s", d)
	}
}

// After a hold, a single request is sent first, and the others wait for its
// response before they are released.
func TestFirstRequestAfterHoldIsSentAlone(t *testing.T) {
	var count atomic.Int32
	srv := newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch count.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case 2:
			time.Sleep(300 * time.Millisecond)
		}
		w.Header().Set("X-RateLimit-Limit-Second", "10")
		w.Header().Set("X-RateLimit-Remaining-Minute", "50")
		_, _ = w.Write([]byte(`{}`))
	})
	client := newTestClient(t, srv.URL)

	if n := getAfterHold(t, client, 4); n != 0 {
		t.Fatalf("%d requests failed", n)
	}

	got := srv.arrivalsOf("/deployments/v2/sites")
	if len(got) != 6 {
		t.Fatalf("got %d requests, want 6 (5 and one retry)", len(got))
	}
	// got[1] is the single request after the hold; the server answers it
	// after 300ms.
	if d := got[2].Sub(got[1]); d < 300*time.Millisecond {
		t.Errorf("next request sent %v after the first one after the hold, want at least 300ms", d)
	}
	// The other three are released, spaced by the 10/s limit: 3 x 125ms at 80%.
	if d := got[5].Sub(got[2]); d > 450*time.Millisecond {
		t.Errorf("released requests took %v, want them spaced by the per-second limit only", d)
	}
}

// When the single request after a hold gets a 429 again, the others are not
// sent: each release costs at most one rejected request.
func TestRejectedFirstRequestKeepsRouteHeld(t *testing.T) {
	// The server rejects every request for 1.5s after the first one.
	var mu sync.Mutex
	var limitedUntil time.Time
	var rejected atomic.Int32
	srv := newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if limitedUntil.IsZero() {
			limitedUntil = time.Now().Add(1500 * time.Millisecond)
		}
		limited := time.Now().Before(limitedUntil)
		mu.Unlock()
		if limited {
			rejected.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	client := newTestClient(t, srv.URL)

	if n := getAfterHold(t, client, 4); n != 0 {
		t.Fatalf("%d requests failed", n)
	}

	// The first request, then the single request after the first hold.
	if got := rejected.Load(); got != 2 {
		t.Errorf("got %d rejected requests, want 2", got)
	}
	if got := len(srv.arrivalsOf("/deployments/v2/sites")); got != 7 {
		t.Errorf("got %d requests, want 7 (5 and two retries)", got)
	}
}

// While the responses after a hold report fewer requests left than the
// per-second limit, requests are sent one at a time.
func TestFewRequestsLeftAfterHoldSendsOneAtATime(t *testing.T) {
	var count atomic.Int32
	srv := newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Limit-Second", "5")
		switch n := count.Add(1); n {
		case 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case 2, 3:
			time.Sleep(500 * time.Millisecond)
			w.Header().Set("X-RateLimit-Remaining-Minute", strconv.Itoa(int(4-n)))
			w.Header().Set("X-RateLimit-Remaining-1800", "300")
		default:
			w.Header().Set("X-RateLimit-Remaining-Minute", "10")
		}
		_, _ = w.Write([]byte(`{}`))
	})
	client := newTestClient(t, srv.URL)

	if n := getAfterHold(t, client, 3); n != 0 {
		t.Fatalf("%d requests failed", n)
	}

	got := srv.arrivalsOf("/deployments/v2/sites")
	if len(got) != 5 {
		t.Fatalf("got %d requests, want 5 (4 and one retry)", len(got))
	}
	// got[1] and got[2] report 2 and 1 requests left.
	for i := 2; i <= 3; i++ {
		if d := got[i].Sub(got[i-1]); d < 500*time.Millisecond {
			t.Errorf("request %d sent %v after the previous one, want them one at a time", i, d)
		}
	}
	// Released: spaced by the 5/s limit only (250ms at 80%).
	if d := got[4].Sub(got[3]); d > 350*time.Millisecond {
		t.Errorf("request after enough requests left sent %v after the previous one, want it released", d)
	}
}

// When the single request after a hold fails without a response, the next
// request is sent alone too.
func TestFailedFirstRequestAfterHoldKeepsSendingAlone(t *testing.T) {
	var count atomic.Int32
	srv := newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch count.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case 2:
			// A malformed response: unlike a dropped connection, which
			// net/http retries by itself for a replayable GET, it fails
			// the request.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = conn.Write([]byte("not HTTP\r\n\r\n"))
			_ = conn.Close()
			return
		case 3:
			time.Sleep(200 * time.Millisecond)
		}
		w.Header().Set("X-RateLimit-Remaining-Minute", "50")
		_, _ = w.Write([]byte(`{}`))
	})
	client := newTestClient(t, srv.URL)

	// newTestClient sets MaxRetries(0), so the request that failed returns
	// an error.
	if n := getAfterHold(t, client, 3); n != 1 {
		t.Fatalf("%d requests failed, want 1", n)
	}

	got := srv.arrivalsOf("/deployments/v2/sites")
	if len(got) != 5 {
		t.Fatalf("got %d requests, want 5 (4 and one retry)", len(got))
	}
	if d := got[3].Sub(got[2]); d < 200*time.Millisecond {
		t.Errorf("request after the failed one sent %v after the previous one, want it sent alone", d)
	}
}

// getAfterHold sends one GET to /deployments/v2/sites, which the server is
// expected to answer with a 429, then n more while the route is held, waits
// for all of them, and returns how many failed.
func getAfterHold(t *testing.T, client *Client, n int) int {
	t.Helper()
	ctx := context.Background()
	var wg sync.WaitGroup
	var failed atomic.Int32
	get := func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.Get(ctx, "/deployments/v2/sites"); err != nil {
				t.Log(err)
				failed.Add(1)
			}
		}()
	}
	get()
	// Let the client process the 429 before sending the other requests.
	time.Sleep(100 * time.Millisecond)
	for range n {
		get()
	}
	wg.Wait()
	return int(failed.Load())
}

// When the per-second and a longer limit are both used up, the hold after a
// successful response is for the longer one: the first request after it is
// sent alone.
func TestUsedUpSecondAndMinuteHoldsForMinute(t *testing.T) {
	for range 20 { // header order varies between runs
		b := &routeBucket{key: "/test"}
		h := http.Header{}
		h.Set("X-RateLimit-Remaining-Second", "0")
		h.Set("X-RateLimit-Remaining-Minute", "0")
		h.Set("X-RateLimit-Remaining-1800", "100")
		h.Set("RateLimit-Reset", "30")
		b.observe(http.StatusOK, h)
		if !b.probe {
			t.Fatal("used up second and minute limits: first request after the hold is not sent alone")
		}
		if d := time.Until(b.blockedUntil); d < 29*time.Second || d > 30*time.Second {
			t.Fatalf("held for %v, want 30s", d)
		}
	}

	b := &routeBucket{key: "/test"}
	h := http.Header{}
	h.Set("X-RateLimit-Remaining-Second", "0")
	h.Set("X-RateLimit-Remaining-Minute", "5")
	h.Set("RateLimit-Reset", "1")
	b.observe(http.StatusOK, h)
	if b.probe {
		t.Error("used up second limit only: first request after the hold is sent alone, want it released")
	}
}

// Once a route's per-second limit is known, requests that were waiting for the
// fallback limiter wait for the route's limiter too, so the two limiters do
// not send requests at the same time.
func TestRouteLimiterTakesOverFromFallback(t *testing.T) {
	var first atomic.Bool
	learned := make(chan time.Time, 1)
	srv := newRateLimitServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Limit-Second", "5")
		if first.CompareAndSwap(false, true) {
			time.Sleep(300 * time.Millisecond)
			learned <- time.Now()
		}
		_, _ = w.Write([]byte(`{}`))
	})
	client := newTestClient(t, srv.URL)
	client.limiter = rate.NewLimiter(5, 1)
	ctx := context.Background()

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.Get(ctx, "/deployments/v2/sites"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	// After the limit is learned, requests are sent at 4/s (250ms apart).
	learnedAt := <-learned
	var after []time.Time
	for _, at := range srv.arrivalsOf("/deployments/v2/sites") {
		if at.After(learnedAt.Add(20 * time.Millisecond)) {
			after = append(after, at)
		}
	}
	if len(after) < 4 {
		t.Fatalf("got %d requests after the limit was learned, want at least 4", len(after))
	}
	for i := 1; i < len(after); i++ {
		if d := after[i].Sub(after[i-1]); d < 225*time.Millisecond {
			t.Errorf("request sent %v after the previous one, want at least 250ms once the limit is known", d)
		}
	}
}
