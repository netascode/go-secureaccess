package secureaccess

import (
	"context"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// The Secure Access API gateway enforces rate limits per route: /sites and
// /sites/{id} share one budget, while each sub-route of a profile, such as
// /ztna/profiles/{id}/userMappings, has its own budget shared by all profile
// IDs. Rejected requests (429) count against the limits too, so retrying while
// a route is blocked extends the block.
//
// The client therefore keeps per-route state: after the first 429 every
// request to that route waits until the Retry-After of that response. When the
// wait is over, a single request is sent first, as the gateway's Retry-After
// can be too short. While its response reports fewer requests left than the
// per-second limit, requests keep going one at a time, instead of in a burst
// that would be rejected. The released requests are spaced evenly a little
// below the per-second limit the gateway advertises for the route, as requests
// above it are rejected and the rejections count against the per-minute limit.

// perSecondPacing is the share of a route's per-second limit the client uses.
// The gateway counts the previous second too (sliding window), so a burst at
// the end of one second followed by requests early in the next is rejected,
// even if each second stays within the limit. Even spacing with a margin for
// network jitter avoids that.
const perSecondPacing = 0.8

// versionSegment matches API version path segments such as v2.
var versionSegment = regexp.MustCompile(`^v\d+$`)

// routeKey returns the rate limit key of a URL path: segments that look like
// object IDs are replaced with * and trailing IDs are dropped, so
// /deployments/v2/sites/123 and /deployments/v2/sites share one key.
func routeKey(path string) string {
	segments := strings.Split(path, "/")
	for i, s := range segments {
		if isIDSegment(s) {
			segments[i] = "*"
		}
	}
	for len(segments) > 0 && segments[len(segments)-1] == "*" {
		segments = segments[:len(segments)-1]
	}
	return strings.Join(segments, "/")
}

// isIDSegment reports whether a path segment looks like an object ID: it is
// all digits, or it contains a digit, is at least minIDLength long (e.g. a
// UUID) and is not an API version, or it is the ID of the default ZTA
// profile. Short names with a digit, such as ipv6 or o365, are not IDs.
func isIDSegment(s string) bool {
	if s == "default-profile" {
		return true
	}
	if s == "" || versionSegment.MatchString(s) {
		return false
	}
	if strings.Trim(s, "0123456789") == "" {
		return true
	}
	return len(s) >= minIDLength && strings.ContainsAny(s, "0123456789")
}

// minIDLength is the shortest non-numeric path segment taken as an object ID.
const minIDLength = 8

// routeRegistry holds the rate limit state of each route.
type routeRegistry struct {
	mu      sync.Mutex
	buckets map[string]*routeBucket
}

func newRouteRegistry() *routeRegistry {
	return &routeRegistry{buckets: map[string]*routeBucket{}}
}

// get returns the bucket for key, creating it on first use.
func (r *routeRegistry) get(key string) *routeBucket {
	r.mu.Lock()
	defer r.mu.Unlock()

	b, ok := r.buckets[key]
	if !ok {
		b = &routeBucket{key: key}
		r.buckets[key] = b
	}
	return b
}

// routeBucket is the rate limit state of a single route.
type routeBucket struct {
	key string

	mu sync.Mutex
	// blockedUntil holds all requests to the route until this time.
	blockedUntil time.Time
	// limiter spaces requests evenly a little below the per-second limit
	// advertised for the route; nil until the limit is known.
	limiter *rate.Limiter
	// perSecond is the per-second limit the limiter was built with.
	perSecond int
	// probe means the next request after the hold is sent alone, and the
	// others wait for its response.
	probe bool
	// probing is non-nil while that single request is in flight, and is
	// closed when it ends.
	probing chan struct{}
}

// wait blocks until a request may be sent to the route: until any hold has
// passed, then until the route's per-second limiter (or fallback, while the
// limit is unknown) allows it. After a hold, only one request is let through
// until endProbe is called with its response; wait reports it as the probe.
// It returns an error if ctx is done first.
func (b *routeBucket) wait(ctx context.Context, fallback *rate.Limiter) (probe bool, err error) {
	for {
		b.mu.Lock()
		hold := time.Until(b.blockedUntil)
		limiter := b.limiter
		probing := b.probing
		b.mu.Unlock()

		if hold > 0 {
			log.Printf("[DEBUG] Rate limit: route %s is held, waiting %v", b.key, hold.Round(time.Millisecond))
			if !sleepCtx(ctx, hold) {
				return false, ctx.Err()
			}
			continue
		}
		if probing != nil {
			log.Printf("[DEBUG] Rate limit: route %s waits for the first request after the hold", b.key)
			select {
			case <-probing:
			case <-ctx.Done():
				return false, ctx.Err()
			}
			continue
		}

		usedFallback := limiter == nil
		if usedFallback {
			limiter = fallback
		}
		if err := limiter.Wait(ctx); err != nil {
			return false, err
		}

		b.mu.Lock()
		// A hold or a probe may have started while waiting for the limiter;
		// sending now would only extend the hold. And once the route's own
		// limiter exists, requests that waited for the fallback wait for it
		// too, so that the two limiters do not send at the same time.
		if time.Now().Before(b.blockedUntil) || b.probing != nil || (usedFallback && b.limiter != nil) {
			b.mu.Unlock()
			continue
		}
		if b.probe {
			b.probing = make(chan struct{})
			b.mu.Unlock()
			return true, nil
		}
		b.mu.Unlock()
		return false, nil
	}
}

// endProbe ends the single request sent after a hold and lets the requests
// waiting for it continue. status and h are its response, or 0 and nil if it
// failed. The route is released unless the response started a new hold. The
// next request is again sent alone if this one failed, or if its response
// reports fewer requests left than the per-second limit; a response with no
// requests left holds the route (see observe).
func (b *routeBucket) endProbe(status int, h http.Header) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.probing == nil {
		return
	}
	close(b.probing)
	b.probing = nil
	if time.Now().Before(b.blockedUntil) {
		return
	}

	if status == 0 {
		log.Printf("[DEBUG] Rate limit: route %s sends the next request alone, as this one failed", b.key)
		return
	}
	if left, window, ok := lowestRemaining(h); ok && left < max(b.perSecond, 1) {
		log.Printf("[DEBUG] Rate limit: route %s has %d requests left in its %s limit, sending them one at a time", b.key, left, window)
		return
	}
	log.Printf("[DEBUG] Rate limit: route %s is released", b.key)
	b.probe = false
}

// lowestRemaining returns the lowest X-RateLimit-Remaining-* value of the
// windows longer than a second, and the name of its window.
func lowestRemaining(h http.Header) (left int, window string, ok bool) {
	for k, v := range h {
		name, found := strings.CutPrefix(strings.ToLower(k), "x-ratelimit-remaining-")
		if !found || name == "second" || len(v) == 0 {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(v[0]))
		if err != nil {
			continue
		}
		if !ok || n < left {
			left, window, ok = n, name, true
		}
	}
	return left, window, ok
}

// hold blocks all requests to the route for d, unless a longer hold is
// already in place. With probe, the first request after the hold is sent
// alone.
func (b *routeBucket) hold(d time.Duration, probe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if until := time.Now().Add(d); until.After(b.blockedUntil) {
		b.blockedUntil = until
	}
	if probe {
		b.probe = true
	}
}

// observe updates the route's state from the rate limit headers of a
// response: it holds the route until Retry-After on a 429, (re)builds the
// per-second limiter when the advertised limit changes, and holds the route
// when a successful response reports that a limit is used up, so that the
// next request does not get a 429.
func (b *routeBucket) observe(status int, h http.Header) {
	if status == http.StatusTooManyRequests {
		// A longer Retry-After fails the request instead of holding the route.
		if wait, ok := retryAfter(h); ok && wait <= MaxRetryAfterDelay {
			b.hold(wait, true)
		}
	}

	if n, err := strconv.Atoi(h.Get("X-RateLimit-Limit-Second")); err == nil && n > 0 {
		b.mu.Lock()
		if n != b.perSecond {
			// No burst: the next request waits one interval after the
			// request that returned this response.
			b.limiter = rate.NewLimiter(rate.Limit(float64(n)*perSecondPacing), 1)
			b.limiter.Allow()
			b.perSecond = n
			log.Printf("[DEBUG] Rate limit: route %s allows %d requests per second", b.key, n)
		}
		b.mu.Unlock()
	}

	if status < 200 || status > 299 {
		return
	}
	// Find a used up limit, preferring a window longer than a second when
	// several are used up at once.
	used := ""
	for k, v := range h {
		window, found := strings.CutPrefix(strings.ToLower(k), "x-ratelimit-remaining-")
		if !found || len(v) == 0 || strings.TrimSpace(v[0]) != "0" {
			continue
		}
		if used == "" || used == "second" || (window != "second" && window < used) {
			used = window
		}
	}
	if used == "" {
		return
	}
	// RateLimit-Reset is for the most constrained window.
	reset, err := strconv.Atoi(strings.TrimSpace(h.Get("RateLimit-Reset")))
	if err != nil || reset <= 0 {
		return
	}
	d := time.Duration(reset) * time.Second
	log.Printf("[DEBUG] Rate limit: route %s used up its %s limit, holding for %v", b.key, used, d)
	// The per-second limiter spaces requests after a used up second; longer
	// windows are checked with a single request first.
	b.hold(d, used != "second")
}
