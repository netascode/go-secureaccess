package secureaccess

import (
	"net/http"
)

// Req wraps http.Request for API requests.
type Req struct {
	// HttpReq is the *http.Request object.
	HttpReq *http.Request
	// LogPayload indicates whether logging of payloads should be enabled.
	LogPayload bool
	// RequestID carries the unique identifier for the request.
	RequestID string
	// RateLimitKey is the rate limit route of the request. When empty, the
	// route is derived from the request path.
	RateLimitKey string
}

// NoLogPayload prevents logging of payloads.
func NoLogPayload(req *Req) {
	req.LogPayload = false
}

// RequestID sets the unique identifier for the request.
func RequestID(x string) func(*Req) {
	return func(req *Req) {
		req.RequestID = x
	}
}

// RateLimitKey sets the rate limit route of the request, for requests whose
// path does not identify the route the API gateway counts them against, e.g.
// several action paths that share one rate limit budget.
func RateLimitKey(x string) func(*Req) {
	return func(req *Req) {
		req.RateLimitKey = x
	}
}
