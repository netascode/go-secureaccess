package secureaccess

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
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
