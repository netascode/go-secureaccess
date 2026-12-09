package secureaccess

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOffsetLimitKeyedPaginationEmpty(t *testing.T) {
	tests := map[string]string{
		"null results":    `{"count":0,"limit":100,"offset":0,"results":null}`,
		"missing results": `{"count":0,"limit":100,"offset":0}`,
		"empty results":   `{"count":0,"limit":100,"offset":0,"results":[]}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/auth/v2/token" {
					w.Write([]byte(`{"access_token":"token","expires_in":3600}`))
					return
				}
				w.Write([]byte(body))
			}))
			t.Cleanup(srv.Close)

			res, err := NewOffsetLimitKeyedPagination()(context.Background(), newTestClient(t, srv.URL), "/policies/v2/objects/x")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !res.IsArray() || len(res.Array()) != 0 {
				t.Fatalf("want empty array, got %s", res.Raw)
			}
			if res.StatusCode != http.StatusOK {
				t.Fatalf("want status 200, got %d", res.StatusCode)
			}
		})
	}
}
