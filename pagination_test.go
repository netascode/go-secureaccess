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

// A server capping the page size below the requested limit: offset paging
// advances by the items received, so none are skipped.
func TestOffsetLimitKeyedPaginationServerCap(t *testing.T) {
	items := testItems(120)
	client, uris := fakeAPI(t, func(r *http.Request) any {
		off := queryInt(r, "offset", 0)
		return map[string]any{"count": len(items), "limit": 50, "data": window(items, off, 50)}
	})
	res, err := client.GetAllWithPaginator(context.Background(), "/x", NewOffsetLimitKeyedPagination())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.Array()); n != 120 {
		t.Fatalf("got %d items, want 120 (requests %v)", n, uris())
	}
	for i, it := range res.Array() {
		if it.Get("id").Int() != int64(i) {
			t.Fatalf("item %d has id %d", i, it.Get("id").Int())
		}
	}
}

// Items deleted while paging: offset paging stops at the first empty page
// instead of requesting the same offset again.
func TestOffsetLimitKeyedPaginationItemsDeleted(t *testing.T) {
	items := testItems(150)
	client, uris := fakeAPI(t, func(r *http.Request) any {
		off := queryInt(r, "offset", 0)
		if off == 0 {
			return map[string]any{"count": 150, "limit": 100, "data": window(items, 0, 100)}
		}
		// 20 items deleted meanwhile
		return map[string]any{"count": 130, "limit": 100, "data": window(items[:130], off, 100)}
	})
	res, err := client.GetAllWithPaginator(context.Background(), "/x", NewOffsetLimitKeyedPagination())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.Array()); n != 130 {
		t.Errorf("got %d items, want 130", n)
	}
	if n := len(uris()); n != 3 {
		t.Errorf("got %d requests %v, want 3", n, uris())
	}
}
