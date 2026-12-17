package secureaccess

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
					_, _ = w.Write([]byte(`{"access_token":"token","expires_in":3600}`))
					return
				}
				_, _ = w.Write([]byte(body))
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

// Offset paging follows a total that shrinks between pages, and fails on an
// empty page before the total instead of looping or silently stopping.
func TestOffsetLimitKeyedPaginationTotalChanges(t *testing.T) {
	items := testItems(150)
	client, _ := fakeAPI(t, func(r *http.Request) any {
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

	client, _ = fakeAPI(t, func(r *http.Request) any {
		if queryInt(r, "offset", 0) == 0 {
			return map[string]any{"count": 150, "limit": 100, "data": window(items, 0, 100)}
		}
		return map[string]any{"limit": 100, "data": []any{}}
	})
	if _, err := client.GetAllWithPaginator(context.Background(), "/x", NewOffsetLimitKeyedPagination()); err == nil {
		t.Error("empty page before the total: got no error")
	}
}

// Paginators fail, instead of paging forever, when the server ignores the
// paging parameter and returns the same page again.
func TestPaginationRepeatedPage(t *testing.T) {
	full := testItems(100)
	tests := []struct {
		name string
		p    Paginator
		body any
	}{
		{"PageLimitList", NewPageLimitListPagination(), full},
		{"OffsetLimitList", NewOffsetLimitListPagination(WithLimit(100)), full},
		{"OffsetLikePageLimitList", NewOffsetLikePageLimitListPagination(), full},
		{"PageLimitKeyed", NewPageLimitKeyedPagination(), map[string]any{"data": full}},
		{"PageLimitKeyedWithTotal", NewPageLimitKeyedPagination(), map[string]any{"data": full, "total": 300}},
		{"PageSizeKeyed", NewPageSizeKeyedPagination(), map[string]any{"data": full}},
		{"PageLimitMap", NewPageLimitMapPagination(WithLimit(2)), map[string]any{"a": 1, "b": 2}},
		{"OffsetLimitKeyed", NewOffsetLimitKeyedPagination(), map[string]any{"data": full, "count": 300, "limit": 100}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, uris := fakeAPI(t, constAPI(tt.body))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := client.GetAllWithPaginator(ctx, "/x", tt.p)
			if err == nil || !strings.Contains(err.Error(), "repeats the previous page") {
				t.Fatalf("got err %v, want a repeated page error", err)
			}
			if n := len(uris()); n != 2 {
				t.Errorf("got %d requests, want 2", n)
			}
		})
	}
}

// NewListNoPagination and NewKeyedNoPagination check the response shape.
func TestNoPaginationShape(t *testing.T) {
	client, _ := fakeAPI(t, constAPI(map[string]any{"data": []int{1}}))
	if _, err := client.GetAllWithPaginator(context.Background(), "/x", NewListNoPagination()); err == nil {
		t.Error("ListNoPagination with an object: got no error")
	}
	res, err := client.GetAllWithPaginator(context.Background(), "/x", NewKeyedNoPagination())
	if err != nil || res.Raw != "[1]" {
		t.Errorf("KeyedNoPagination: got %s, %v", res.Raw, err)
	}
	res, err = client.GetAllWithPaginator(context.Background(), "/x", nil)
	if err == nil {
		t.Errorf("nil paginator with an object: got %s, no error", res.Raw)
	}

	client, _ = fakeAPI(t, constAPI([]int{1, 2}))
	res, err = client.GetAllWithPaginator(context.Background(), "/x", NewListNoPagination())
	if err != nil || res.Raw != "[1,2]" {
		t.Errorf("ListNoPagination: got %s, %v", res.Raw, err)
	}
	if _, err := client.GetAllWithPaginator(context.Background(), "/x", NewKeyedNoPagination()); err == nil {
		t.Error("KeyedNoPagination with an array: got no error")
	}
}
