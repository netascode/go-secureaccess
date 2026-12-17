package secureaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeAPI starts a server answering token requests and passing all other
// requests to handler. It returns a client for it and a function returning
// the request URIs received so far, token requests excluded.
func fakeAPI(t *testing.T, handler func(r *http.Request) any) (*Client, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/v2/token" {
			_, _ = w.Write([]byte(`{"access_token":"token","expires_in":3600}`))
			return
		}
		mu.Lock()
		uris = append(uris, r.URL.RequestURI())
		mu.Unlock()
		body, err := json.Marshal(handler(r))
		if err != nil {
			t.Errorf("marshal response: %v", err)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return newTestClient(t, srv.URL), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), uris...)
	}
}

// testItems returns n items {"id": i}.
func testItems(n int) []map[string]int {
	items := make([]map[string]int, n)
	for i := range items {
		items[i] = map[string]int{"id": i}
	}
	return items
}

// window returns items[from:from+size], clamped to the slice bounds.
func window[T any](items []T, from, size int) []T {
	if from >= len(items) {
		return []T{}
	}
	return items[from:min(from+size, len(items))]
}

// queryInt returns the integer query parameter name of r, or def if absent.
func queryInt(r *http.Request, name string, def int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return def
	}
	return v
}

// Handlers simulating each pagination style over a fixed set of items.

// setPath sets value at the dotted path in m, creating nested objects.
func setPath(m map[string]any, path string, value any) {
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		next, ok := m[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[p] = next
		}
		m = next
	}
	m[parts[len(parts)-1]] = value
}

// offsetLimitKeyedTotalAPI is offsetLimitKeyedAPI with the total of the items
// at the dotted path total instead of "count".
func offsetLimitKeyedTotalAPI(items []map[string]int, key, total string) func(r *http.Request) any {
	return func(r *http.Request) any {
		offset, limit := queryInt(r, "offset", 0), queryInt(r, "limit", 0)
		res := map[string]any{"limit": limit, "offset": offset, key: window(items, offset, limit)}
		setPath(res, total, len(items))
		return res
	}
}

// pageLimitKeyedTotalAPI is pageLimitKeyedAPI with the total of the items at
// the dotted path total instead of "meta.total".
func pageLimitKeyedTotalAPI(items []map[string]int, key, total string) func(r *http.Request) any {
	return func(r *http.Request) any {
		page, limit := queryInt(r, "page", 1), queryInt(r, "limit", 0)
		res := map[string]any{key: window(items, (page-1)*limit, limit)}
		setPath(res, total, len(items))
		return res
	}
}

func offsetLimitKeyedAPI(items []map[string]int, key string) func(r *http.Request) any {
	return func(r *http.Request) any {
		offset, limit := queryInt(r, "offset", 0), queryInt(r, "limit", 0)
		return map[string]any{"count": len(items), "limit": limit, "offset": offset, key: window(items, offset, limit)}
	}
}

func offsetLimitListAPI(items []map[string]int) func(r *http.Request) any {
	return func(r *http.Request) any {
		return window(items, queryInt(r, "offset", 0), queryInt(r, "limit", 0))
	}
}

func pageLimitKeyedAPI(items []map[string]int, key string) func(r *http.Request) any {
	return func(r *http.Request) any {
		page, limit := queryInt(r, "page", 1), queryInt(r, "limit", 0)
		return map[string]any{key: window(items, (page-1)*limit, limit), "meta": map[string]int{"total": len(items)}}
	}
}

func pageSizeKeyedAPI(items []map[string]int) func(r *http.Request) any {
	return func(r *http.Request) any {
		page, size := queryInt(r, "page", 1), queryInt(r, "size", 0)
		return map[string]any{
			"data":       window(items, (page-1)*size, size),
			"pagination": map[string]int{"currentPage": page, "totalItems": len(items), "totalPages": (len(items) + size - 1) / size},
		}
	}
}

func pageLimitMapAPI(items []map[string]int) func(r *http.Request) any {
	return func(r *http.Request) any {
		page, limit := queryInt(r, "page", 1), queryInt(r, "limit", 0)
		res := map[string]any{}
		for _, item := range window(items, (page-1)*limit, limit) {
			res[strconv.Itoa(item["id"])] = item
		}
		return res
	}
}

func pageLimitListAPI(items []map[string]int) func(r *http.Request) any {
	return func(r *http.Request) any {
		page, limit := queryInt(r, "page", 1), queryInt(r, "limit", 0)
		return window(items, (page-1)*limit, limit)
	}
}

func cursorLimitKeyedAPI(items []map[string]int, key string) func(r *http.Request) any {
	return func(r *http.Request) any {
		from, limit := queryInt(r, "cursor", 0), queryInt(r, "limit", 0)
		res := map[string]any{key: window(items, from, limit)}
		if from+limit < len(items) {
			res["cursor"] = strconv.Itoa(from + limit)
		}
		return res
	}
}

func offsetLikePageLimitListAPI(items []map[string]int) func(r *http.Request) any {
	return func(r *http.Request) any {
		page, limit := queryInt(r, "offset", 0), queryInt(r, "limit", 0)
		return window(items, page*limit, limit)
	}
}

func constAPI(body any) func(r *http.Request) any {
	return func(*http.Request) any { return body }
}

// TestPaginatorDefaults checks the default page size and paging of every
// constructor without options: the first request, the number of requests and
// the number of items returned.
func TestPaginatorDefaults(t *testing.T) {
	items := testItems(250)
	tests := []struct {
		name      string
		p         Paginator
		handler   func(r *http.Request) any
		wantItems int
		firstURI  string
		requests  int
	}{
		{"OffsetLimitKeyed", NewOffsetLimitKeyedPagination(), offsetLimitKeyedAPI(items, "results"), 250, "/x/v2/things?a=b&limit=100&offset=0", 3},
		{"OffsetLimitList", NewOffsetLimitListPagination(), offsetLimitListAPI(testItems(2500)), 2500, "/x/v2/things?a=b&limit=1000&offset=0", 3},
		{"PageLimitKeyed", NewPageLimitKeyedPagination(), pageLimitKeyedAPI(items, "data"), 250, "/x/v2/things?a=b&limit=100&page=1", 3},
		{"PageSizeKeyed", NewPageSizeKeyedPagination(), pageSizeKeyedAPI(items), 250, "/x/v2/things?a=b&page=1&size=100", 3},
		{"PageLimitMap", NewPageLimitMapPagination(), pageLimitMapAPI(items), 250, "/x/v2/things?a=b&limit=100&page=1", 3},
		{"PageLimitList", NewPageLimitListPagination(), pageLimitListAPI(items), 250, "/x/v2/things?a=b&limit=100&page=1", 3},
		{"CursorLimitKeyed", NewCursorLimitKeyedPagination(), cursorLimitKeyedAPI(items, "items"), 250, "/x/v2/things?a=b&limit=100", 3},
		{"KeyedNoPagination", NewKeyedNoPagination(), constAPI(map[string]any{"regions": items}), 250, "/x/v2/things?a=b", 1},
		{"ListNoPagination", NewListNoPagination(), constAPI(items), 250, "/x/v2/things?a=b", 1},
		// Only an empty page ends paging: 100, 100, 50 and an empty fourth page
		{"OffsetLikePageLimitList", NewOffsetLikePageLimitListPagination(), offsetLikePageLimitListAPI(items), 250, "/x/v2/things?a=b&limit=100&offset=0", 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, uris := fakeAPI(t, tt.handler)
			res, err := tt.p(context.Background(), client, "/x/v2/things?a=b")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if n := len(res.Array()); n != tt.wantItems {
				t.Errorf("want %d items, got %d", tt.wantItems, n)
			}
			got := uris()
			if len(got) != tt.requests {
				t.Errorf("want %d requests, got %v", tt.requests, got)
			}
			if len(got) > 0 && got[0] != tt.firstURI {
				t.Errorf("first request:\n got %s\nwant %s", got[0], tt.firstURI)
			}
		})
	}
}

// TestWithLimit checks that the page size is sent and used to end paging.
func TestWithLimit(t *testing.T) {
	items := testItems(5)
	tests := []struct {
		name     string
		p        Paginator
		handler  func(r *http.Request) any
		wantURIs []string
	}{
		{
			"OffsetLimitKeyed", NewOffsetLimitKeyedPagination(WithLimit(2)), offsetLimitKeyedAPI(items, "results"),
			[]string{"/x?limit=2&offset=0", "/x?limit=2&offset=2", "/x?limit=2&offset=4"},
		},
		{
			"OffsetLimitList", NewOffsetLimitListPagination(WithLimit(2)), offsetLimitListAPI(items),
			[]string{"/x?limit=2&offset=0", "/x?limit=2&offset=2", "/x?limit=2&offset=4"},
		},
		{
			"PageLimitKeyed", NewPageLimitKeyedPagination(WithLimit(2)), pageLimitKeyedAPI(items, "data"),
			[]string{"/x?limit=2&page=1", "/x?limit=2&page=2", "/x?limit=2&page=3"},
		},
		{
			"PageSizeKeyed", NewPageSizeKeyedPagination(WithLimit(2)), pageSizeKeyedAPI(items),
			[]string{"/x?page=1&size=2", "/x?page=2&size=2", "/x?page=3&size=2"},
		},
		{
			"PageLimitMap", NewPageLimitMapPagination(WithLimit(2)), pageLimitMapAPI(items),
			[]string{"/x?limit=2&page=1", "/x?limit=2&page=2", "/x?limit=2&page=3"},
		},
		{
			"PageLimitList", NewPageLimitListPagination(WithLimit(2)), pageLimitListAPI(items),
			[]string{"/x?limit=2&page=1", "/x?limit=2&page=2", "/x?limit=2&page=3"},
		},
		{
			"CursorLimitKeyed", NewCursorLimitKeyedPagination(WithLimit(2)), cursorLimitKeyedAPI(items, "items"),
			[]string{"/x?limit=2", "/x?cursor=2&limit=2", "/x?cursor=4&limit=2"},
		},
		{
			"OffsetLikePageLimitList", NewOffsetLikePageLimitListPagination(WithLimit(2)), offsetLikePageLimitListAPI(items),
			[]string{"/x?limit=2&offset=0", "/x?limit=2&offset=1", "/x?limit=2&offset=2", "/x?limit=2&offset=3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, uris := fakeAPI(t, tt.handler)
			res, err := tt.p(context.Background(), client, "/x")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if n := len(res.Array()); n != len(items) {
				t.Errorf("want %d items, got %d: %s", len(items), n, res.Raw)
			}
			if got := uris(); !equalPaths(got, tt.wantURIs) {
				t.Errorf("requests differ:\n got %v\nwant %v", got, tt.wantURIs)
			}
		})
	}
}

// TestWithItemsPath checks that keyed paginators read the items from the
// configured path, including nested and non-default keys, instead of the
// detected one.
func TestWithItemsPath(t *testing.T) {
	items := testItems(5)
	tests := []struct {
		name    string
		p       Paginator
		handler func(r *http.Request) any
	}{
		{"KeyedNoPagination top-level", NewKeyedNoPagination(WithItemsPath("fileTypes")),
			constAPI(map[string]any{"fileTypes": items, "fileTypeGroups": testItems(1)})},
		{"KeyedNoPagination nested", NewKeyedNoPagination(WithItemsPath("data.applications")),
			constAPI(map[string]any{"data": map[string]any{"applications": items}})},
		{"KeyedNoPagination preferred over detection", NewKeyedNoPagination(WithItemsPath("other")),
			constAPI(map[string]any{"results": testItems(1), "other": items})},
		{"OffsetLimitKeyed", NewOffsetLimitKeyedPagination(WithItemsPath("things"), WithLimit(2)),
			offsetLimitKeyedAPI(items, "things")},
		{"OffsetLimitKeyed without count", NewOffsetLimitKeyedPagination(WithItemsPath("things")),
			constAPI(map[string]any{"things": items})},
		{"PageLimitKeyed", NewPageLimitKeyedPagination(WithItemsPath("things"), WithLimit(2)),
			pageLimitKeyedAPI(items, "things")},
		{"CursorLimitKeyed", NewCursorLimitKeyedPagination(WithItemsPath("things"), WithLimit(2)),
			cursorLimitKeyedAPI(items, "things")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, _ := fakeAPI(t, tt.handler)
			res, err := tt.p(context.Background(), client, "/x")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if n := len(res.Array()); n != len(items) {
				t.Errorf("want %d items, got %d: %s", len(items), n, res.Raw)
			}
		})
	}
}

// TestWithItemsPathMissing checks that a configured path missing from the
// response, or not holding an array, is an error naming the path.
func TestWithItemsPathMissing(t *testing.T) {
	bodies := map[string]any{
		"missing":   map[string]any{"results": testItems(2)},
		"non-array": map[string]any{"fileTypes": map[string]int{"id": 1}},
	}
	paginators := map[string]Paginator{
		"KeyedNoPagination": NewKeyedNoPagination(WithItemsPath("fileTypes")),
		"OffsetLimitKeyed":  NewOffsetLimitKeyedPagination(WithItemsPath("fileTypes")),
		"PageLimitKeyed":    NewPageLimitKeyedPagination(WithItemsPath("fileTypes")),
		"PageSizeKeyed":     NewPageSizeKeyedPagination(WithItemsPath("fileTypes")),
		"CursorLimitKeyed":  NewCursorLimitKeyedPagination(WithItemsPath("fileTypes")),
	}
	for bodyName, body := range bodies {
		for pName, p := range paginators {
			t.Run(pName+" "+bodyName, func(t *testing.T) {
				client, _ := fakeAPI(t, constAPI(body))
				_, err := p(context.Background(), client, "/x")
				if err == nil || !strings.Contains(err.Error(), `"fileTypes"`) {
					t.Fatalf("want error naming \"fileTypes\", got %v", err)
				}
			})
		}
	}
}

// TestTotalEndsPaging checks that the total in the response ends paging, here
// after two full pages that would otherwise trigger a third request.
func TestTotalEndsPaging(t *testing.T) {
	items := testItems(4)
	tests := []struct {
		name    string
		p       Paginator
		handler func(r *http.Request) any
	}{
		{"OffsetLimitKeyed count", NewOffsetLimitKeyedPagination(WithLimit(2)), offsetLimitKeyedAPI(items, "results")},
		{"PageLimitKeyed meta.total", NewPageLimitKeyedPagination(WithLimit(2)), pageLimitKeyedAPI(items, "data")},
		{"PageSizeKeyed pagination.totalItems", NewPageSizeKeyedPagination(WithLimit(2)), pageSizeKeyedAPI(items)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, uris := fakeAPI(t, tt.handler)
			res, err := tt.p(context.Background(), client, "/x")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if n := len(res.Array()); n != len(items) {
				t.Errorf("want %d items, got %d", len(items), n)
			}
			if got := uris(); len(got) != 2 {
				t.Errorf("want 2 requests, got %v", got)
			}
		})
	}
}

// TestTotalDetected checks that the total is detected from the known fields,
// so that a response reporting "total" instead of "count" is paginated.
func TestTotalDetected(t *testing.T) {
	items := testItems(250)
	tests := []struct {
		name     string
		p        Paginator
		handler  func(r *http.Request) any
		requests int
	}{
		{"OffsetLimitKeyed, total", NewOffsetLimitKeyedPagination(), offsetLimitKeyedTotalAPI(items, "data", "total"), 3},
		{"OffsetLimitKeyed, meta.total", NewOffsetLimitKeyedPagination(), offsetLimitKeyedTotalAPI(items, "results", "meta.total"), 3},
		{"OffsetLimitKeyed, count", NewOffsetLimitKeyedPagination(), offsetLimitKeyedTotalAPI(items, "results", "count"), 3},
		{"PageLimitKeyed, total", NewPageLimitKeyedPagination(WithLimit(125)), pageLimitKeyedTotalAPI(items, "data", "total"), 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, uris := fakeAPI(t, tt.handler)
			res, err := tt.p(context.Background(), client, "/x")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if n := len(res.Array()); n != len(items) {
				t.Errorf("want %d items, got %d", len(items), n)
			}
			if got := uris(); len(got) != tt.requests {
				t.Errorf("want %d requests, got %v", tt.requests, got)
			}
		})
	}
}

// TestWithTotalPath checks that the configured total path is used, also over
// a known field holding a different value.
func TestWithTotalPath(t *testing.T) {
	items := testItems(250)
	// "count" reports a single page, only "paging.total" is right
	withBogusCount := func(h func(r *http.Request) any) func(r *http.Request) any {
		return func(r *http.Request) any {
			res := h(r).(map[string]any)
			res["count"] = 1
			return res
		}
	}
	tests := []struct {
		name     string
		p        Paginator
		handler  func(r *http.Request) any
		requests int
	}{
		{"OffsetLimitKeyed", NewOffsetLimitKeyedPagination(WithTotalPath("paging.total")),
			withBogusCount(offsetLimitKeyedTotalAPI(items, "results", "paging.total")), 3},
		{"PageLimitKeyed", NewPageLimitKeyedPagination(WithTotalPath("paging.total"), WithLimit(125)),
			withBogusCount(pageLimitKeyedTotalAPI(items, "data", "paging.total")), 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, uris := fakeAPI(t, tt.handler)
			res, err := tt.p(context.Background(), client, "/x")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if n := len(res.Array()); n != len(items) {
				t.Errorf("want %d items, got %d", len(items), n)
			}
			if got := uris(); len(got) != tt.requests {
				t.Errorf("want %d requests, got %v", tt.requests, got)
			}
		})
	}
}

// TestInvalidPaginatorOptions checks that nil options and invalid values make
// the constructors panic with a message naming the constructor and the cause.
func TestInvalidPaginatorOptions(t *testing.T) {
	tests := []struct {
		name      string
		build     func() Paginator
		wantPanic string
	}{
		{"zero limit", func() Paginator { return NewPageLimitListPagination(WithLimit(0)) },
			"secureaccess: NewPageLimitListPagination: WithLimit: limit must be positive, got 0"},
		{"negative limit", func() Paginator { return NewOffsetLimitKeyedPagination(WithLimit(-1)) },
			"secureaccess: NewOffsetLimitKeyedPagination: WithLimit: limit must be positive, got -1"},
		{"invalid ignored option", func() Paginator { return NewListNoPagination(WithLimit(0)) },
			"secureaccess: NewListNoPagination: WithLimit: limit must be positive, got 0"},
		{"empty items path, KeyedNoPagination", func() Paginator { return NewKeyedNoPagination(WithItemsPath("")) },
			"secureaccess: NewKeyedNoPagination: WithItemsPath: empty path"},
		{"empty items path, OffsetLimitKeyed", func() Paginator { return NewOffsetLimitKeyedPagination(WithItemsPath(""), WithLimit(2)) },
			"secureaccess: NewOffsetLimitKeyedPagination: WithItemsPath: empty path"},
		{"empty items path, PageLimitKeyed", func() Paginator { return NewPageLimitKeyedPagination(WithItemsPath("")) },
			"secureaccess: NewPageLimitKeyedPagination: WithItemsPath: empty path"},
		{"empty items path, CursorLimitKeyed", func() Paginator { return NewCursorLimitKeyedPagination(WithItemsPath("")) },
			"secureaccess: NewCursorLimitKeyedPagination: WithItemsPath: empty path"},
		{"empty total path", func() Paginator { return NewOffsetLimitKeyedPagination(WithTotalPath("")) },
			"secureaccess: NewOffsetLimitKeyedPagination: WithTotalPath: empty path"},
		{"empty items path, PageSizeKeyed", func() Paginator { return NewPageSizeKeyedPagination(WithItemsPath("")) },
			"secureaccess: NewPageSizeKeyedPagination: WithItemsPath: empty path"},
		{"nil option", func() Paginator { return NewPageLimitKeyedPagination(WithLimit(2), nil) },
			"secureaccess: NewPageLimitKeyedPagination: opts[1] is nil"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				r := recover()
				if r == nil {
					t.Fatalf("want panic %q, got none", tt.wantPanic)
				}
				if got := fmt.Sprint(r); got != tt.wantPanic {
					t.Fatalf("want panic %q, got %q", tt.wantPanic, got)
				}
			}()
			tt.build()
		})
	}
}

// TestUnusedPaginatorOptionsIgnored checks that options a paginator does not
// use leave it working with its defaults.
func TestUnusedPaginatorOptionsIgnored(t *testing.T) {
	items := testItems(5)
	tests := []struct {
		name    string
		p       Paginator
		handler func(r *http.Request) any
	}{
		{"items path on list", NewOffsetLimitListPagination(WithItemsPath("x")), offsetLimitListAPI(items)},
		{"items path on map", NewPageLimitMapPagination(WithItemsPath("x")), pageLimitMapAPI(items)},
		{"limit without paging", NewKeyedNoPagination(WithLimit(2)), constAPI(map[string]any{"results": items})},
		{"limit on list without paging", NewListNoPagination(WithLimit(2)), constAPI(items)},
		{"total path on cursor", NewCursorLimitKeyedPagination(WithTotalPath("x")), cursorLimitKeyedAPI(items, "items")},
		{"total path on list", NewPageLimitListPagination(WithTotalPath("x")), pageLimitListAPI(items)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, uris := fakeAPI(t, tt.handler)
			res, err := tt.p(context.Background(), client, "/x")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if n := len(res.Array()); n != len(items) {
				t.Errorf("want %d items, got %d: %s", len(items), n, res.Raw)
			}
			if got := uris(); len(got) != 1 {
				t.Errorf("want 1 request, got %v", got)
			}
		})
	}
}

// TestPaginatorOptionsIndependent checks that paginators built from the same
// strategy do not share settings.
func TestPaginatorOptionsIndependent(t *testing.T) {
	items := testItems(5)
	client, uris := fakeAPI(t, pageLimitListAPI(items))
	ctx := context.Background()

	small := NewPageLimitListPagination(WithLimit(2))
	def := NewPageLimitListPagination()
	if _, err := small(ctx, client, "/x"); err != nil {
		t.Fatal(err)
	}
	if _, err := def(ctx, client, "/x"); err != nil {
		t.Fatal(err)
	}
	got := uris()
	want := []string{"/x?limit=2&page=1", "/x?limit=2&page=2", "/x?limit=2&page=3", "/x?limit=100&page=1"}
	if !equalPaths(got, want) {
		t.Errorf("requests differ:\n got %v\nwant %v", got, want)
	}
}

// TestPageSizeKeyedPaginationEmpty checks an empty collection: a single
// request returning an empty array.
func TestPageSizeKeyedPaginationEmpty(t *testing.T) {
	client, uris := fakeAPI(t, constAPI(map[string]any{
		"data":       []any{},
		"pagination": map[string]int{"currentPage": 1, "totalItems": 0, "totalPages": 0},
	}))
	res, err := NewPageSizeKeyedPagination()(context.Background(), client, "/admin/v2/cloudApplicationInstances/10625/resources?skipExtractUserId=true&resourceType=CONTAINER")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Raw != "[]" {
		t.Errorf("want [], got %s", res.Raw)
	}
	want := []string{"/admin/v2/cloudApplicationInstances/10625/resources?page=1&resourceType=CONTAINER&size=100&skipExtractUserId=true"}
	if got := uris(); !equalPaths(got, want) {
		t.Errorf("requests differ:\n got %v\nwant %v", got, want)
	}
}

// TestPageSizeKeyedPaginationResources checks that items in "resources" are
// detected, with an empty "pagination" object ending paging at a short page.
func TestPageSizeKeyedPaginationResources(t *testing.T) {
	client, uris := fakeAPI(t, constAPI(map[string]any{
		"resources":  []map[string]any{{"id": 1, "resourceId": "arn:aws:s3:::my-bucket", "resourceName": "my-bucket", "resourceType": "CONTAINER"}},
		"pagination": map[string]any{},
	}))
	res, err := NewPageSizeKeyedPagination()(context.Background(), client, "/x")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := res.Get("0.resourceName").String(); got != "my-bucket" || len(res.Array()) != 1 {
		t.Errorf("want one item my-bucket, got %s", res.Raw)
	}
	if got := uris(); len(got) != 1 {
		t.Errorf("want 1 request, got %v", got)
	}
}

// TestPageSizeKeyedPaginationTotalPathOverride checks that WithTotalPath
// replaces the default "pagination.totalItems".
func TestPageSizeKeyedPaginationTotalPathOverride(t *testing.T) {
	items := testItems(4)
	client, uris := fakeAPI(t, func(r *http.Request) any {
		page, size := queryInt(r, "page", 1), queryInt(r, "size", 0)
		return map[string]any{"data": window(items, (page-1)*size, size), "meta": map[string]int{"count": len(items)}}
	})
	res, err := NewPageSizeKeyedPagination(WithTotalPath("meta.count"), WithLimit(2))(context.Background(), client, "/x")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n := len(res.Array()); n != len(items) {
		t.Errorf("want %d items, got %d", len(items), n)
	}
	if got := uris(); len(got) != 2 {
		t.Errorf("want 2 requests, got %v", got)
	}
}
