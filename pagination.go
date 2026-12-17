package secureaccess

import (
	"context"
	"fmt"
	"log"

	"github.com/tidwall/gjson"
)

// Paginator performs a GET request and returns all items, merged from all
// pages, as a single plain JSON array. A response that is not paginated still
// yields its items as an array, and an empty collection yields []. A Paginator
// returns an error when it cannot find the items in the response. The
// returned Res carries the HTTP status code and request ID of the last page
// requested. All pages share the request ID set by Client.GetAllWithPaginator.
// The built-in paginators that request several pages return an error when a
// page repeats the previous one, as the endpoint then ignores the paging query
// parameter and would otherwise be paged forever.
type Paginator func(ctx context.Context, client *Client, path string, mods ...func(*Req)) (Res, error)

// itemKeys lists the top-level fields that may carry the items in keyed
// paginator responses, in detection order.
var itemKeys = []string{"results", "data", "items", "regions", "resources"}

// totalKeys lists the fields that may carry the total number of items in keyed
// paginator responses, in detection order.
var totalKeys = []string{"count", "total", "meta.total"}

// PaginatorOption configures a Paginator built by one of the New*Pagination
// constructors. Each constructor lists the options it uses, other options are
// ignored. A nil option or an invalid value makes the constructor panic.
// Paginators are meant to be built once, e.g. in package-level variables, so
// that an invalid option is reported when the program starts.
type PaginatorOption func(*paginatorConfig) error

// paginatorConfig holds the settings of a Paginator.
type paginatorConfig struct {
	// itemsPath is the GJSON path of the items array in keyed responses. Empty
	// means the field is detected from itemKeys.
	itemsPath string
	// totalPath is the GJSON path of the field representing total number of items in keyed
	// responses. Empty means the field is detected from totalKeys.
	totalPath string
	// limit is the number of items requested per page.
	limit int
	// sizeParam is the query parameter carrying the page size in page-based
	// keyed requests, "limit" or "size". Set by the strategy, not by options.
	sizeParam string
}

// WithItemsPath sets the GJSON path of the items array in keyed responses,
// e.g. "fileTypes" or "data.applications". Without it, the items are read
// from the first of the known top-level fields ("results", "data", "items",
// "regions", "resources") holding an array. Keys containing GJSON special
// characters (".", "*", "?") must be escaped with "\". Used by the keyed
// paginators.
func WithItemsPath(path string) PaginatorOption {
	return func(c *paginatorConfig) error {
		if path == "" {
			return fmt.Errorf("WithItemsPath: empty path")
		}
		c.itemsPath = path
		return nil
	}
}

// WithTotalPath sets the GJSON path of the total number of items in keyed
// responses, e.g. "total" or "meta.total". Without it, the total is read from
// the first of the known fields ("count", "total", "meta.total") present in
// the first page. Keys containing GJSON special characters (".", "*", "?")
// must be escaped with "\". Used by NewOffsetLimitKeyedPagination,
// NewPageLimitKeyedPagination and NewPageSizeKeyedPagination.
func WithTotalPath(path string) PaginatorOption {
	return func(c *paginatorConfig) error {
		if path == "" {
			return fmt.Errorf("WithTotalPath: empty path")
		}
		c.totalPath = path
		return nil
	}
}

// WithLimit sets the number of items requested per page. It must not exceed
// the maximum page size of the endpoint: paginators ending at a short page
// would stop after the first page without an error.
// NewOffsetLimitKeyedPagination is not affected, as it follows the total. Used
// by all paginators making paged requests.
func WithLimit(limit int) PaginatorOption {
	return func(c *paginatorConfig) error {
		if limit <= 0 {
			return fmt.Errorf("WithLimit: limit must be positive, got %d", limit)
		}
		c.limit = limit
		return nil
	}
}

// findItemsKey returns the configured items path, or the first of itemKeys
// holding an array in res, or "" if none does.
func (c paginatorConfig) findItemsKey(res Res) string {
	if c.itemsPath != "" {
		return c.itemsPath
	}
	for _, k := range itemKeys {
		if res.Get(k).IsArray() {
			return k
		}
	}
	return ""
}

// findTotalKey returns the configured total path, or the first of totalKeys
// present in res, or "" if none is.
func (c paginatorConfig) findTotalKey(res Res) string {
	if c.totalPath != "" {
		return c.totalPath
	}
	for _, k := range totalKeys {
		if res.Get(k).Exists() {
			return k
		}
	}
	return ""
}

// noItemsError returns the error for a response without the items array.
func (c paginatorConfig) noItemsError() error {
	if c.itemsPath != "" {
		return fmt.Errorf("no items array found in %q field", c.itemsPath)
	}
	return fmt.Errorf("no items array found in any of %q fields", itemKeys)
}

// pageGuard detects a server that ignores the paging query parameter and
// returns the same page again, which would make a paginator request pages
// forever (or, with a total, return the same items several times).
type pageGuard struct {
	// param names the ignored query parameter in the error.
	param string
	// prev is the raw JSON of the previous non-empty page.
	prev string
}

// check returns an error if page, a JSON array or object of items, is not
// empty and equal to the previous page.
func (g *pageGuard) check(page gjson.Result, desc string) error {
	empty := true
	page.ForEach(func(_, _ gjson.Result) bool {
		empty = false
		return false
	})
	if empty {
		return nil
	}
	if page.Raw == g.prev {
		return fmt.Errorf("%s repeats the previous page: the endpoint may not support the %q query parameter", desc, g.param)
	}
	g.prev = page.Raw
	return nil
}

// paginatorStrategy is a pagination algorithm with its default settings.
type paginatorStrategy struct {
	name     string
	defaults paginatorConfig
	run      func(ctx context.Context, client *Client, path string, cfg paginatorConfig, mods ...func(*Req)) (Res, error)
}

// build returns a Paginator running the strategy with opts applied to its
// defaults. It panics if an option is nil or invalid.
func (s paginatorStrategy) build(opts []PaginatorOption) Paginator {
	cfg := s.defaults
	for i, opt := range opts {
		if opt == nil {
			panic(fmt.Sprintf("secureaccess: New%s: opts[%d] is nil", s.name, i))
		}
		if err := opt(&cfg); err != nil {
			panic(fmt.Sprintf("secureaccess: New%s: %v", s.name, err))
		}
	}
	return func(ctx context.Context, client *Client, path string, mods ...func(*Req)) (Res, error) {
		return s.run(ctx, client, path, cfg, mods...)
	}
}

var (
	offsetLimitKeyed = paginatorStrategy{
		name:     "OffsetLimitKeyedPagination",
		defaults: paginatorConfig{limit: 100},
		run:      offsetLimitKeyedRun,
	}
	offsetLimitList = paginatorStrategy{
		name:     "OffsetLimitListPagination",
		defaults: paginatorConfig{limit: 1000},
		run:      offsetLimitListRun,
	}
	pageLimitKeyed = paginatorStrategy{
		name:     "PageLimitKeyedPagination",
		defaults: paginatorConfig{limit: 100, sizeParam: "limit"},
		run:      pageLimitKeyedRun,
	}
	pageSizeKeyed = paginatorStrategy{
		name:     "PageSizeKeyedPagination",
		defaults: paginatorConfig{limit: 100, sizeParam: "size", totalPath: "pagination.totalItems"},
		run:      pageLimitKeyedRun,
	}
	pageLimitMap = paginatorStrategy{
		name:     "PageLimitMapPagination",
		defaults: paginatorConfig{limit: 100},
		run:      pageLimitMapRun,
	}
	pageLimitList = paginatorStrategy{
		name:     "PageLimitListPagination",
		defaults: paginatorConfig{limit: 100},
		run:      pageLimitListRun,
	}
	cursorLimitKeyed = paginatorStrategy{
		name:     "CursorLimitKeyedPagination",
		defaults: paginatorConfig{limit: 100},
		run:      cursorLimitKeyedRun,
	}
	keyedNoPagination = paginatorStrategy{
		name: "KeyedNoPagination",
		run:  keyedNoPaginationRun,
	}
	listNoPagination = paginatorStrategy{
		name: "ListNoPagination",
		run:  listNoPaginationRun,
	}
	offsetLikePageLimitList = paginatorStrategy{
		name:     "OffsetLikePageLimitListPagination",
		defaults: paginatorConfig{limit: 100},
		run:      offsetLikePageLimitListRun,
	}
)

// NewOffsetLimitKeyedPagination returns a Paginator for responses carrying the
// total number of items and a top-level "limit" field, and the items in a
// top-level array. The items field is detected on the first page from itemKeys,
// unless WithItemsPath is set, and the total from totalKeys ("count", "total"
// or "meta.total"). It requests pages with the offset and limit query
// parameters, advancing the offset by the number of items received, until the
// total (as reported by the latest page) is reached, and merges their items
// into a single plain array. An empty page before the total is an error. A
// response without a total or "limit" is not paginated: it is returned as is
// when it is a plain array, otherwise its detected items array is returned. A
// total of 0
// yields an empty array, even when the items field is null or missing. When no
// items array is found otherwise, an error is returned. Options used:
// WithItemsPath, WithTotalPath and WithLimit (default 100).
// It panics if an option is nil or invalid.
func NewOffsetLimitKeyedPagination(opts ...PaginatorOption) Paginator {
	return offsetLimitKeyed.build(opts)
}

func offsetLimitKeyedRun(ctx context.Context, client *Client, path string, cfg paginatorConfig, mods ...func(*Req)) (Res, error) {
	maxItems := cfg.limit

	var merged arrayMerger
	var last Res
	offset := 0
	var count, limit int64
	var key, countKey string
	guard := pageGuard{param: "offset"}
	for {
		// Get URL path with offset and limit set
		urlPath, err := pathWithOffset(path, offset, maxItems)
		if err != nil {
			return Res{}, err
		}

		// Execute query
		raw, err := client.get(ctx, urlPath, mods...)
		if err != nil {
			return raw, err
		}
		last = raw

		// The first page tells where the items are and whether the response
		// is paginated
		if offset == 0 {
			// Detect the fields carrying the items and the total
			key = cfg.findItemsKey(raw)
			countKey = cfg.findTotalKey(raw)

			var countRes gjson.Result
			if countKey != "" {
				countRes = raw.Get(countKey)
			}
			limitRes := raw.Get("limit")

			// Pagination data not available, the response holds all items
			if !countRes.Exists() || !limitRes.Exists() {
				if raw.IsArray() {
					return raw, nil
				}
				if key != "" && raw.Get(key).IsArray() {
					return Res{Result: raw.Get(key), StatusCode: raw.StatusCode, RequestID: raw.RequestID}, nil
				}
				return raw, fmt.Errorf("%w and response is not an array", cfg.noItemsError())
			}

			count, limit = countRes.Int(), limitRes.Int()

			// An empty collection may carry a null items field
			if count == 0 {
				return merged.result(raw), nil
			}

			if key == "" || !raw.Get(key).IsArray() {
				return raw, cfg.noItemsError()
			}
		}

		items := raw.Get(key)
		if !items.IsArray() {
			return raw, fmt.Errorf("unexpected non-array %q field (type %s) at offset %d", key, items.Type, offset)
		}

		if offset == 0 {
			// All items are already returned in a single response
			if count <= limit {
				return Res{Result: items, StatusCode: raw.StatusCode, RequestID: raw.RequestID}, nil
			}
			log.Printf("[DEBUG] [ReqID: %s] Paginated response detected", raw.RequestID)
		} else if c := raw.Get(countKey); c.Exists() {
			// Follow the total, which shrinks if items are deleted meanwhile
			count = c.Int()
		}

		if err := guard.check(items, fmt.Sprintf("page at offset %d", offset)); err != nil {
			return raw, err
		}
		n := merged.addAll(items)

		// Advance by the items received rather than by the page size
		// requested, as the server may return fewer per page
		offset += n

		// If there are no more pages, stop reading
		if int64(offset) >= count {
			break
		}
		if n == 0 {
			return raw, fmt.Errorf("empty page at offset %d before reaching the total of %d items", offset, count)
		}

		log.Printf("[DEBUG] [ReqID: %s] Non-empty page, requesting next page at offset %d", raw.RequestID, offset)
	}

	return merged.result(last), nil
}

// NewOffsetLimitListPagination returns a Paginator for responses that are a
// plain JSON array of items, without any paging metadata. It requests pages
// with the offset and limit query parameters until a page returns fewer items
// than the page size, and merges them into a single array. A non-array response
// returns an error. Options used: WithLimit (default 1000).
// It panics if an option is nil or invalid.
func NewOffsetLimitListPagination(opts ...PaginatorOption) Paginator {
	return offsetLimitList.build(opts)
}

func offsetLimitListRun(ctx context.Context, client *Client, path string, cfg paginatorConfig, mods ...func(*Req)) (Res, error) {
	maxItems := cfg.limit

	var merged arrayMerger
	var last Res
	guard := pageGuard{param: "offset"}
	offset := 0
	for {
		// Get URL path with offset and limit set
		urlPath, err := pathWithOffset(path, offset, maxItems)
		if err != nil {
			return Res{}, err
		}

		// Execute query
		raw, err := client.get(ctx, urlPath, mods...)
		if err != nil {
			return raw, err
		}
		last = raw

		if !raw.IsArray() {
			return raw, fmt.Errorf("unexpected non-array response (type %s) at offset %d", raw.Type, offset)
		}
		if err := guard.check(raw.Result, fmt.Sprintf("page at offset %d", offset)); err != nil {
			return raw, err
		}

		// A short or empty page is the last one
		if merged.addAll(raw.Result) < maxItems {
			break
		}

		log.Printf("[DEBUG] [ReqID: %s] Full page at offset %d, requesting next page", raw.RequestID, offset)

		// Increase offset to get next bulk of data
		offset += maxItems
	}

	return merged.result(last), nil
}

// NewPageLimitKeyedPagination returns a Paginator for responses carrying the
// items in a top-level array, whose name is detected on the first page from
// itemKeys, unless WithItemsPath is set, and optionally the total number of
// items, detected on the first page from totalKeys ("count", "total" or
// "meta.total"). It requests pages with the page and limit query parameters,
// starting at page 1, until a page returns fewer items than the page size or
// the total is reached, and merges their items into a single plain array. When
// no items array is found, an error is returned. Options used: WithItemsPath,
// WithTotalPath and WithLimit (default 100).
// It panics if an option is nil or invalid.
func NewPageLimitKeyedPagination(opts ...PaginatorOption) Paginator {
	return pageLimitKeyed.build(opts)
}

func pageLimitKeyedRun(ctx context.Context, client *Client, path string, cfg paginatorConfig, mods ...func(*Req)) (Res, error) {
	maxItems := cfg.limit

	var merged arrayMerger
	var last Res
	var key, totalField string
	guard := pageGuard{param: "page"}
	var collected int64
	for page := 1; ; page++ {
		// Get URL path with page and page size set
		urlPath, err := pathWithPage(path, page, cfg.sizeParam, maxItems)
		if err != nil {
			return Res{}, err
		}

		// Execute query
		raw, err := client.get(ctx, urlPath, mods...)
		if err != nil {
			return raw, err
		}
		last = raw

		// Detect the fields carrying the items and the total on the first page
		if page == 1 {
			key = cfg.findItemsKey(raw)
			if key == "" || !raw.Get(key).IsArray() {
				return raw, cfg.noItemsError()
			}
			totalField = cfg.findTotalKey(raw)
		}

		items := raw.Get(key)
		if !items.IsArray() {
			return raw, fmt.Errorf("unexpected non-array %q field (type %s) on page %d", key, items.Type, page)
		}

		if err := guard.check(items, fmt.Sprintf("page %d", page)); err != nil {
			return raw, err
		}
		n := merged.addAll(items)
		collected += int64(n)

		// A short or empty page, or reaching the total, ends the collection
		var total gjson.Result
		if totalField != "" {
			total = raw.Get(totalField)
		}
		if n < maxItems || (total.Exists() && collected >= total.Int()) {
			break
		}

		log.Printf("[DEBUG] [ReqID: %s] Full page %d, requesting next page", raw.RequestID, page)
	}

	return merged.result(last), nil
}

// NewPageSizeKeyedPagination returns a Paginator that behaves like
// NewPageLimitKeyedPagination, but requests pages with the page and size query
// parameters, and reads the total number of items from "pagination.totalItems"
// unless WithTotalPath is set, e.g. for responses like
// {"data": [...], "pagination": {"currentPage": 1, "totalItems": 0, "totalPages": 0}}.
// Options used: WithItemsPath, WithTotalPath and WithLimit (default 100).
// It panics if an option is nil or invalid.
func NewPageSizeKeyedPagination(opts ...PaginatorOption) Paginator {
	return pageSizeKeyed.build(opts)
}

// NewPageLimitMapPagination returns a Paginator for responses that are a JSON
// object mapping item IDs to items, without any paging metadata. It requests
// pages with the page and limit query parameters, starting at page 1, until a
// page returns fewer items than the page size or an empty object or array, and
// merges the item values, in response order, into a single plain array. Any
// other response returns an error. Options used: WithLimit (default 100).
// It panics if an option is nil or invalid.
func NewPageLimitMapPagination(opts ...PaginatorOption) Paginator {
	return pageLimitMap.build(opts)
}

func pageLimitMapRun(ctx context.Context, client *Client, path string, cfg paginatorConfig, mods ...func(*Req)) (Res, error) {
	maxItems := cfg.limit

	var merged arrayMerger
	var last Res
	guard := pageGuard{param: "page"}
	for page := 1; ; page++ {
		// Get URL path with page and limit set
		urlPath, err := pathWithPage(path, page, "limit", maxItems)
		if err != nil {
			return Res{}, err
		}

		// Execute query
		raw, err := client.get(ctx, urlPath, mods...)
		if err != nil {
			return raw, err
		}
		last = raw

		// An empty list means there are no more items
		if raw.IsArray() && len(raw.Array()) == 0 {
			break
		}

		if !raw.IsObject() {
			return raw, fmt.Errorf("unexpected non-object response (type %s) on page %d", raw.Type, page)
		}

		if err := guard.check(raw.Result, fmt.Sprintf("page %d", page)); err != nil {
			return raw, err
		}

		// Append the map values, dropping their keys. A short or empty page is
		// the last one.
		if merged.addAll(raw.Result) < maxItems {
			break
		}

		log.Printf("[DEBUG] [ReqID: %s] Full page %d, requesting next page", raw.RequestID, page)
	}

	return merged.result(last), nil
}

// NewPageLimitListPagination returns a Paginator for responses that are a plain
// JSON array of items, without any paging metadata. It requests pages with the
// page and limit query parameters, starting at page 1, until a page returns
// fewer items than the page size, and merges them into a single array. A
// non-array response returns an error. Options used: WithLimit (default 100).
// It panics if an option is nil or invalid.
func NewPageLimitListPagination(opts ...PaginatorOption) Paginator {
	return pageLimitList.build(opts)
}

func pageLimitListRun(ctx context.Context, client *Client, path string, cfg paginatorConfig, mods ...func(*Req)) (Res, error) {
	maxItems := cfg.limit

	var merged arrayMerger
	var last Res
	guard := pageGuard{param: "page"}
	for page := 1; ; page++ {
		// Get URL path with page and limit set
		urlPath, err := pathWithPage(path, page, "limit", maxItems)
		if err != nil {
			return Res{}, err
		}

		// Execute query
		raw, err := client.get(ctx, urlPath, mods...)
		if err != nil {
			return raw, err
		}
		last = raw

		if !raw.IsArray() {
			return raw, fmt.Errorf("unexpected non-array response (type %s) on page %d", raw.Type, page)
		}
		if err := guard.check(raw.Result, fmt.Sprintf("page %d", page)); err != nil {
			return raw, err
		}

		// A short or empty page is the last one
		if merged.addAll(raw.Result) < maxItems {
			break
		}

		log.Printf("[DEBUG] [ReqID: %s] Full page %d, requesting next page", raw.RequestID, page)
	}

	return merged.result(last), nil
}

// NewCursorLimitKeyedPagination returns a Paginator for responses carrying the
// items in a top-level array, whose name is detected on the first page from
// itemKeys, unless WithItemsPath is set, and the cursor of the next page in a
// top-level "cursor" field. It requests pages with the cursor and limit query
// parameters, starting without a cursor, until a response has no cursor or an
// empty one, and merges their items into a single plain array. When no items
// array is found, or the server returns the same cursor twice, an error is
// returned. Options used: WithItemsPath and WithLimit (default 100).
// It panics if an option is nil or invalid.
func NewCursorLimitKeyedPagination(opts ...PaginatorOption) Paginator {
	return cursorLimitKeyed.build(opts)
}

func cursorLimitKeyedRun(ctx context.Context, client *Client, path string, cfg paginatorConfig, mods ...func(*Req)) (Res, error) {
	maxItems := cfg.limit

	var merged arrayMerger
	var last Res
	var key string
	seen := map[string]bool{}
	cursor := ""
	for page := 1; ; page++ {
		// Get URL path with cursor and limit set
		urlPath, err := pathWithCursor(path, cursor, maxItems)
		if err != nil {
			return Res{}, err
		}

		// Execute query
		raw, err := client.get(ctx, urlPath, mods...)
		if err != nil {
			return raw, err
		}
		last = raw

		// Detect the field carrying the items on the first page
		if page == 1 {
			key = cfg.findItemsKey(raw)
			if key == "" || !raw.Get(key).IsArray() {
				return raw, cfg.noItemsError()
			}
		}

		items := raw.Get(key)
		if !items.IsArray() {
			return raw, fmt.Errorf("unexpected non-array %q field (type %s) on page %d", key, items.Type, page)
		}

		merged.addAll(items)

		// A missing or empty cursor marks the last page
		cursor = raw.Get("cursor").String()
		if cursor == "" {
			break
		}

		// Guard against a server looping over the same pages
		if seen[cursor] {
			return raw, fmt.Errorf("cursor %q repeated on page %d", cursor, page)
		}
		seen[cursor] = true

		log.Printf("[DEBUG] [ReqID: %s] Cursor %q on page %d, requesting next page", raw.RequestID, cursor, page)
	}

	return merged.result(last), nil
}

// NewKeyedNoPagination returns a Paginator that returns all items in a single
// request without any paging. The items are read from a top-level array, whose
// name is detected from itemKeys, unless WithItemsPath is set. Options used:
// WithItemsPath.
// It panics if an option is nil or invalid.
func NewKeyedNoPagination(opts ...PaginatorOption) Paginator {
	return keyedNoPagination.build(opts)
}

func keyedNoPaginationRun(ctx context.Context, client *Client, path string, cfg paginatorConfig, mods ...func(*Req)) (Res, error) {

	// Execute query
	raw, err := client.get(ctx, path, mods...)
	if err != nil {
		return raw, err
	}
	key := cfg.findItemsKey(raw)
	if key == "" || !raw.Get(key).IsArray() {
		return raw, cfg.noItemsError()
	}
	raw.Result = raw.Get(key)
	return raw, nil
}

// NewListNoPagination returns a Paginator that returns all items in a single
// request without any paging. The response must be a plain JSON array,
// otherwise an error is returned. It uses no options, and exists so that all
// paginators can be built the same way.
// It panics if an option is nil or invalid.
func NewListNoPagination(opts ...PaginatorOption) Paginator {
	return listNoPagination.build(opts)
}

func listNoPaginationRun(ctx context.Context, client *Client, path string, _ paginatorConfig, mods ...func(*Req)) (Res, error) {

	// Execute query
	raw, err := client.get(ctx, path, mods...)
	if err != nil {
		return raw, err
	}
	if !raw.IsArray() {
		return raw, fmt.Errorf("unexpected non-array response (type %s)", raw.Type)
	}
	return raw, nil
}

// NewOffsetLikePageLimitListPagination returns a Paginator that behaves like
// NewPageLimitListPagination, but uses an offset parameter, where in fact this
// behaves like a page. Pages are requested until an empty page is returned.
// Options used: WithLimit (default 100).
// It panics if an option is nil or invalid.
func NewOffsetLikePageLimitListPagination(opts ...PaginatorOption) Paginator {
	return offsetLikePageLimitList.build(opts)
}

func offsetLikePageLimitListRun(ctx context.Context, client *Client, path string, cfg paginatorConfig, mods ...func(*Req)) (Res, error) {
	maxItems := cfg.limit

	var merged arrayMerger
	var last Res
	guard := pageGuard{param: "offset"}
	for offset := 0; ; offset += 1 {
		// Get URL path with offset and limit set
		urlPath, err := pathWithOffset(path, offset, maxItems)
		if err != nil {
			return Res{}, err
		}

		// Execute query
		raw, err := client.get(ctx, urlPath, mods...)
		if err != nil {
			return raw, err
		}
		last = raw

		if !raw.IsArray() {
			return raw, fmt.Errorf("unexpected non-array response (type %s) at offset %d", raw.Type, offset)
		}
		if err := guard.check(raw.Result, fmt.Sprintf("page at offset %d", offset)); err != nil {
			return raw, err
		}

		// Only an empty page marks the end
		if merged.addAll(raw.Result) == 0 {
			break
		}

		log.Printf("[DEBUG] [ReqID: %s] Non-empty page at offset %d, requesting next page", raw.RequestID, offset)
	}

	return merged.result(last), nil
}
