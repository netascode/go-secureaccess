package secureaccess

import (
	"context"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

// sensitiveHeaders are never logged in full; their values are replaced with a
// redaction marker.
var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
}

// formatHeaders renders HTTP headers as a single-line, log-friendly string with
// keys sorted for stable output. Values of sensitive headers are redacted, and
// multi-value headers are joined with ", ".
func formatHeaders(h http.Header) string {
	if len(h) == 0 {
		return "(none)"
	}

	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if sensitiveHeaders[strings.ToLower(k)] {
			parts = append(parts, k+": [REDACTED]")
			continue
		}
		parts = append(parts, k+": "+strings.Join(h[k], ", "))
	}

	return strings.Join(parts, " | ")
}

// setDefaultHeader sets header key to value unless the request already has it.
func setDefaultHeader(h http.Header, key, value string) {
	if h.Get(key) == "" {
		h.Set(key, value)
	}
}

// sensitiveKeyParts mark the JSON fields whose values are never logged: a
// field is sensitive when its name, lowercased and without "_" and "-",
// contains one of them.
var sensitiveKeyParts = []string{
	"password", "passphrase", "secret", "psk", "token", "privatekey", "apikey", "sharedkey", "credential",
}

var keySeparators = strings.NewReplacer("_", "", "-", "")

// isSensitiveKey reports whether the values of JSON field key are redacted
// from logs.
func isSensitiveKey(key string) bool {
	k := keySeparators.Replace(strings.ToLower(key))
	for _, p := range sensitiveKeyParts {
		if strings.Contains(k, p) {
			return true
		}
	}
	return false
}

// redactPayload returns a JSON payload for logging, compacted, with the values
// of sensitive fields (see sensitiveKeyParts) at any depth replaced by
// "[REDACTED]". A payload that is not valid JSON is returned unchanged.
func redactPayload(raw string) string {
	if raw == "" || !gjson.Valid(raw) {
		return raw
	}
	var sb strings.Builder
	sb.Grow(len(raw))
	writeRedacted(&sb, gjson.Parse(raw))
	return sb.String()
}

// writeRedacted writes r to sb, redacting the values of sensitive fields.
func writeRedacted(sb *strings.Builder, r gjson.Result) {
	switch {
	case r.IsObject():
		sb.WriteByte('{')
		first := true
		r.ForEach(func(k, v gjson.Result) bool {
			if !first {
				sb.WriteByte(',')
			}
			first = false
			sb.WriteString(k.Raw)
			sb.WriteByte(':')
			if isSensitiveKey(k.String()) {
				sb.WriteString(`"[REDACTED]"`)
			} else {
				writeRedacted(sb, v)
			}
			return true
		})
		sb.WriteByte('}')
	case r.IsArray():
		sb.WriteByte('[')
		first := true
		r.ForEach(func(_, v gjson.Result) bool {
			if !first {
				sb.WriteByte(',')
			}
			first = false
			writeRedacted(sb, v)
			return true
		})
		sb.WriteByte(']')
	default:
		sb.WriteString(r.Raw)
	}
}

// generateRequestID generates a random string of the specified length.
func generateRequestID(length int) string {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, length)
	for i := range b {
		b[i] = charset[rand.IntN(len(charset))]
	}
	return string(b)
}

// checks if the HTTP status code is retryable
func isRetryableStatus(code int) bool {
	return code == 429 || (code >= 500 && code <= 599)
}

// pathWithOffset returns path with the offset and limit query parameters set,
// replacing them if they are already present.
func pathWithOffset(path string, offset, limit int) (string, error) {
	u, err := url.Parse(path)
	if err != nil {
		return path, err
	}

	q := u.Query()
	q.Set("offset", strconv.Itoa(offset))
	q.Set("limit", strconv.Itoa(limit))
	u.RawQuery = q.Encode()

	return u.String(), nil
}

// pathWithPage returns path with the page query parameter and the page size
// query parameter sizeParam (e.g. "limit" or "size") set, replacing them if
// they are already present.
func pathWithPage(path string, page int, sizeParam string, limit int) (string, error) {
	u, err := url.Parse(path)
	if err != nil {
		return path, err
	}

	q := u.Query()
	q.Set("page", strconv.Itoa(page))
	q.Set(sizeParam, strconv.Itoa(limit))
	u.RawQuery = q.Encode()

	return u.String(), nil
}

// pathWithCursor returns path with the cursor and limit query parameters set,
// replacing them if they are already present. An empty cursor removes the
// cursor parameter, requesting the first page.
func pathWithCursor(path, cursor string, limit int) (string, error) {
	u, err := url.Parse(path)
	if err != nil {
		return path, err
	}

	q := u.Query()
	if cursor == "" {
		q.Del("cursor")
	} else {
		q.Set("cursor", cursor)
	}
	q.Set("limit", strconv.Itoa(limit))
	u.RawQuery = q.Encode()

	return u.String(), nil
}

// retryAfter parses the Retry-After header, given either as delay-seconds or as
// an HTTP-date. It reports false if the header is missing or malformed.
func retryAfter(h http.Header) (time.Duration, bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0, false
	}
	return max(time.Until(t), 0), true
}

// jitter adds a random 0-20% (at least up to 1s) on top of d, so clients that
// received the same Retry-After do not retry in lockstep. It never shortens d.
func jitter(d time.Duration) time.Duration {
	spread := max(d/5, time.Second)
	return d + rand.N(spread)
}

// sleepCtx waits for d, returning false early if ctx is done first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
