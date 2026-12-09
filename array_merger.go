package secureaccess

import (
	"strings"

	"github.com/tidwall/gjson"
)

// arrayMerger merges items from several pages into a single JSON array. The
// zero value is an empty merger ready to use.
type arrayMerger struct {
	sb strings.Builder
	n  int
}

// add appends a single item.
func (m *arrayMerger) add(item gjson.Result) {
	if m.n > 0 {
		m.sb.WriteByte(',')
	}
	m.sb.WriteString(item.Raw)
	m.n++
}

// addAll appends the elements of a JSON array, or the values of a JSON object
// in response order, and returns how many were appended.
func (m *arrayMerger) addAll(r gjson.Result) int {
	n := 0
	r.ForEach(func(_, item gjson.Result) bool {
		m.add(item)
		n++
		return true
	})
	return n
}

// result returns the merged items as a JSON array, with the HTTP status code
// and request ID of last, the last page response.
func (m *arrayMerger) result(last Res) Res {
	return Res{
		Result:     gjson.Parse("[" + m.sb.String() + "]"),
		StatusCode: last.StatusCode,
		RequestID:  last.RequestID,
	}
}
