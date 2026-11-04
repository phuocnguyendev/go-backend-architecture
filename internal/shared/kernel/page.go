package kernel

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// Pagination defaults. The maximum is a hard cap enforced at the HTTP edge: an
// unbounded limit is a denial-of-service vector, not a feature.
const (
	DefaultLimit = 20
	MaxLimit     = 100
)

// SortDirection is restricted to two values so it can be interpolated into SQL
// safely after validation.
type SortDirection string

const (
	SortAsc  SortDirection = "ASC"
	SortDesc SortDirection = "DESC"
)

// Sort is a validated sort instruction. Field is only ever set from a
// per-endpoint allowlist; it is never taken verbatim from user input.
type Sort struct {
	Field     string
	Direction SortDirection
}

// Cursor is the keyset position of the last row of the previous page.
//
// Keyset pagination beats OFFSET for two reasons: it stays O(1) however deep
// you page, and it does not skip or duplicate rows when records are inserted
// while a client is paging.
type Cursor struct {
	CreatedAt time.Time `json:"c"`
	ID        ID        `json:"i"`
}

var ErrInvalidCursor = errors.New("invalid cursor")

// Encode renders the cursor as an opaque base64 string. Clients must treat it
// as a token, which keeps us free to change its contents later.
func (c Cursor) Encode() string {
	b, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeCursor parses a client-supplied cursor. A malformed cursor is a client
// error (400), never a server error.
func DecodeCursor(s string) (Cursor, error) {
	var c Cursor
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return c, ErrInvalidCursor
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, ErrInvalidCursor
	}
	if IsNil(c.ID) || c.CreatedAt.IsZero() {
		return c, ErrInvalidCursor
	}
	return c, nil
}

// PageRequest is the normalised paging input handed to a query handler.
type PageRequest struct {
	Limit  int
	Cursor *Cursor
	Sort   Sort
}

// Page is the result of a keyset-paginated query.
type Page[T any] struct {
	Items      []T
	NextCursor string
	HasMore    bool
	Limit      int
}

// NewPage builds a page from rows fetched with limit+1, which is how we detect
// "has more" without an extra COUNT query. COUNT on a large table is a full
// index scan; asking for one more row costs nothing.
func NewPage[T any](rows []T, limit int, cursorOf func(T) Cursor) Page[T] {
	p := Page[T]{Limit: limit, Items: rows}
	if len(rows) > limit {
		p.HasMore = true
		p.Items = rows[:limit]
	}
	if p.HasMore && len(p.Items) > 0 {
		p.NextCursor = cursorOf(p.Items[len(p.Items)-1]).Encode()
	}
	return p
}
