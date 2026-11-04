package httpx

import (
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// SortAllowlist maps the sort key a client may send to the physical column it
// resolves to. This indirection is a security control, not a convenience: the
// column name is interpolated into SQL (you cannot parameterise an ORDER BY
// column), so it must never originate from user input.
//
//	var userSorts = httpx.SortAllowlist{
//	    "created_at": "u.created_at",
//	    "email":      "u.email",
//	}
type SortAllowlist map[string]string

// ParsePage reads limit, cursor and sort from the query string and returns a
// normalised, validated request.
//
// Query grammar:
//
//	?limit=20&cursor=<opaque>&sort=-created_at
//
// A leading '-' means descending. Anything unrecognised is a 422, never a
// silent fallback: silently ignoring an unknown sort field produces bug reports
// that take hours to track down.
func ParsePage(c *gin.Context, allowed SortAllowlist, defaultSort string) (kernel.PageRequest, error) {
	req := kernel.PageRequest{Limit: kernel.DefaultLimit}

	if raw := c.Query("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return req, apperr.Validation(apperr.CodeValidation, "limit must be a positive integer").
				WithDetails(apperr.FieldError{Field: "limit", Rule: "positive_integer"})
		}
		// Clamp rather than reject: a client asking for 1000 wants "as many as
		// possible", and failing the request helps nobody. The cap still holds.
		if n > kernel.MaxLimit {
			n = kernel.MaxLimit
		}
		req.Limit = n
	}

	if raw := c.Query("cursor"); raw != "" {
		cur, err := kernel.DecodeCursor(raw)
		if err != nil {
			return req, apperr.Validation(apperr.CodeInvalidCursor, "The pagination cursor is malformed or expired").
				WithDetails(apperr.FieldError{Field: "cursor", Rule: "opaque_cursor"})
		}
		req.Cursor = &cur
	}

	raw := c.DefaultQuery("sort", defaultSort)
	field, dir := raw, kernel.SortAsc
	if strings.HasPrefix(raw, "-") {
		field, dir = raw[1:], kernel.SortDesc
	}
	column, ok := allowed[field]
	if !ok {
		return req, apperr.Validation(apperr.CodeInvalidSort, "Unsupported sort field").
			WithDetails(apperr.FieldError{Field: "sort", Rule: "allowed_values", Param: strings.Join(keys(allowed), ",")})
	}
	req.Sort = kernel.Sort{Field: column, Direction: dir}

	return req, nil
}

func keys(m SortAllowlist) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// PathID parses a UUID path parameter. A malformed id is a 404 rather than a
// 422: "/users/not-a-uuid" names no resource, and returning 404 avoids telling
// a prober anything about our id format.
func PathID(c *gin.Context, name string) (kernel.ID, error) {
	id, err := kernel.ParseID(c.Param(name))
	if err != nil {
		return kernel.NilID, apperr.NotFound(apperr.CodeNotFound, "Resource not found")
	}
	return id, nil
}
