package httpx

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// Every response in the API has one of exactly two shapes: an envelope with
// "data" (plus "meta" for collections), or an envelope with "error". Clients
// can therefore write one response parser instead of one per endpoint.

type envelope struct {
	Data any   `json:"data"`
	Meta *Meta `json:"meta,omitempty"`
}

// Meta carries pagination state for collection responses.
type Meta struct {
	Limit      int    `json:"limit"`
	NextCursor string `json:"next_cursor,omitempty"`
	HasMore    bool   `json:"has_more"`
	// Total is deliberately optional. COUNT(*) over a filtered table is an
	// index or sequential scan on every page request; we only pay for it when
	// a screen genuinely needs a total.
	Total *int64 `json:"total,omitempty"`
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code      string              `json:"code"`
	Message   string              `json:"message"`
	Details   []apperr.FieldError `json:"details,omitempty"`
	RequestID string              `json:"request_id,omitempty"`
	Timestamp time.Time           `json:"timestamp"`
}

// OK writes 200 with a single resource.
func OK(c *gin.Context, data any) {
	c.JSON(http.StatusOK, envelope{Data: data})
}

// Created writes 201 and the Location header, as required for a resource
// creation that produced a new addressable entity.
func Created(c *gin.Context, location string, data any) {
	if location != "" {
		c.Header("Location", location)
	}
	c.JSON(http.StatusCreated, envelope{Data: data})
}

// NoContent writes 204 for successful operations with nothing to return
// (DELETE, logout).
func NoContent(c *gin.Context) {
	c.Status(http.StatusNoContent)
}

// Accepted writes 202 for work that has been queued rather than completed.
func Accepted(c *gin.Context, data any) {
	c.JSON(http.StatusAccepted, envelope{Data: data})
}

// Paged writes a keyset-paginated collection. An empty page returns an empty
// array, never null — clients should not have to nil-check.
func Paged[T any](c *gin.Context, page kernel.Page[T]) {
	items := page.Items
	if items == nil {
		items = []T{}
	}
	c.JSON(http.StatusOK, envelope{
		Data: items,
		Meta: &Meta{
			Limit:      page.Limit,
			NextCursor: page.NextCursor,
			HasMore:    page.HasMore,
		},
	})
}
