package httpx

import (
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
)

// The types below exist so that OpenAPI generation has something concrete to
// point at.
//
// The real envelopes carry `Data any`, which is exactly what makes one
// response parser enough for the whole API — and exactly what a schema
// generator cannot describe. Rather than contort the runtime types to suit the
// tooling, the shapes are restated here with concrete fields, and
// docs_test.go asserts that the restatement still matches the real thing. A
// field added to Meta without being added here fails that test rather than
// silently producing a lying specification.
//
// Nothing in the request path uses these.

// ErrorResponse is the error envelope, as returned by every failing endpoint.
type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is the body of an error response.
//
// Code is the stable machine-readable identifier; clients branch on it.
// Message is for humans and may change without notice — a client that parses
// it has built on sand.
type ErrorDetail struct {
	Code      string              `json:"code" example:"USER_EMAIL_TAKEN"`
	Message   string              `json:"message" example:"That email address is already registered"`
	Details   []apperr.FieldError `json:"details,omitempty"`
	RequestID string              `json:"request_id,omitempty" example:"0199a1c2-5a1e-7b3c-8f20-1f2e3d4c5b6a"`
	Timestamp time.Time           `json:"timestamp"`
}

// PageMeta is the pagination block on a collection response.
type PageMeta struct {
	Limit int `json:"limit" example:"20"`
	// NextCursor is opaque. Its encoding is not part of the API contract and
	// will change; a client that decodes it will break.
	NextCursor string `json:"next_cursor,omitempty"`
	HasMore    bool   `json:"has_more"`
	Total      *int64 `json:"total,omitempty"`
}
