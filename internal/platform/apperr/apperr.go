// Package apperr defines the single error type that crosses layer boundaries.
//
// The design goal is that HTTP handlers contain zero error-inspection logic.
// Domain code returns typed sentinel errors; the application layer wraps them
// into *apperr.Error with a stable machine-readable code; one mapper in
// platform/httpx turns Kind into an HTTP status. Adding an error case should
// never mean editing a handler.
package apperr

import (
	"errors"
	"fmt"
)

// Kind is the coarse category of a failure. It is the only thing the HTTP
// layer looks at when choosing a status code.
type Kind uint8

const (
	// KindInternal is an unexpected failure. The cause is logged in full; the
	// client gets a generic message and a request ID.
	KindInternal Kind = iota
	// KindValidation means the request was syntactically or semantically
	// invalid. Maps to 422 (400 is reserved for unparseable payloads).
	KindValidation
	// KindNotFound means the resource does not exist, or exists but is not
	// visible to this caller. Collapsing those two is deliberate: distinguishing
	// them leaks the existence of records.
	KindNotFound
	// KindConflict means the request collided with the current state: a
	// duplicate unique value, a stale version, an illegal state transition.
	KindConflict
	// KindUnauthorized means no valid credentials were presented.
	KindUnauthorized
	// KindForbidden means valid credentials without sufficient permission.
	KindForbidden
	// KindRateLimited means the caller exceeded a quota.
	KindRateLimited
	// KindUnavailable means a dependency is down; the caller may retry.
	KindUnavailable
)

func (k Kind) String() string {
	switch k {
	case KindValidation:
		return "validation"
	case KindNotFound:
		return "not_found"
	case KindConflict:
		return "conflict"
	case KindUnauthorized:
		return "unauthorized"
	case KindForbidden:
		return "forbidden"
	case KindRateLimited:
		return "rate_limited"
	case KindUnavailable:
		return "unavailable"
	default:
		return "internal"
	}
}

// FieldError describes one failed validation rule. It is safe to return to the
// client: it names the field and the rule, never internal state.
type FieldError struct {
	Field string `json:"field"`
	Rule  string `json:"rule"`
	Param string `json:"param,omitempty"`
}

// Error is the application error carried across layers.
//
// Code is a stable, documented, machine-readable identifier such as
// "USER_EMAIL_TAKEN". Clients branch on Code, humans read Message. Changing a
// Code is a breaking API change; changing a Message is not.
type Error struct {
	Kind    Kind
	Code    string
	Message string
	Details []FieldError
	cause   error
}

func (e *Error) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap exposes the cause to errors.Is / errors.As so domain sentinels stay
// matchable after wrapping.
func (e *Error) Unwrap() error { return e.cause }

// WithCause attaches the underlying error. The cause is logged but never
// serialised to the client.
func (e *Error) WithCause(err error) *Error {
	e.cause = err
	return e
}

// WithDetails attaches per-field validation failures.
func (e *Error) WithDetails(d ...FieldError) *Error {
	e.Details = append(e.Details, d...)
	return e
}

func newError(kind Kind, code, msg string) *Error {
	return &Error{Kind: kind, Code: code, Message: msg}
}

// Constructors. Each takes an explicit code so grepping for a code in the
// codebase finds exactly where it originates.

func Validation(code, msg string) *Error   { return newError(KindValidation, code, msg) }
func NotFound(code, msg string) *Error     { return newError(KindNotFound, code, msg) }
func Conflict(code, msg string) *Error     { return newError(KindConflict, code, msg) }
func Unauthorized(code, msg string) *Error { return newError(KindUnauthorized, code, msg) }
func Forbidden(code, msg string) *Error    { return newError(KindForbidden, code, msg) }
func RateLimited(code, msg string) *Error  { return newError(KindRateLimited, code, msg) }
func Unavailable(code, msg string) *Error  { return newError(KindUnavailable, code, msg) }

// Internal wraps an unexpected error. The message is intentionally generic:
// the real cause goes to the logs, correlated by request ID.
func Internal(err error) *Error {
	return &Error{
		Kind:    KindInternal,
		Code:    CodeInternal,
		Message: "An unexpected error occurred",
		cause:   err,
	}
}

// From normalises any error into an *Error. Anything we did not classify is
// treated as internal, which is the safe default: an unclassified error must
// never leak its text to a client.
func From(err error) *Error {
	if err == nil {
		return nil
	}
	var appErr *Error
	if errors.As(err, &appErr) {
		return appErr
	}
	return Internal(err)
}

// IsKind reports whether err is (or wraps) an *Error of the given kind.
func IsKind(err error, kind Kind) bool {
	var appErr *Error
	return errors.As(err, &appErr) && appErr.Kind == kind
}
