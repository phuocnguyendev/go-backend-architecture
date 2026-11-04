package httpx

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/logger"
)

// statusFor is the single place in the codebase that maps a failure category
// to an HTTP status. Handlers never choose a status themselves, which is what
// keeps the API consistent as it grows.
func statusFor(kind apperr.Kind) int {
	switch kind {
	case apperr.KindValidation:
		// 422, not 400: the body parsed fine, it just violated a rule. 400 is
		// reserved for payloads we could not parse at all.
		return http.StatusUnprocessableEntity
	case apperr.KindNotFound:
		return http.StatusNotFound
	case apperr.KindConflict:
		return http.StatusConflict
	case apperr.KindUnauthorized:
		return http.StatusUnauthorized
	case apperr.KindForbidden:
		return http.StatusForbidden
	case apperr.KindRateLimited:
		return http.StatusTooManyRequests
	case apperr.KindUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// Error renders any error as the standard error envelope.
//
// It is the only error exit in the HTTP layer. Handlers call
// `httpx.Error(c, err); return` and nothing else.
func Error(c *gin.Context, err error) {
	ctx := c.Request.Context()
	appErr := apperr.From(err)
	status := statusFor(appErr.Kind)
	reqID := RequestIDFromContext(ctx)

	// Mark the span as failed so traces show the error without needing logs.
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.SetStatus(codes.Error, appErr.Code)
		span.RecordError(err)
	}

	log := logger.FromContext(ctx)
	switch {
	case status >= 500:
		// The full cause, including the wrapped error chain, goes to the logs
		// and never to the client. The request ID is the bridge between what
		// the user can see and what we can see.
		log.Error().
			Err(err).
			Str("code", appErr.Code).
			Int("status", status).
			Msg("request failed")
	case status == http.StatusTooManyRequests || status == http.StatusUnauthorized || status == http.StatusForbidden:
		// Security-relevant outcomes are worth a line at info level: they are
		// what you grep for during an incident.
		log.Info().
			Str("code", appErr.Code).
			Int("status", status).
			Str("client_ip", c.ClientIP()).
			Msg("request denied")
	default:
		log.Debug().
			Str("code", appErr.Code).
			Int("status", status).
			Msg("request rejected")
	}

	body := errorBody{
		Code:      appErr.Code,
		Message:   appErr.Message,
		Details:   appErr.Details,
		RequestID: reqID,
		Timestamp: time.Now().UTC(),
	}
	// AbortWithStatusJSON stops the remaining handler chain; without the abort
	// a later middleware could write a second body.
	c.AbortWithStatusJSON(status, errorEnvelope{Error: body})
}

// BadRequest is the one case that is not an *apperr.Error coming up from the
// application layer: the body could not be decoded at all.
func BadRequest(c *gin.Context, code, message string) {
	Error(c, &apperr.Error{
		Kind:    apperr.KindValidation,
		Code:    code,
		Message: message,
	})
}
