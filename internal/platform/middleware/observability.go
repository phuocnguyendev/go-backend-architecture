// Package middleware holds cross-cutting HTTP concerns.
//
// Order matters and is fixed at the composition root:
//
//	Recovery → RequestID → Tracing(otelgin) → Logging → Metrics →
//	BodyLimit → SecurityHeaders → CORS → RateLimit → [route] → Auth → RBAC
//
// Recovery is outermost so it catches panics from everything after it.
// RequestID precedes logging so every line is correlatable. Auth is per-route,
// not global, so that adding a public endpoint cannot accidentally require a
// token and adding a private one cannot accidentally skip it.
package middleware

import (
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/logger"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/telemetry"
)

// RequestID assigns a correlation id to every request, reusing the client's if
// it sent one. The id is placed on the context, echoed in the response header
// and included in every error body, so a user can quote it in a support ticket
// and an engineer can find the exact request.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.GetHeader(httpx.HeaderRequestID)
		if id == "" || len(id) > 64 {
			// Reject oversized client values: they end up in log indexes.
			id = uuid.NewString()
		}
		c.Header(httpx.HeaderRequestID, id)
		c.Request = c.Request.WithContext(httpx.WithRequestID(c.Request.Context(), id))
		c.Next()
	}
}

// Logging attaches a request-scoped logger and emits one access line per
// request.
//
// One line per request, not one per layer: structured logs are for querying,
// and a single wide event with all the fields is far more useful than six
// narrow ones you have to join by hand.
func Logging(base zerolog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		ctx := c.Request.Context()

		reqLog := base.With().
			Str("request_id", httpx.RequestIDFromContext(ctx)).
			Str("method", c.Request.Method).
			Str("path", c.Request.URL.Path).
			Logger()
		// Enrich with trace ids once the tracing middleware has opened a span.
		reqLog = logger.WithTrace(ctx, reqLog)

		c.Request = c.Request.WithContext(logger.WithContext(ctx, reqLog))

		c.Next()

		status := c.Writer.Status()
		evt := reqLog.Info()
		if status >= 500 {
			evt = reqLog.Error()
		} else if status >= 400 {
			evt = reqLog.Warn()
		}

		evt.
			Int("status", status).
			Dur("duration", time.Since(start)).
			Int("bytes", c.Writer.Size()).
			Str("client_ip", c.ClientIP()).
			// Never log the user agent or query string verbatim at info level
			// in a system handling personal data: query strings leak filters
			// that may themselves be personal data.
			Msg("http request")
	}
}

// Metrics records the RED signals. It labels by the matched route template, so
// cardinality stays bounded no matter how many distinct ids are requested.
func Metrics(m *telemetry.Metrics) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		m.HTTPInFlight.Inc()

		c.Next()

		m.HTTPInFlight.Dec()

		route := c.FullPath()
		if route == "" {
			// Unmatched routes all collapse into one series; otherwise a
			// scanner probing random URLs would explode cardinality.
			route = "unmatched"
		}
		m.HTTPRequests.WithLabelValues(
			c.Request.Method, route, strconv.Itoa(c.Writer.Status()),
		).Inc()
		m.HTTPDuration.WithLabelValues(c.Request.Method, route).
			Observe(time.Since(start).Seconds())
	}
}
