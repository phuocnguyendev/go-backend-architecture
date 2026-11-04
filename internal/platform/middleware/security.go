package middleware

import (
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/logger"
)

// Recovery turns a panic into a 500 with the standard error envelope instead
// of a dropped connection, and logs the stack.
//
// Gin ships its own recovery; this one exists so the response shape matches
// every other error the API produces, and so the panic is logged with the
// request's correlation fields already attached.
func Recovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if r := recover(); r != nil {
				ctx := c.Request.Context()
				// zerolog's level methods have pointer receivers, so the
				// logger must be bound to a variable first.
				log := logger.FromContext(ctx)
				log.Error().
					Interface("panic", r).
					Bytes("stack", debug.Stack()).
					Str("path", c.Request.URL.Path).
					Msg("panic recovered")

				// A panic is by definition unexpected: the client learns
				// nothing beyond the request id.
				httpx.Error(c, apperr.Internal(nil))
			}
		}()
		c.Next()
	}
}

// BodyLimit caps the request body size.
//
// Without this, a single client streaming an endless body can drive the
// process into an OOM kill. MaxBytesReader makes the read fail rather than
// buffering, so the cost is bounded regardless of what the handler does.
func BodyLimit(maxBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
		c.Next()
	}
}

// SecurityHeaders applies the defensive headers that cost nothing and close
// whole classes of attack.
func SecurityHeaders(isProduction bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		// Stop browsers from MIME-sniffing a JSON response into something
		// executable.
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// This is a JSON API: it should never be allowed to execute or load
		// anything at all.
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		// Do not let intermediaries cache authenticated responses.
		h.Set("Cache-Control", "no-store")
		if isProduction {
			// Only meaningful over HTTPS, and dangerous to send from a
			// non-TLS dev server because browsers remember it.
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		c.Next()
	}
}

// CORS configures cross-origin access from an explicit allowlist.
//
// AllowCredentials with a wildcard origin is rejected by browsers and would be
// a serious hole if it were not: any site could read authenticated responses.
// The config validator already refuses "*" in production; this is the second
// line of defence.
func CORS(origins []string, isProduction bool) gin.HandlerFunc {
	cleaned := make([]string, 0, len(origins))
	for _, o := range origins {
		if o = strings.TrimSpace(o); o != "" && o != "*" {
			cleaned = append(cleaned, o)
		}
	}

	cfg := cors.Config{
		AllowOrigins: cleaned,
		AllowMethods: []string{http.MethodGet, http.MethodPost, http.MethodPut,
			http.MethodPatch, http.MethodDelete, http.MethodOptions},
		AllowHeaders: []string{"Authorization", "Content-Type", "Idempotency-Key",
			httpx.HeaderRequestID},
		ExposeHeaders:    []string{httpx.HeaderRequestID, "Location", "Retry-After"},
		AllowCredentials: true,
		// Cache the preflight so browsers stop re-asking on every request.
		MaxAge: 12 * time.Hour,
	}

	if len(cleaned) == 0 && !isProduction {
		// Local development convenience only: credentials are disabled in this
		// mode, so the permissive origin cannot be abused to read
		// authenticated responses.
		cfg.AllowAllOrigins = true
		cfg.AllowCredentials = false
		cfg.AllowOrigins = nil
	}

	return cors.New(cfg)
}
