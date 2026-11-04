package middleware

import (
	"context"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/cache"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
)

// Limiter is the counting backend. Declared here so the middleware can be
// tested with an in-memory implementation rather than a Redis container: a
// test for "the sixth request in a minute is refused" should not need Docker.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) cache.Decision
}

// KeyFunc derives the bucket a request counts against.
type KeyFunc func(c *gin.Context) string

// ByIP buckets per client address.
//
// c.ClientIP() honours X-Forwarded-For only for proxies the router was told to
// trust — which is why SetTrustedProxies in the router is a rate-limiting
// control and not just tidiness. Without it, any client can send its own
// X-Forwarded-For and get a fresh bucket on every request.
func ByIP(prefix string) KeyFunc {
	return func(c *gin.Context) string { return prefix + ":" + c.ClientIP() }
}

// ByPrincipal buckets per authenticated user, falling back to IP for anonymous
// requests. Use it for limits on expensive authenticated work, where one
// account behind a corporate NAT should not exhaust everyone else's budget.
func ByPrincipal(prefix string) KeyFunc {
	return func(c *gin.Context) string {
		if p, ok := httpx.CurrentPrincipal(c); ok {
			return prefix + ":user:" + p.UserID.String()
		}
		return prefix + ":ip:" + c.ClientIP()
	}
}

// RateLimit refuses requests beyond limit per window.
//
// On the login route this is keyed by IP and NOT by email address. Keying by
// the submitted address looks more precise and is a trap: anyone could lock a
// known user out of their own account by posting their email with garbage
// passwords. Per-account protection is the lockout policy in the domain, which
// counts failures against the account rather than attempts against the
// endpoint — the two are complementary and neither replaces the other.
func RateLimit(l Limiter, limit int, window time.Duration, key KeyFunc) gin.HandlerFunc {
	if l == nil || limit <= 0 {
		// Disabled: hand back a middleware that does nothing rather than
		// making every call site nil-check.
		return func(c *gin.Context) { c.Next() }
	}

	limitHeader := strconv.Itoa(limit)

	return func(c *gin.Context) {
		d := l.Allow(c.Request.Context(), key(c), limit, window)

		// The headers are informational and are sent on every response, not
		// only on a refusal, so a well-behaved client can slow down before it
		// gets a 429 rather than after.
		h := c.Writer.Header()
		h.Set("X-RateLimit-Limit", limitHeader)
		h.Set("X-RateLimit-Remaining", strconv.Itoa(d.Remaining))

		if d.Allowed {
			c.Next()
			return
		}

		retry := int(d.RetryAfter.Seconds())
		if retry < 1 {
			retry = 1
		}
		// Retry-After in seconds, as RFC 9110 defines it. Clients and CDNs
		// honour this automatically; a 429 without it invites an immediate
		// retry loop that makes the overload worse.
		h.Set("Retry-After", strconv.Itoa(retry))

		httpx.Error(c, apperr.RateLimited(apperr.CodeRateLimited,
			"Too many requests; slow down and try again shortly"))
	}
}
