package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/cache"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/middleware"
)

// countingLimiter is an in-memory stand-in for the Redis-backed limiter.
//
// A test for "the sixth request in a minute is refused" is a test of the
// middleware, not of Redis. Running it against a container would make the
// fast suite depend on Docker to check four lines of header handling; the
// Lua script's own behaviour is exercised in the API integration tests.
type countingLimiter struct {
	counts map[string]int
	window time.Duration
}

func newCountingLimiter() *countingLimiter {
	return &countingLimiter{counts: map[string]int{}, window: time.Minute}
}

func (l *countingLimiter) Allow(_ context.Context, key string, limit int, window time.Duration) cache.Decision {
	l.counts[key]++
	n := l.counts[key]
	if n > limit {
		return cache.Decision{Allowed: false, Limit: limit, RetryAfter: window}
	}
	return cache.Decision{Allowed: true, Limit: limit, Remaining: limit - n}
}

// unavailableLimiter models a dead Redis.
type unavailableLimiter struct{}

func (unavailableLimiter) Allow(context.Context, string, int, time.Duration) cache.Decision {
	// The documented failure policy: allow. See cache.RateLimiter.Allow.
	return cache.Decision{Allowed: true, Limit: 1, Remaining: 1}
}

func routerWith(h ...gin.HandlerFunc) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/", append(h, func(c *gin.Context) { c.String(http.StatusOK, "ok") })...)
	return r
}

func get(t *testing.T, r *gin.Engine, ip string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = ip + ":40000"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestRateLimit_RefusesBeyondTheLimit(t *testing.T) {
	l := newCountingLimiter()
	r := routerWith(middleware.RateLimit(l, 3, time.Minute, middleware.ByIP("test")))

	for i := 1; i <= 3; i++ {
		w := get(t, r, "203.0.113.5")
		require.Equal(t, http.StatusOK, w.Code, "request %d should pass", i)
		assert.Equal(t, strconv.Itoa(3-i), w.Header().Get("X-RateLimit-Remaining"))
	}

	w := get(t, r, "203.0.113.5")
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
	// Retry-After is not optional. A 429 without it invites an immediate
	// retry loop, which makes the overload the limiter exists to prevent
	// strictly worse.
	assert.Equal(t, "60", w.Header().Get("Retry-After"))
	assert.Contains(t, w.Body.String(), apperr.CodeRateLimited)
}

func TestRateLimit_BucketsPerClientAddress(t *testing.T) {
	l := newCountingLimiter()
	r := routerWith(middleware.RateLimit(l, 1, time.Minute, middleware.ByIP("test")))

	require.Equal(t, http.StatusOK, get(t, r, "203.0.113.5").Code)
	require.Equal(t, http.StatusTooManyRequests, get(t, r, "203.0.113.5").Code)

	// A different client must have its own budget, or one noisy caller
	// becomes an outage for everyone behind a shared limit.
	assert.Equal(t, http.StatusOK, get(t, r, "198.51.100.9").Code)
}

func TestRateLimit_HeadersAreSentOnSuccessToo(t *testing.T) {
	l := newCountingLimiter()
	r := routerWith(middleware.RateLimit(l, 10, time.Minute, middleware.ByIP("test")))

	w := get(t, r, "203.0.113.5")
	// Informational on every response, so a well-behaved client can slow
	// down before it gets a 429 rather than after.
	assert.Equal(t, "10", w.Header().Get("X-RateLimit-Limit"))
	assert.Equal(t, "9", w.Header().Get("X-RateLimit-Remaining"))
}

func TestRateLimit_DisabledByZeroLimit(t *testing.T) {
	l := newCountingLimiter()
	r := routerWith(middleware.RateLimit(l, 0, time.Minute, middleware.ByIP("test")))

	for i := 0; i < 20; i++ {
		require.Equal(t, http.StatusOK, get(t, r, "203.0.113.5").Code)
	}
	// Expressing "off" as a limit of zero keeps the on/off decision in the
	// config layer instead of scattering `if enabled` through registration.
	assert.Empty(t, l.counts)
}

func TestRateLimit_NilLimiterIsANoop(t *testing.T) {
	r := routerWith(middleware.RateLimit(nil, 5, time.Minute, middleware.ByIP("test")))

	// Redis off must not mean every call site needs a nil check.
	assert.Equal(t, http.StatusOK, get(t, r, "203.0.113.5").Code)
}

func TestRateLimit_FailsOpenWhenTheLimiterIsUnavailable(t *testing.T) {
	r := routerWith(middleware.RateLimit(unavailableLimiter{}, 1, time.Minute, middleware.ByIP("test")))

	// The uncomfortable choice, made deliberately: failing closed would turn
	// a Redis outage into a total outage, while failing open leaves an
	// attacker unmetered during one. The second is survivable. It is also why
	// Redis being unreachable AT STARTUP is fatal.
	for i := 0; i < 5; i++ {
		assert.Equal(t, http.StatusOK, get(t, r, "203.0.113.5").Code)
	}
}
