package bootstrap

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/cache"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/middleware"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/validatorx"
)

// RouteRegistrar is the contract every module implements to expose HTTP
// endpoints.
//
// The router knows nothing about users, roles or any other business concept.
// Adding a module means adding one line to Modules(), not editing the router.
type RouteRegistrar interface {
	RegisterRoutes(r gin.IRouter)
}

// NewRouter builds the public HTTP router with the global middleware chain.
//
// The chain order is load-bearing; see the package comment in
// platform/middleware for why each position is what it is.
func NewRouter(c *Container, registrars ...RouteRegistrar) (*gin.Engine, error) {
	if !c.Config.App.Environment.IsLocal() {
		gin.SetMode(gin.ReleaseMode)
	}

	if err := validatorx.Register(); err != nil {
		return nil, err
	}

	// gin.New, not gin.Default: Default installs Gin's own logger and recovery,
	// which would duplicate ours and write unstructured text to stdout.
	r := gin.New()

	// Gin trusts all proxies by default, which means a client can spoof
	// X-Forwarded-For and defeat IP-based rate limiting. Trust only the
	// addresses we actually run behind.
	if err := r.SetTrustedProxies(c.Config.HTTP.TrustedProxies); err != nil {
		return nil, err
	}
	r.HandleMethodNotAllowed = true

	r.Use(
		middleware.Recovery(),
		middleware.RequestID(),
		otelgin.Middleware(c.Config.App.Name),
		middleware.Logging(c.Logger),
		middleware.Metrics(c.Metrics),
		middleware.BodyLimit(c.Config.HTTP.MaxBodyBytes),
		middleware.SecurityHeaders(c.Config.App.Environment.IsProduction()),
		middleware.CORS(c.Config.HTTP.CORSOrigins, c.Config.App.Environment.IsProduction()),
		// A coarse per-IP ceiling across the whole API, so that one client
		// cannot saturate the service. It is deliberately generous: it exists
		// to bound damage, not to shape traffic. The tight limits that matter
		// for security live on the auth routes, where the module registers
		// them.
		middleware.RateLimit(
			globalLimiter(c),
			globalRequestLimit(c),
			c.Config.RateLimit.GlobalWindow,
			middleware.ByIP("global"),
		),
	)

	// Unmatched routes get the same error envelope as everything else. An API
	// that returns Gin's default HTML 404 forces clients to special-case it.
	r.NoRoute(func(ctx *gin.Context) {
		httpx.Error(ctx, apperr.NotFound(apperr.CodeNotFound, "The requested endpoint does not exist"))
	})
	r.NoMethod(func(ctx *gin.Context) {
		httpx.Error(ctx, apperr.NotFound(apperr.CodeNotFound, "Method not allowed for this endpoint"))
	})

	// Liveness lives on the public router because the load balancer needs it.
	// Everything diagnostic lives on the admin router instead.
	r.GET("/livez", func(ctx *gin.Context) {
		ctx.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	// API versioning in the URL path: visible in logs and traces, cacheable,
	// and trivially routable at the edge.
	v1 := r.Group("/api/v1")
	for _, reg := range registrars {
		reg.RegisterRoutes(v1)
	}

	return r, nil
}

// globalLimiter returns nil when Redis is disabled, which makes the rate-limit
// middleware a no-op rather than something every call site must nil-check.
func globalLimiter(c *Container) middleware.Limiter {
	if c.Cache == nil || !c.Cache.Enabled() {
		return nil
	}
	return cache.NewRateLimiter(c.Cache)
}

// globalRequestLimit expresses "disabled" as a limit of zero, so the on/off
// decision lives in one place instead of being repeated at each registration.
func globalRequestLimit(c *Container) int {
	if !c.Config.RateLimit.Enabled {
		return 0
	}
	return c.Config.RateLimit.GlobalRequests
}
