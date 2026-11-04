package http

import (
	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/contract"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/middleware"
)

// Routes registers the identity module's endpoints.
//
// Every route states its own authentication and authorization inline. The
// alternative — a global auth middleware with a public-route exemption list —
// fails in the wrong direction: forgetting to add a new public endpoint to the
// list makes it require a token nobody expected, and forgetting to REMOVE a
// now-private endpoint from it silently exposes it. Here, the worst mistake is
// omitting a guard, which an API test catches as a missing 401.
type Routes struct {
	users   *UserHandler
	auth    *AuthHandler
	guard   *contract.Guard
	limiter middleware.Limiter
	cfg     config.RateLimit
}

func NewRoutes(
	users *UserHandler,
	auth *AuthHandler,
	guard *contract.Guard,
	limiter middleware.Limiter,
	cfg config.RateLimit,
) *Routes {
	return &Routes{users: users, auth: auth, guard: guard, limiter: limiter, cfg: cfg}
}

func (r *Routes) RegisterRoutes(router gin.IRouter) {
	r.registerAuth(router)
	r.registerUsers(router)
}

func (r *Routes) registerAuth(router gin.IRouter) {
	// A tight per-IP limit, far below the global one. Credential stuffing is
	// the attack these three endpoints exist to resist, and it is the only
	// place in the API where an attacker gets an unlimited number of free
	// guesses if we let them.
	//
	// Keyed by address and NOT by the submitted email: a per-email limiter
	// would let anyone lock a known user out of their own account by posting
	// their address with nonsense passwords. Per-account protection is the
	// domain's lockout policy, which counts failures against the account
	// rather than requests against the endpoint.
	throttle := middleware.RateLimit(
		r.limiter,
		r.loginLimit(),
		r.cfg.LoginWindow,
		middleware.ByIP("auth"),
	)

	auth := router.Group("/auth")
	{
		// All three are unauthenticated in the bearer sense, and have to be:
		// you cannot present an access token you do not have yet, and refresh
		// must work precisely when the access token has expired.
		auth.POST("/login", throttle, r.auth.Login)
		auth.POST("/refresh", throttle, r.auth.Refresh)
		auth.POST("/logout", throttle, r.auth.Logout)
	}
}

func (r *Routes) registerUsers(router gin.IRouter) {
	users := router.Group("/users", r.guard.Authenticate())
	{
		users.POST("", r.guard.RequirePermission(contract.PermUserCreate), r.users.Create)
		users.GET("", r.guard.RequirePermission(contract.PermUserRead), r.users.List)

		// Static segments are registered before the parameterised one for
		// readability; gin's tree resolves static over wildcard regardless of
		// order, so "/users/search" can never be swallowed by "/users/:id".
		users.GET("/search", r.guard.RequirePermission(contract.PermUserRead), r.users.Search)

		// No permission beyond a valid token: reading your own record is not a
		// privilege, and requiring user:read here would mean every ordinary
		// account needed the permission to see anyone.
		users.GET("/me", r.users.Me)

		// Deliberately NOT behind RequirePermission. The rule is "your own
		// record, or user:read for anyone else's", and middleware runs before
		// the id has been parsed, so it cannot express the first half. The
		// check lives in the handler, next to the resource it is about.
		users.GET("/:id", r.users.GetByID)

		// Changing roles additionally needs role:assign, which the handler
		// checks once it can see whether the body mentions them.
		users.PATCH("/:id", r.guard.RequirePermission(contract.PermUserUpdate), r.users.Update)

		users.DELETE("/:id", r.guard.RequirePermission(contract.PermUserDelete), r.users.Delete)
	}
}

// loginLimit returns 0 when rate limiting is disabled, which makes the
// middleware a no-op. Expressing "off" as a limit of zero keeps the decision
// in one place rather than scattering `if cfg.Enabled` through route
// registration.
func (r *Routes) loginLimit() int {
	if !r.cfg.Enabled {
		return 0
	}
	return r.cfg.LoginRequests
}
