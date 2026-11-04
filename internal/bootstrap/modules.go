package bootstrap

import (
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity"
)

// Modules builds every bounded context and returns their HTTP registrars.
//
// This function is the map of the system. Adding a bounded context means
// adding one block here and nothing else — the router, the server and the
// container stay untouched.
//
// Each module receives explicit dependencies rather than the Container itself.
// Passing the Container would make it a service locator: the module's real
// dependencies would become invisible, and a unit test would have to construct
// a database connection to instantiate a handler.
func Modules(c *Container) []RouteRegistrar {
	var registrars []RouteRegistrar

	identityModule := identity.New(identity.Deps{
		DB:        c.DB,
		Tx:        c.Tx,
		Cache:     c.Cache,
		Auth:      c.Config.Auth,
		RateLimit: c.Config.RateLimit,
		// Nil when Redis is off, which turns the auth throttle into a no-op.
		// That is the documented failure mode — see the comment on
		// cache.RateLimiter.Allow for why an unavailable limiter allows
		// rather than denies, and why Redis availability is therefore a
		// security control worth alerting on.
		Limiter: globalLimiter(c),
	})
	registrars = append(registrars, identityModule)

	// A second bounded context is added the same way:
	//
	//	billingModule := billing.New(billing.Deps{
	//	    DB:    c.DB,
	//	    Tx:    c.Tx,
	//	    Guard: identityModule.Guard(),   // authentication and RBAC
	//	})
	//	registrars = append(registrars, billingModule)
	//
	// Note what crosses the boundary: a Guard, which answers "who is calling
	// and may they do X". Not a user repository, not a User. A module that
	// needs user data asks for it over the API or reacts to a domain event —
	// and that restriction is enforced, not merely recommended, by
	// test/architecture_test.go.

	return registrars
}
