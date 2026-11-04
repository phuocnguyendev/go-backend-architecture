// Package identity wires the identity bounded context together.
//
// This file is the module's composition root: the one place inside the module
// that knows every concrete type. Everything below it receives its
// dependencies as interface parameters, which is what lets a command handler
// be unit-tested with four fakes and no database.
//
// Note the shape of Deps. The module takes infrastructure handles and
// configuration — not the application's Container. Passing the Container would
// make it a service locator: the module's real dependencies would stop being
// visible, and a test would have to build a Redis client to construct a
// handler that never touches Redis.
package identity

import (
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/command"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/query"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/contract"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	identitycache "github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/infrastructure/cache"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/infrastructure/persistence"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/infrastructure/security"
	identityhttp "github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/presentation/http"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/cache"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/middleware"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
)

// Deps is what the module needs from the process.
type Deps struct {
	DB *gorm.DB
	Tx transaction.Manager

	// Cache is optional. Nil, or a disabled client, means the read store is
	// used directly and the command handlers hold a no-op invalidator.
	Cache *cache.Client
	// CacheTTL is the backstop for entries that an eviction missed. Zero
	// takes the package default.
	CacheTTL time.Duration

	Auth      config.Auth
	RateLimit config.RateLimit

	// Limiter is optional. A nil limiter disables rate limiting rather than
	// panicking, so a test or a worker process can construct the module
	// without a Redis client.
	Limiter middleware.Limiter

	// Clock is optional and defaults to the system clock. It is here so an
	// API test can pin time without reaching inside the module.
	Clock port.Clock
}

// Module is the module's public handle.
//
// Two methods, and that is the whole surface: it can register its routes, and
// it can hand other modules the guard they need to authenticate and authorize
// callers. Everything else stays inside.
type Module struct {
	routes *identityhttp.Routes
	guard  *contract.Guard
	seeder seeder
}

func New(d Deps) *Module {
	clock := d.Clock
	if clock == nil {
		clock = port.SystemClock{}
	}

	// ----------------------------------------------------------- adapters
	users := persistence.NewUserRepository(d.DB)
	roles := persistence.NewRoleRepository(d.DB)
	tokens := persistence.NewRefreshTokenRepository(d.DB)
	outbox := persistence.NewOutbox(d.DB)

	// The read store is wrapped in Redis when there is a Redis to wrap it in.
	// The decorator satisfies port.UserReadStore, so nothing above here can
	// tell the difference — and when the cache is off, the invalidator the
	// command handlers hold is a no-op rather than a nil they must check.
	var (
		readStore port.UserReadStore = persistence.NewUserReadStore(d.DB)
		userCache port.UserCache     = port.NoopUserCache{}
	)
	if d.Cache != nil && d.Cache.Enabled() {
		decorated := identitycache.NewUserReadStore(readStore, d.Cache, d.CacheTTL)
		readStore, userCache = decorated, decorated
	}

	hasher := security.NewArgon2Hasher(security.Argon2ParamsFromConfig(d.Auth))
	issuer := security.NewJWTIssuer(d.Auth)

	// The password policy is built from configuration here rather than being
	// read from config deep inside a handler. A use case that reaches for
	// global configuration is a use case you cannot test twice with different
	// settings.
	policy := domain.DefaultPasswordPolicy()
	policy.MinLength = d.Auth.MinPasswordLength
	policy.MaxLength = d.Auth.MaxPasswordLength

	lockout := domain.DefaultLockoutPolicy()

	// ------------------------------------------------------------ use cases
	createUser := command.NewCreateUserHandler(d.Tx, users, roles, hasher, outbox, clock, policy)
	updateUser := command.NewUpdateUserHandler(d.Tx, users, roles, outbox, userCache, clock)
	deleteUser := command.NewDeleteUserHandler(d.Tx, users, outbox, userCache, clock)

	login := command.NewLoginHandler(
		d.Tx, users, roles, tokens, hasher, issuer, outbox, clock, lockout, refreshTTL(d.Auth))
	refresh := command.NewRefreshSessionHandler(
		d.Tx, users, roles, tokens, issuer, clock, refreshTTL(d.Auth))
	logout := command.NewLogoutHandler(d.Tx, tokens, clock)

	getUser := query.NewGetUserByIDHandler(readStore)
	listUsers := query.NewListUsersHandler(readStore)
	searchUsers := query.NewSearchUsersHandler(readStore)

	// ---------------------------------------------------------- transport
	guard := contract.NewGuard(issuer)

	userHandler := identityhttp.NewUserHandler(
		createUser, updateUser, deleteUser,
		getUser, listUsers, searchUsers,
		guard,
	)
	authHandler := identityhttp.NewAuthHandler(login, refresh, logout)

	return &Module{
		routes: identityhttp.NewRoutes(userHandler, authHandler, guard, d.Limiter, d.RateLimit),
		guard:  guard,
		// The seed path reuses the same repositories, hasher and aggregate as
		// a real signup. A seeding path with its own INSERT is how you end up
		// with one account whose hash format the login code does not accept.
		seeder: seeder{
			tx:     d.Tx,
			users:  users,
			roles:  roles,
			outbox: outbox,
			hasher: hasher,
			clock:  clock,
			policy: policy,
		},
	}
}

// RegisterRoutes satisfies bootstrap.RouteRegistrar.
func (m *Module) RegisterRoutes(r gin.IRouter) { m.routes.RegisterRoutes(r) }

// Guard is how another bounded context authenticates and authorizes a caller.
//
// It returns the contract type, never anything from domain or application.
// That is the boundary: a billing module may ask "who is this and may they do
// X", and cannot reach a user record.
func (m *Module) Guard() *contract.Guard { return m.guard }

// refreshTTL guards against a misconfigured zero, which would make every
// issued token expire the instant it was created — a failure that looks like
// a mysterious intermittent logout rather than a configuration error.
func refreshTTL(a config.Auth) time.Duration {
	if a.RefreshTokenTTL <= 0 {
		return 30 * 24 * time.Hour
	}
	return a.RefreshTokenTTL
}
