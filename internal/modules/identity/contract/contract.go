// Package contract is the identity module's public surface.
//
// This package, and only this package, may be imported by another bounded
// context. test/architecture_test.go enforces that: a billing handler that
// reaches for identity's domain or repository fails the build.
//
// The rule exists because a modular monolith is only worth building if the
// modules can actually be separated later. Every import that crosses a
// boundary somewhere other than here is a line that would have to be redrawn —
// and in practice, rewritten — the day one of these contexts moves out into
// its own process.
//
// What identity offers the rest of the system is narrow on purpose: it can say
// who is calling, and whether that caller may do a named thing. It does not
// expose User, Role, or any repository. A module that needs user data asks for
// it over the API or reacts to a domain event; it does not read identity's
// tables.
package contract

import (
	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/middleware"
)

// Permission codes, as seeded by migration 000002.
//
// Constants rather than literals at call sites, so a typo is a compile error
// instead of a route that silently requires a permission nobody holds — which
// fails closed, and is therefore discovered by a confused user rather than by
// a test.
const (
	PermUserCreate = "user:create"
	PermUserRead   = "user:read"
	PermUserUpdate = "user:update"
	PermUserDelete = "user:delete"
	PermRoleRead   = "role:read"
	PermRoleAssign = "role:assign"
)

// Guard answers the two cross-cutting questions identity owns: who is this,
// and may they do this.
type Guard struct {
	issuer port.TokenIssuer
}

func NewGuard(issuer port.TokenIssuer) *Guard { return &Guard{issuer: issuer} }

var _ middleware.TokenVerifier = (*Guard)(nil)

// Verify turns an access token into a platform principal.
//
// The permissions in the token are the ones that were effective when it was
// issued. That is the stateless-token trade in one sentence: authorization
// costs no database round trip, and a permission revoked a minute ago is still
// honoured until the token expires. The access-token TTL is the size of that
// window, which is why the config validator caps it at an hour.
func (g *Guard) Verify(token string) (httpx.Principal, error) {
	claims, err := g.issuer.ParseAccessToken(token)
	if err != nil {
		// Already an *apperr.Error from the issuer, which distinguishes only
		// expired from invalid — deliberately, so a forger learns nothing
		// about which check rejected them.
		return httpx.Principal{}, err
	}

	return httpx.Principal{
		UserID:      claims.UserID,
		Email:       claims.Email,
		Roles:       claims.Roles,
		Permissions: claims.Permissions,
		TokenID:     claims.TokenID,
	}, nil
}

// Authenticate is the middleware that requires a valid access token.
func (g *Guard) Authenticate() gin.HandlerFunc {
	return middleware.Authenticate(g)
}

// Permits reports whether a principal holds a permission, honouring wildcards.
//
// The wildcard logic lives in the domain (Permission.Grants) rather than being
// reimplemented here or in platform. That matters: "does user:* grant
// user:delete" is a question about what a permission means, and a second
// implementation of it in middleware would eventually disagree with the first
// — which, for an authorization check, means either a lockout or a hole.
func (g *Guard) Permits(p httpx.Principal, required string) bool {
	want, err := domain.NewPermission(required)
	if err != nil {
		// A malformed requirement denies. Failing closed on our own typo is
		// the only safe reading.
		return false
	}

	for _, raw := range p.Permissions {
		held, err := domain.NewPermission(raw)
		if err != nil {
			// A token carrying an unparseable permission is ignored rather
			// than rejected: a stale token minted before a permission was
			// renamed should degrade to "cannot do that", not to a 500.
			continue
		}
		if held.Grants(want) {
			return true
		}
	}
	return false
}

// RequirePermission is the RBAC middleware.
//
// It is applied per route, after Authenticate. Resource-level rules — "you may
// read your own record" — are deliberately NOT expressible here, because
// middleware runs before the handler has loaded anything and cannot see which
// record is being asked for. Those checks belong in the handler, next to the
// data they are about; see the user detail handler for the pattern.
//
// The permission string is validated at construction, so a typo panics at
// startup rather than silently denying every request at 3am.
func (g *Guard) RequirePermission(required string) gin.HandlerFunc {
	// Panics on a malformed code. Routes are registered during boot, so this
	// is a failed deploy rather than a failed request.
	want := domain.MustPermission(required)

	return func(c *gin.Context) {
		principal, ok := httpx.CurrentPrincipal(c)
		if !ok {
			httpx.Error(c, apperr.Unauthorized(apperr.CodeUnauthenticated,
				"An access token is required"))
			return
		}

		if !g.Permits(principal, want.String()) {
			// 403, not 404. The caller is authenticated and the endpoint
			// exists; hiding that fact from someone we have already
			// identified buys nothing and makes the API maddening to use.
			httpx.Error(c, apperr.Forbidden(apperr.CodePermissionDenied,
				"You do not have permission to perform this action"))
			return
		}

		c.Next()
	}
}
