package httpx

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// Principal is the authenticated caller, as the platform understands it.
//
// It lives in platform rather than in the identity module because every module
// needs to know who is calling, and none of them should have to import
// identity's internals to find out. What a permission string *means* — whether
// "user:*" grants "user:create" — is identity's business and is answered by
// identity's contract package. Platform only carries the strings.
type Principal struct {
	UserID kernel.ID
	Email  string
	Roles  []string
	// Permissions is the caller's effective set, already flattened across
	// roles by whoever issued the token.
	Permissions []string
	// TokenID is the jti of the access token this principal came from.
	TokenID string
}

// IsZero reports whether this is the empty principal, i.e. no authenticated
// caller.
func (p Principal) IsZero() bool { return kernel.IsNil(p.UserID) }

// HasRole is a coarse check. Prefer permissions: roles are an administrative
// grouping that changes with the org chart, permissions are what the code
// actually depends on. A handler that asks "is this person an admin?" has to
// be edited every time a new role should be allowed to do the thing.
func (p Principal) HasRole(name string) bool {
	for _, r := range p.Roles {
		if r == name {
			return true
		}
	}
	return false
}

type principalKey struct{}

// WithPrincipal stores the caller on the request context.
//
// The request context, not just gin's own key-value store: command handlers
// receive a context.Context and know nothing about gin, so this is the only
// place the two can meet.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFrom returns the caller, and false on an unauthenticated request.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok && !p.IsZero()
}

// CurrentPrincipal is the handler-side accessor.
//
// It returns false rather than panicking on an unauthenticated request. A
// panic would be "correct" in the sense that the route should have been behind
// the auth middleware — but a routing mistake that returns 401 is a bug report,
// and the same mistake that returns 500 at 3am is an incident.
func CurrentPrincipal(c *gin.Context) (Principal, bool) {
	return PrincipalFrom(c.Request.Context())
}
