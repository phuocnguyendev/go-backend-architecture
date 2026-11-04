package contract_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/apptest"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/contract"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

func principal(perms ...string) httpx.Principal {
	return httpx.Principal{
		UserID:      kernel.NewID(),
		Email:       "an.nguyen@example.com",
		Permissions: perms,
	}
}

func guard() *contract.Guard { return contract.NewGuard(apptest.NewTokenIssuer()) }

func TestPermits_ExactMatch(t *testing.T) {
	g := guard()
	assert.True(t, g.Permits(principal("user:read"), contract.PermUserRead))
	assert.False(t, g.Permits(principal("user:read"), contract.PermUserDelete))
}

func TestPermits_HonoursWildcards(t *testing.T) {
	g := guard()

	// A wildcard in a HELD permission grants; the same wildcard asked for as
	// a REQUIREMENT must not be satisfiable by anything narrower, or
	// "user:read" would silently grant "user:*".
	assert.True(t, g.Permits(principal("user:*"), contract.PermUserDelete))
	assert.False(t, g.Permits(principal("user:read"), "user:*"))
}

func TestPermits_DeniesOnAMalformedRequirement(t *testing.T) {
	g := guard()

	// Failing closed on our own typo is the only safe reading: a requirement
	// nobody can satisfy produces a confused user, while one everybody
	// satisfies produces a breach.
	assert.False(t, g.Permits(principal("user:*"), "NOT A PERMISSION"))
}

func TestPermits_IgnoresUnparseablePermissionsInAToken(t *testing.T) {
	g := guard()

	// A token minted before a permission was renamed should degrade to
	// "cannot do that", not to a 500.
	p := principal("THIS IS NOT VALID", "user:read")
	assert.True(t, g.Permits(p, contract.PermUserRead))
	assert.False(t, g.Permits(p, contract.PermUserDelete))
}

func TestPermits_EmptyPrincipalGrantsNothing(t *testing.T) {
	assert.False(t, guard().Permits(httpx.Principal{}, contract.PermUserRead))
}

// ------------------------------------------------------------ RBAC middleware

func rbacRouter(g *contract.Guard, required string, p *httpx.Principal) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/",
		func(c *gin.Context) {
			if p != nil {
				c.Request = c.Request.WithContext(httpx.WithPrincipal(c.Request.Context(), *p))
			}
			c.Next()
		},
		g.RequirePermission(required),
		func(c *gin.Context) { c.String(http.StatusOK, "ok") },
	)
	return r
}

func call(t *testing.T, r *gin.Engine) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	return w
}

func TestRequirePermission_AllowsAndDenies(t *testing.T) {
	g := guard()

	holder := principal("user:delete")
	assert.Equal(t, http.StatusOK, call(t, rbacRouter(g, contract.PermUserDelete, &holder)).Code)

	reader := principal("user:read")
	w := call(t, rbacRouter(g, contract.PermUserDelete, &reader))
	// 403, not 404. The caller is authenticated and the endpoint exists;
	// pretending otherwise to someone we have already identified buys nothing
	// and makes the API maddening to use.
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), apperr.CodePermissionDenied)
}

func TestRequirePermission_RejectsAnonymous(t *testing.T) {
	w := call(t, rbacRouter(guard(), contract.PermUserRead, nil))

	// 401 rather than 403: the caller has not been identified at all, and the
	// action a client should take differs (authenticate, not give up).
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), apperr.CodeUnauthenticated)
}

func TestRequirePermission_PanicsAtStartupOnATypo(t *testing.T) {
	// Routes are registered during boot, so this is a failed deploy rather
	// than a request that silently denies everyone at 3am. The panic is the
	// feature.
	assert.Panics(t, func() { guard().RequirePermission("user delete") })
}

// ----------------------------------------------------------------- verifier

func TestVerify_MapsClaimsOntoThePrincipal(t *testing.T) {
	issuer := apptest.NewTokenIssuer()
	g := contract.NewGuard(issuer)

	userID := kernel.NewID()
	token, err := issuer.IssueAccessToken(port.AccessTokenClaims{
		UserID:      userID,
		Email:       "an.nguyen@example.com",
		Roles:       []string{"admin"},
		Permissions: []string{"user:*"},
		TokenID:     "jti-1",
	})
	require.NoError(t, err)

	got, err := g.Verify(token)
	require.NoError(t, err)

	assert.Equal(t, userID, got.UserID)
	assert.Equal(t, "an.nguyen@example.com", got.Email)
	assert.Equal(t, []string{"admin"}, got.Roles)
	assert.Equal(t, []string{"user:*"}, got.Permissions)
	assert.Equal(t, "jti-1", got.TokenID)
	assert.True(t, got.HasRole("admin"))
	assert.False(t, got.IsZero())
}
