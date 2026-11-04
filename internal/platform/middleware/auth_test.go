package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/middleware"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

type stubVerifier struct {
	principal httpx.Principal
	err       error
	seen      string
}

func (v *stubVerifier) Verify(token string) (httpx.Principal, error) {
	v.seen = token
	if v.err != nil {
		return httpx.Principal{}, v.err
	}
	return v.principal, nil
}

func authed(v middleware.TokenVerifier) (*gin.Engine, *httpx.Principal) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	var captured httpx.Principal
	r.GET("/", middleware.Authenticate(v), func(c *gin.Context) {
		p, _ := httpx.CurrentPrincipal(c)
		captured = p
		c.String(http.StatusOK, "ok")
	})
	return r, &captured
}

func withHeader(t *testing.T, r *gin.Engine, value string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if value != "" {
		req.Header.Set("Authorization", value)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func okVerifier() *stubVerifier {
	return &stubVerifier{principal: httpx.Principal{
		UserID:      kernel.NewID(),
		Email:       "an.nguyen@example.com",
		Roles:       []string{"admin"},
		Permissions: []string{"user:*"},
	}}
}

func TestAuthenticate_PutsThePrincipalOnTheRequestContext(t *testing.T) {
	v := okVerifier()
	r, captured := authed(v)

	w := withHeader(t, r, "Bearer the-token")
	require.Equal(t, http.StatusOK, w.Code)

	assert.Equal(t, "the-token", v.seen)
	// On the REQUEST context, not only gin's store: command handlers take a
	// context.Context and have never heard of gin.
	assert.Equal(t, v.principal.UserID, captured.UserID)
	assert.Equal(t, []string{"user:*"}, captured.Permissions)
}

func TestAuthenticate_AcceptsAnyCaseOfTheScheme(t *testing.T) {
	r, _ := authed(okVerifier())

	// RFC 7235 makes the scheme token case-insensitive, and enough clients
	// send "bearer" that rejecting it produces support tickets rather than
	// security.
	for _, header := range []string{"Bearer x", "bearer x", "BEARER x"} {
		assert.Equal(t, http.StatusOK, withHeader(t, r, header).Code, header)
	}
}

func TestAuthenticate_RejectsMissingOrMalformedHeaders(t *testing.T) {
	r, _ := authed(okVerifier())

	for name, header := range map[string]string{
		"absent":       "",
		"no scheme":    "the-token",
		"wrong scheme": "Basic dXNlcjpwYXNz",
		"empty token":  "Bearer    ",
		"scheme only":  "Bearer",
	} {
		t.Run(name, func(t *testing.T) {
			w := withHeader(t, r, header)
			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.Contains(t, w.Body.String(), apperr.CodeUnauthenticated)
		})
	}
}

func TestAuthenticate_PropagatesTheVerifiersError(t *testing.T) {
	v := &stubVerifier{err: apperr.Unauthorized(apperr.CodeExpiredToken, "The access token has expired")}
	r, _ := authed(v)

	w := withHeader(t, r, "Bearer stale")
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// Expiry is the ONE reason that is disclosed, because a client has a
	// different and legitimate action to take: refresh, rather than send the
	// user back to a login screen. Every other rejection reason is collapsed
	// by the verifier before it reaches here.
	assert.Contains(t, w.Body.String(), apperr.CodeExpiredToken)
}

func TestAuthenticate_DoesNotRunTheHandlerOnFailure(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	reached := false
	r.GET("/", middleware.Authenticate(&stubVerifier{err: apperr.Unauthorized(apperr.CodeInvalidToken, "nope")}),
		func(c *gin.Context) { reached = true })

	withHeader(t, r, "Bearer bad")

	// httpx.Error aborts the chain. A middleware that wrote a 401 and then
	// let the handler run would serve the body of a protected endpoint with
	// an unauthorized status attached to it.
	assert.False(t, reached)
}

func TestRequireAuthenticated_RejectsAnonymous(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/", middleware.RequireAuthenticated(), func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}
