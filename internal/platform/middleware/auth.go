package middleware

import (
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
)

// bearerPrefix is compared case-insensitively. RFC 7235 makes the scheme
// token case-insensitive, and clients in the wild send "bearer" often enough
// that rejecting it produces support tickets rather than security.
const bearerPrefix = "bearer "

// TokenVerifier turns a bearer token into a principal.
//
// The interface is declared here, next to its consumer, and implemented by the
// identity module. That direction is what keeps platform free of business
// code: this package knows that requests carry tokens and that tokens identify
// someone, and nothing at all about JWTs, roles or how identity stores them.
//
// An implementation must return the SAME error for every reason a token is
// unacceptable except expiry. Distinguishing "bad signature" from "unknown
// issuer" tells an attacker which part of their forgery to work on next;
// expiry is called out separately only because a client has a legitimate and
// different action to take (refresh, rather than send the user to login).
type TokenVerifier interface {
	Verify(token string) (httpx.Principal, error)
}

// Authenticate requires a valid bearer token and puts the caller on the
// request context.
//
// It is applied per route group, never globally. That is a deliberate choice:
// with a global middleware plus an exemption list, adding a public endpoint
// means remembering to add it to the list, and forgetting is silent — the
// endpoint simply requires a token nobody expected. Here, forgetting the
// middleware means the endpoint is public, which is caught in review and in
// the API tests, because the test asserts a 401 that does not arrive.
func Authenticate(v TokenVerifier) gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := c.GetHeader("Authorization")
		if len(raw) <= len(bearerPrefix) || !strings.EqualFold(raw[:len(bearerPrefix)], bearerPrefix) {
			httpx.Error(c, apperr.Unauthorized(apperr.CodeUnauthenticated,
				"An access token is required"))
			return
		}

		token := strings.TrimSpace(raw[len(bearerPrefix):])
		if token == "" {
			httpx.Error(c, apperr.Unauthorized(apperr.CodeUnauthenticated,
				"An access token is required"))
			return
		}

		principal, err := v.Verify(token)
		if err != nil {
			httpx.Error(c, err)
			return
		}

		// Onto the REQUEST context, not only gin's store, so the principal
		// travels into command handlers that have never heard of gin.
		c.Request = c.Request.WithContext(httpx.WithPrincipal(c.Request.Context(), principal))
		c.Next()
	}
}

// RequireAuthenticated rejects an anonymous request without re-verifying a
// token.
//
// It exists for routes that sit behind Authenticate but are reached through a
// group where that is not locally obvious — belt and braces for the one
// mistake that matters, at the cost of a map lookup.
func RequireAuthenticated() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, ok := httpx.CurrentPrincipal(c); !ok {
			httpx.Error(c, apperr.Unauthorized(apperr.CodeUnauthenticated,
				"An access token is required"))
			return
		}
		c.Next()
	}
}
