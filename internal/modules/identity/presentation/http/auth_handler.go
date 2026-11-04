package http

import (
	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/command"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
)

// AuthHandler is the session lifecycle: open, rotate, close.
//
// All three endpoints are unauthenticated in the bearer-token sense — you
// cannot present an access token you do not have yet, and a refresh must keep
// working after the access token has expired, which is the entire point of
// having one.
type AuthHandler struct {
	login   *command.LoginHandler
	refresh *command.RefreshSessionHandler
	logout  *command.LogoutHandler
}

func NewAuthHandler(
	login *command.LoginHandler,
	refresh *command.RefreshSessionHandler,
	logout *command.LogoutHandler,
) *AuthHandler {
	return &AuthHandler{login: login, refresh: refresh, logout: logout}
}

// Login godoc
//
//	@Summary		Sign in
//	@Description	Exchanges credentials for an access token and a refresh token. Rate limited per client address. A failed attempt counts against the account's lockout threshold; five consecutive failures suspend it.
//	@Tags			auth
//	@Accept			json
//	@Produce		json
//	@Param			body	body		LoginRequest	true	"Credentials"
//	@Success		200		{object}	AuthResponse
//	@Failure		401		{object}	httpx.ErrorResponse	"Wrong credentials, or no such account — the two are indistinguishable by design"
//	@Failure		403		{object}	httpx.ErrorResponse	"Credentials correct but the account may not sign in"
//	@Failure		422		{object}	httpx.ErrorResponse
//	@Failure		429		{object}	httpx.ErrorResponse	"Too many attempts"
//	@Router			/auth/login [post]
func (h *AuthHandler) Login(c *gin.Context) {
	var req LoginRequest
	if err := bindJSON(c, &req); err != nil {
		httpx.Error(c, err)
		return
	}

	result, err := h.login.Handle(c.Request.Context(), command.LoginCommand{
		Email:    req.Email,
		Password: req.Password,
		// Taken from the connection, never from the body. A client that could
		// name its own address would be able to write someone else's IP into
		// the session audit trail.
		UserAgent: c.Request.UserAgent(),
		IPAddress: c.ClientIP(),
	})
	if err != nil {
		httpx.Error(c, err)
		return
	}

	httpx.OK(c, result)
}

// Refresh godoc
//
//	@Summary		Rotate a session
//	@Description	Exchanges a refresh token for a new pair. The presented token is consumed: it will not work a second time. Presenting a consumed token revokes the whole session, because a replay is indistinguishable from a theft.
//	@Tags			auth
//	@Accept			json
//	@Produce		json
//	@Param			body	body		RefreshRequest	true	"Refresh token"
//	@Success		200		{object}	AuthResponse
//	@Failure		401		{object}	httpx.ErrorResponse	"Unknown, expired or already-used token"
//	@Failure		403		{object}	httpx.ErrorResponse	"The account may no longer sign in"
//	@Failure		422		{object}	httpx.ErrorResponse
//	@Failure		429		{object}	httpx.ErrorResponse
//	@Router			/auth/refresh [post]
func (h *AuthHandler) Refresh(c *gin.Context) {
	var req RefreshRequest
	if err := bindJSON(c, &req); err != nil {
		httpx.Error(c, err)
		return
	}

	result, err := h.refresh.Handle(c.Request.Context(), command.RefreshSessionCommand{
		RefreshToken: req.RefreshToken,
		UserAgent:    c.Request.UserAgent(),
		IPAddress:    c.ClientIP(),
	})
	if err != nil {
		httpx.Error(c, err)
		return
	}

	httpx.OK(c, result)
}

// Logout godoc
//
//	@Summary		Sign out
//	@Description	Ends the session the refresh token belongs to, including any token issued by a concurrent refresh. Idempotent, and succeeds even for an unknown token — a 404 here would let anyone test whether a guessed token exists. The access token remains valid until it expires; see the handler comment for why.
//	@Tags			auth
//	@Accept			json
//	@Param			body	body	RefreshRequest	true	"Refresh token"
//	@Success		204		"Session ended"
//	@Failure		422		{object}	httpx.ErrorResponse
//	@Router			/auth/logout [post]
func (h *AuthHandler) Logout(c *gin.Context) {
	var req RefreshRequest
	if err := bindJSON(c, &req); err != nil {
		httpx.Error(c, err)
		return
	}

	if err := h.logout.Handle(c.Request.Context(), command.LogoutCommand{
		RefreshToken: req.RefreshToken,
	}); err != nil {
		httpx.Error(c, err)
		return
	}

	httpx.NoContent(c)
}
