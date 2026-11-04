package command

import (
	"context"
	"errors"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/errs"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
)

// LogoutCommand ends the session the given refresh token belongs to.
type LogoutCommand struct {
	RefreshToken string
}

// LogoutHandler revokes a whole token family.
//
// The family, not just the presented token: a family is one login session, and
// "log out" means the session ends — including the successor that an in-flight
// refresh may have just created on another thread.
//
// What it does NOT do is invalidate the access token. That is the standing
// trade of stateless access tokens: for up to the access-token TTL the bearer
// can still call the API. Making logout instant would mean checking a
// revocation list on every single request, which is the database round trip
// the stateless design exists to avoid. Fifteen minutes is the chosen balance;
// a system that cannot accept it should use opaque access tokens instead, and
// that is the point at which to revisit this.
type LogoutHandler struct {
	tx     transaction.Manager
	tokens domain.RefreshTokenRepository
	clock  port.Clock
}

func NewLogoutHandler(
	tx transaction.Manager,
	tokens domain.RefreshTokenRepository,
	clock port.Clock,
) *LogoutHandler {
	return &LogoutHandler{tx: tx, tokens: tokens, clock: clock}
}

// Handle is idempotent and never reports that a token was unknown.
//
// Logging out twice succeeds. Logging out with a made-up token succeeds. Both
// are deliberate: a 404 here would turn the logout endpoint into an oracle for
// testing whether a guessed token exists, and there is no useful action a
// client could take on the distinction anyway — it wanted the session gone,
// and the session is gone.
func (h *LogoutHandler) Handle(ctx context.Context, cmd LogoutCommand) error {
	value, err := domain.ParseRefreshTokenValue(cmd.RefreshToken)
	if err != nil {
		return nil
	}

	stored, err := h.tokens.FindByHash(ctx, value.Hash())
	if err != nil {
		if errors.Is(err, domain.ErrRefreshTokenNotFound) {
			return nil
		}
		return errs.Translate(err)
	}

	now := h.clock.Now()
	return errs.Translate(h.tx.Do(ctx, func(ctx context.Context) error {
		// Revoking an already-revoked family is a no-op in SQL (the partial
		// index means the UPDATE matches nothing), so no check is needed here.
		return h.tokens.RevokeFamily(ctx, stored.FamilyID(), now)
	}))
}
