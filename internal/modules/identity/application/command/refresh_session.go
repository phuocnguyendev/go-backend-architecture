package command

import (
	"context"
	"errors"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/errs"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// RefreshSessionCommand exchanges a refresh token for a new pair.
type RefreshSessionCommand struct {
	RefreshToken string
	UserAgent    string
	IPAddress    string
}

// RefreshSessionHandler rotates a session.
//
// Rotation-with-reuse-detection is the whole design. Every refresh consumes
// the presented token and issues a successor in the same family, so a stolen
// token is usable exactly once. When the token is presented a second time —
// by the thief after the user refreshed, or by the user after the thief did —
// the replay lands on a revoked row and the entire family is destroyed. The
// legitimate user is logged out, which is the correct outcome: we cannot tell
// the two parties apart, and ending the session is the only answer that does
// not leave an attacker with access.
type RefreshSessionHandler struct {
	sessionFactory

	tx     transaction.Manager
	users  domain.UserRepository
	tokens domain.RefreshTokenRepository
	clock  port.Clock
}

func NewRefreshSessionHandler(
	tx transaction.Manager,
	users domain.UserRepository,
	roles domain.RoleRepository,
	tokens domain.RefreshTokenRepository,
	issuer port.TokenIssuer,
	clock port.Clock,
	refreshTTL time.Duration,
) *RefreshSessionHandler {
	return &RefreshSessionHandler{
		sessionFactory: sessionFactory{roles: roles, issuer: issuer, refreshTTL: refreshTTL},
		tx:             tx,
		users:          users,
		tokens:         tokens,
		clock:          clock,
	}
}

func (h *RefreshSessionHandler) Handle(ctx context.Context, cmd RefreshSessionCommand) (dto.AuthResult, error) {
	var zero dto.AuthResult
	now := h.clock.Now()

	// Shape is checked before any database work, so a garbage value costs a
	// base64 decode rather than a query — and returns the same error a genuine
	// miss does.
	value, err := domain.ParseRefreshTokenValue(cmd.RefreshToken)
	if err != nil {
		return zero, errs.Translate(err)
	}

	stored, err := h.tokens.FindByHash(ctx, value.Hash())
	if err != nil {
		return zero, errs.Translate(err)
	}

	if err := stored.EnsureUsable(now); err != nil {
		return zero, h.fail(ctx, err, stored.FamilyID(), now)
	}

	meta := domain.SessionMeta{UserAgent: cmd.UserAgent, IPAddress: cmd.IPAddress}

	var (
		user        *domain.User
		roleNames   []string
		permissions []string
		refresh     domain.RefreshTokenValue
	)

	err = h.tx.Do(ctx, func(ctx context.Context) error {
		// Status is re-checked on every refresh. This is what makes suspending
		// an account actually end its access: the user keeps their current
		// access token until it expires, but cannot obtain another.
		u, err := h.users.FindByID(ctx, stored.UserID())
		if err != nil {
			return err
		}
		if err := u.EnsureCanAuthenticate(); err != nil {
			return err
		}

		successor, value, err := stored.Rotate(h.refreshTTL, meta, now)
		if err != nil {
			return err
		}

		// Rotate is conditional on the consumed token still being live. Two
		// refreshes racing with the same token both pass the check above;
		// the repository's WHERE revoked_at IS NULL is what lets exactly one
		// of them win and turns the loser into a reuse signal.
		if err := h.tokens.Rotate(ctx, stored, successor); err != nil {
			return err
		}

		roleNames, permissions, err = h.principal(ctx, u)
		if err != nil {
			return err
		}

		user = u
		refresh = value
		return nil
	})
	if err != nil {
		// Reuse can also be detected HERE, by the repository's conditional
		// UPDATE, and that path matters more than the one above: it is the
		// genuine race, where two requests both read the token while it was
		// still live and only one could win. Returning the error without
		// revoking would leave the winner — who may be the thief — holding a
		// live session, which is the exact outcome reuse detection exists to
		// prevent.
		return zero, h.fail(ctx, err, stored.FamilyID(), now)
	}

	accessToken, err := h.issueAccess(user, roleNames, permissions, now)
	if err != nil {
		return zero, errs.Translate(err)
	}

	return h.result(user, roleNames, accessToken, refresh), nil
}

// fail translates a refresh failure, ending the session first if the failure
// was a replay.
//
// There is exactly one of these so that both detection points — the in-memory
// check before the transaction and the repository's conditional UPDATE inside
// it — cannot diverge. They did diverge once: revocation was wired only to the
// first, so the concurrent case, which is the one that actually matters,
// returned 401 and left the session alive.
func (h *RefreshSessionHandler) fail(ctx context.Context, cause error, familyID kernel.ID, now time.Time) error {
	if !errors.Is(cause, domain.ErrRefreshTokenReuse) {
		return errs.Translate(cause)
	}

	// The revocation runs in its OWN transaction, and must. Revoking inside a
	// transaction that then returns an error would roll the revocation
	// straight back, and the attack would leave no trace at all — which is
	// also why this is reached only after the caller's transaction has
	// already rolled back.
	if revokeErr := h.revokeFamily(ctx, familyID, now); revokeErr != nil {
		// Failing to revoke is worse than the replay itself: the session
		// survives. Report it rather than returning the tidy 401, so the
		// failure is visible instead of looking like a handled attack.
		return errs.Translate(revokeErr)
	}
	return errs.Translate(cause)
}

func (h *RefreshSessionHandler) revokeFamily(ctx context.Context, familyID kernel.ID, now time.Time) error {
	return h.tx.Do(ctx, func(ctx context.Context) error {
		return h.tokens.RevokeFamily(ctx, familyID, now)
	})
}
