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

// LoginCommand authenticates a user and opens a session.
//
// UserAgent and IPAddress are set by the HTTP layer from the connection, never
// from the request body. A client that could name its own IP would be able to
// poison the audit trail of someone else's account.
type LoginCommand struct {
	Email     string
	Password  string
	UserAgent string
	IPAddress string
}

// LoginHandler is the only place a password is checked.
//
// The shape of this handler is driven almost entirely by what an attacker can
// observe. Three properties matter and each costs something:
//
//  1. Unknown address and wrong password are indistinguishable — same error,
//     same code, and the same amount of work (see DummyVerify).
//  2. Account status is checked AFTER the password, so "this account is
//     suspended" is never disclosed to someone who does not hold the
//     credentials.
//  3. Every attempt is counted, including ones that end in a lockout, and the
//     count is written in a transaction that cannot be raced away.
type LoginHandler struct {
	sessionFactory

	tx      transaction.Manager
	users   domain.UserRepository
	tokens  domain.RefreshTokenRepository
	hasher  port.PasswordHasher
	outbox  port.Outbox
	clock   port.Clock
	lockout domain.AccountLockoutPolicy
}

func NewLoginHandler(
	tx transaction.Manager,
	users domain.UserRepository,
	roles domain.RoleRepository,
	tokens domain.RefreshTokenRepository,
	hasher port.PasswordHasher,
	issuer port.TokenIssuer,
	outbox port.Outbox,
	clock port.Clock,
	lockout domain.AccountLockoutPolicy,
	refreshTTL time.Duration,
) *LoginHandler {
	return &LoginHandler{
		sessionFactory: sessionFactory{roles: roles, issuer: issuer, refreshTTL: refreshTTL},
		tx:             tx,
		users:          users,
		tokens:         tokens,
		hasher:         hasher,
		outbox:         outbox,
		clock:          clock,
		lockout:        lockout,
	}
}

func (h *LoginHandler) Handle(ctx context.Context, cmd LoginCommand) (dto.AuthResult, error) {
	var zero dto.AuthResult
	now := h.clock.Now()

	email, err := domain.NewEmail(cmd.Email)
	if err != nil {
		// A malformed address at this point is a failed login, not a
		// validation error. The request DTO already rejected obvious garbage
		// with a 422; anything that got this far should get the same answer as
		// a wrong password.
		h.hasher.DummyVerify()
		return zero, errs.Translate(domain.ErrInvalidCredentials)
	}

	// The lookup and the verification both happen OUTSIDE a transaction.
	// Argon2id is deliberately expensive — tens of milliseconds — and holding
	// a pooled connection for that long while doing no database work is how a
	// login endpoint takes down everything else during a traffic spike.
	user, err := h.users.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			// Burn the same work the real path would. Without this the
			// unknown-address response returns in microseconds and the
			// wrong-password response takes the full hash cost, which is a
			// reliable account enumerator over any network.
			h.hasher.DummyVerify()
			return zero, errs.Translate(domain.ErrInvalidCredentials)
		}
		return zero, errs.Translate(err)
	}

	ok, needsRehash, err := h.hasher.Verify(user.PasswordHash(), cmd.Password)
	if err != nil {
		// A hash we cannot decode is our bug. It must not be reported as a
		// wrong password, or the user will reset a password that was fine.
		return zero, errs.Translate(err)
	}
	if !ok {
		if err := h.recordFailure(ctx, user.ID(), now); err != nil {
			return zero, errs.Translate(err)
		}
		return zero, errs.Translate(domain.ErrInvalidCredentials)
	}

	// Status is checked only now. Checking it earlier would tell anyone who
	// guessed an address that the account exists and is suspended.
	if err := user.EnsureCanAuthenticate(); err != nil {
		return zero, errs.Translate(err)
	}

	meta := domain.SessionMeta{UserAgent: cmd.UserAgent, IPAddress: cmd.IPAddress}

	var (
		roleNames   []string
		permissions []string
		refresh     domain.RefreshTokenValue
	)

	err = withVersionRetry(ctx, h.tx, func(ctx context.Context) error {
		// Re-read inside the transaction. The object loaded before the hash
		// may be tens of milliseconds stale, and retrying with it would
		// conflict on every attempt.
		fresh, err := h.users.FindByID(ctx, user.ID())
		if err != nil {
			return err
		}
		if err := fresh.EnsureCanAuthenticate(); err != nil {
			return err
		}

		if err := fresh.RecordSuccessfulLogin(now); err != nil {
			return err
		}

		// Transparent rehash. The plaintext is in hand exactly once per login,
		// which is the only moment an Argon2 parameter increase can be applied
		// without forcing a password reset. The fleet upgrades itself as
		// people sign in.
		if needsRehash {
			if rehashed, err := h.hasher.Hash(domain.VerifiedPassword(cmd.Password)); err == nil {
				if err := fresh.SetPasswordHash(rehashed, now); err != nil {
					return err
				}
			}
			// A failure to rehash is deliberately swallowed: the password was
			// correct, and refusing the login because we could not opportunis-
			// tically upgrade a hash would be absurd. It will be retried on
			// the next sign-in.
		}

		if err := h.users.Save(ctx, fresh); err != nil {
			return err
		}

		// A new family: this is a new session, unrelated to any other device
		// the user is signed in on.
		token, value, err := domain.IssueRefreshToken(fresh.ID(), kernel.NilID, h.refreshTTL, meta, now)
		if err != nil {
			return err
		}
		if err := h.tokens.Create(ctx, token); err != nil {
			return err
		}

		roleNames, permissions, err = h.principal(ctx, fresh)
		if err != nil {
			return err
		}

		refresh = value
		user = fresh
		return h.outbox.Append(ctx, fresh.PullEvents())
	})
	if err != nil {
		return zero, errs.Translate(err)
	}

	accessToken, err := h.issueAccess(user, roleNames, permissions, now)
	if err != nil {
		// The session row is already committed at this point. That is the
		// right way round: a refresh token with no access token is recoverable
		// by the client (it refreshes), whereas an access token with no
		// persisted session would be a token nobody can ever renew.
		return zero, errs.Translate(err)
	}

	return h.result(user, roleNames, accessToken, refresh), nil
}

// recordFailure counts a wrong password and applies the lockout policy.
//
// It runs in its own transaction, separate from the success path, and its
// failure is reported rather than swallowed. If this write could be made to
// fail on demand, the lockout counter would never advance and an attacker
// would have unlimited attempts.
func (h *LoginHandler) recordFailure(ctx context.Context, userID kernel.ID, now time.Time) error {
	return withVersionRetry(ctx, h.tx, func(ctx context.Context) error {
		fresh, err := h.users.FindByID(ctx, userID)
		if err != nil {
			return err
		}

		// The aggregate decides whether this attempt crosses the threshold and
		// suspends the account. Note what is NOT done here: the account's live
		// sessions are left alone. A suspended user cannot refresh — the
		// refresh path re-checks status — but an access token already issued
		// stays valid until it expires. That window is the standing cost of
		// stateless access tokens, and it is why the TTL is fifteen minutes.
		fresh.RecordFailedLogin(h.lockout.MaxFailedAttempts, now)

		if err := h.users.Save(ctx, fresh); err != nil {
			return err
		}
		return h.outbox.Append(ctx, fresh.PullEvents())
	})
}
