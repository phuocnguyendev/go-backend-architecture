package command_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/apptest"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/command"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

const goodPassword = "CorrectHorse7Battery"

// authRig adds the session store and token issuer to the shared rig.
type authRig struct {
	*rig
	tokens *apptest.RefreshTokenRepository
	issuer *apptest.TokenIssuer
}

func newAuthRig() *authRig {
	base := newRig()
	tokens := apptest.NewRefreshTokenRepository()
	// Without Tracking, "the transaction failed so no session was created"
	// would pass against a handler that never opened one.
	base.tx.Tracking(tokens)
	return &authRig{rig: base, tokens: tokens, issuer: apptest.NewTokenIssuer()}
}

func (r *authRig) loginHandler() *command.LoginHandler {
	return command.NewLoginHandler(
		r.tx, r.users, r.roles, r.tokens, r.hasher, r.issuer, r.outbox,
		apptest.Clock(now), domain.DefaultLockoutPolicy(), 30*24*time.Hour,
	)
}

func (r *authRig) refreshHandler() *command.RefreshSessionHandler {
	return command.NewRefreshSessionHandler(
		r.tx, r.users, r.roles, r.tokens, r.issuer, apptest.Clock(now), 30*24*time.Hour,
	)
}

func (r *authRig) logoutHandler() *command.LogoutHandler {
	return command.NewLogoutHandler(r.tx, r.tokens, apptest.Clock(now))
}

// seedActiveUser creates a user who can sign in with goodPassword.
func (r *authRig) seedActiveUser(t *testing.T) *domain.User {
	t.Helper()

	hash, err := r.hasher.Hash(domain.VerifiedPassword(goodPassword))
	require.NoError(t, err)

	u, err := domain.NewUser(
		kernel.NewID(),
		domain.MustEmail("an.nguyen@example.com"),
		mustFullName(t, "An Nguyen"),
		hash,
		now,
	)
	require.NoError(t, err)
	require.NoError(t, u.Activate(now))

	require.NoError(t, r.tx.Do(context.Background(), func(ctx context.Context) error {
		return r.users.Save(ctx, u)
	}))
	u.PullEvents()
	return u
}

func mustFullName(t *testing.T, s string) domain.FullName {
	t.Helper()
	n, err := domain.NewFullName(s)
	require.NoError(t, err)
	return n
}

func login(t *testing.T, r *authRig, email, password string) (string, error) {
	t.Helper()
	res, err := r.loginHandler().Handle(context.Background(), command.LoginCommand{
		Email: email, Password: password, IPAddress: "203.0.113.7", UserAgent: "test",
	})
	return res.RefreshToken, err
}

// --------------------------------------------------------------------- login

func TestLogin_Success(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	u := r.seedActiveUser(t)

	res, err := r.loginHandler().Handle(context.Background(), command.LoginCommand{
		Email: "AN.NGUYEN@example.com", Password: goodPassword,
	})
	require.NoError(t, err)

	assert.NotEmpty(t, res.AccessToken)
	assert.NotEmpty(t, res.RefreshToken)
	assert.Equal(t, "Bearer", res.TokenType)
	// ExpiresIn describes the ACCESS token, not the refresh token. Getting
	// this backwards makes every client schedule its refresh thirty days out.
	assert.Equal(t, int((15 * time.Minute).Seconds()), res.ExpiresIn)
	assert.Equal(t, u.ID(), res.User.ID)

	// The session is persisted, not merely minted.
	assert.Equal(t, 1, r.tokens.Live(now))

	stored, err := r.users.FindByID(context.Background(), u.ID())
	require.NoError(t, err)
	require.NotNil(t, stored.LastLoginAt())
	assert.Equal(t, now, *stored.LastLoginAt())
}

func TestLogin_UnknownEmailBurnsTheSameWork(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	r.seedActiveUser(t)

	_, err := login(t, r, "nobody@example.com", goodPassword)

	// Same error as a wrong password, and the same amount of work. The second
	// half is the part a careful response body cannot provide: without the
	// dummy verification, "unknown address" returns in microseconds while
	// "wrong password" pays the full Argon2 cost, and the difference is
	// measurable over the network.
	requireAppErr(t, err, apperr.KindUnauthorized, apperr.CodeInvalidCredentials)
	assert.Equal(t, 1, r.hasher.DummyCalls)
}

func TestLogin_WrongPasswordIsIndistinguishableFromUnknownEmail(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	r.seedActiveUser(t)

	_, wrongPass := login(t, r, "an.nguyen@example.com", "NotThePassword9")
	_, unknown := login(t, r, "nobody@example.com", goodPassword)

	requireAppErr(t, wrongPass, apperr.KindUnauthorized, apperr.CodeInvalidCredentials)

	var a, b *apperr.Error
	require.ErrorAs(t, wrongPass, &a)
	require.ErrorAs(t, unknown, &b)
	assert.Equal(t, b.Code, a.Code)
	assert.Equal(t, b.Message, a.Message, "the two must be byte-identical to the client")
}

func TestLogin_FailedAttemptIsCounted(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	u := r.seedActiveUser(t)

	_, err := login(t, r, "an.nguyen@example.com", "NotThePassword9")
	require.Error(t, err)

	stored, err := r.users.FindByID(context.Background(), u.ID())
	require.NoError(t, err)
	assert.Equal(t, 1, stored.FailedLogins())

	// No session was opened for a failed attempt.
	assert.Equal(t, 0, r.tokens.Live(now))
}

func TestLogin_RepeatedFailuresSuspendTheAccount(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	u := r.seedActiveUser(t)

	policy := domain.DefaultLockoutPolicy()
	for i := 0; i < policy.MaxFailedAttempts; i++ {
		_, err := login(t, r, "an.nguyen@example.com", "NotThePassword9")
		require.Error(t, err)
	}

	stored, err := r.users.FindByID(context.Background(), u.ID())
	require.NoError(t, err)
	assert.Equal(t, domain.StatusSuspended, stored.Status())

	// And now the correct password is refused too — with a different code,
	// because the credentials were right and the account is the problem.
	_, err = login(t, r, "an.nguyen@example.com", goodPassword)
	requireAppErr(t, err, apperr.KindForbidden, apperr.CodeAccountNotActive)
}

func TestLogin_PendingUserCannotSignIn(t *testing.T) {
	t.Parallel()
	r := newAuthRig()

	hash, err := r.hasher.Hash(domain.VerifiedPassword(goodPassword))
	require.NoError(t, err)
	u, err := domain.NewUser(kernel.NewID(), domain.MustEmail("pending@example.com"),
		mustFullName(t, "Pending Person"), hash, now)
	require.NoError(t, err)
	require.NoError(t, r.tx.Do(context.Background(), func(ctx context.Context) error {
		return r.users.Save(ctx, u)
	}))

	_, err = login(t, r, "pending@example.com", goodPassword)

	// 403 with a deliberately vague message: the specific reason (pending,
	// suspended, deactivated) tells an attacker which accounts are worth
	// continuing to work on.
	requireAppErr(t, err, apperr.KindForbidden, apperr.CodeAccountNotActive)
	assert.Equal(t, 0, r.tokens.Live(now))
}

func TestLogin_StatusIsCheckedAfterThePassword(t *testing.T) {
	t.Parallel()
	r := newAuthRig()

	hash, err := r.hasher.Hash(domain.VerifiedPassword(goodPassword))
	require.NoError(t, err)
	u, err := domain.NewUser(kernel.NewID(), domain.MustEmail("pending@example.com"),
		mustFullName(t, "Pending Person"), hash, now)
	require.NoError(t, err)
	require.NoError(t, r.tx.Do(context.Background(), func(ctx context.Context) error {
		return r.users.Save(ctx, u)
	}))

	// Wrong password against a non-active account must look like a wrong
	// password, not like "this account is suspended". Otherwise anyone can
	// enumerate account states without knowing a single credential.
	_, err = login(t, r, "pending@example.com", "NotThePassword9")
	requireAppErr(t, err, apperr.KindUnauthorized, apperr.CodeInvalidCredentials)
}

func TestLogin_RehashesAnOutdatedHash(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	u := r.seedActiveUser(t)

	before := r.hasher.Calls
	r.hasher.NeedsRehash = true

	_, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.NoError(t, err)

	// The plaintext is in hand exactly once per login. That is the only
	// moment an Argon2 parameter increase can be applied without forcing a
	// password reset, so the fleet upgrades itself as people sign in.
	assert.Greater(t, r.hasher.Calls, before)

	stored, err := r.users.FindByID(context.Background(), u.ID())
	require.NoError(t, err)
	assert.NotEmpty(t, stored.PasswordHash().String())
}

func TestLogin_EmbedsRolesAndPermissionsInTheToken(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	u := r.seedActiveUser(t)

	adminID := r.roles.AddRole("admin", "user:*")
	require.NoError(t, r.tx.Do(context.Background(), func(ctx context.Context) error {
		fresh, err := r.users.FindByID(ctx, u.ID())
		require.NoError(t, err)
		require.NoError(t, fresh.AssignRoles([]kernel.ID{adminID}, now))
		return r.users.Save(ctx, fresh)
	}))
	r.roles.PermissionsByUser[u.ID()] = []domain.Permission{domain.MustPermission("user:*")}

	_, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.NoError(t, err)

	claims := r.issuer.LastIssued()
	assert.Equal(t, u.ID(), claims.UserID)
	assert.Equal(t, []string{"admin"}, claims.Roles)
	assert.Equal(t, []string{"user:*"}, claims.Permissions)
	// A jti per token, so a future "revoke this one token" has something to
	// key on. Backfilling it into tokens already in the wild is impossible.
	assert.NotEmpty(t, claims.TokenID)
}

func TestLogin_SessionCreationFailureRollsBackTheLoginRecord(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	u := r.seedActiveUser(t)

	r.tokens.FailOnCreate = apptest.ErrBoom

	_, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.Error(t, err)

	// Either the user is recorded as having signed in AND has a session, or
	// neither happened. A last_login_at with no session is a lie in the audit
	// trail.
	stored, err := r.users.FindByID(context.Background(), u.ID())
	require.NoError(t, err)
	assert.Nil(t, stored.LastLoginAt())
	assert.Equal(t, 0, r.tokens.Live(now))
	assert.Equal(t, 1, r.tx.Rollbacks)
}

// ------------------------------------------------------------------- refresh

func TestRefresh_RotatesTheToken(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	r.seedActiveUser(t)

	first, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.NoError(t, err)

	res, err := r.refreshHandler().Handle(context.Background(), command.RefreshSessionCommand{
		RefreshToken: first,
	})
	require.NoError(t, err)

	assert.NotEqual(t, first, res.RefreshToken, "a refresh must issue a new token")
	assert.NotEmpty(t, res.AccessToken)
	// Exactly one live token: the successor. The consumed one is revoked, not
	// left alongside it.
	assert.Equal(t, 1, r.tokens.Live(now))
}

func TestRefresh_ReusedTokenDestroysTheWholeSession(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	r.seedActiveUser(t)

	first, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.NoError(t, err)

	second, err := r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: first})
	require.NoError(t, err)

	// The stolen token is replayed.
	_, err = r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: first})
	requireAppErr(t, err, apperr.KindUnauthorized, apperr.CodeRefreshTokenReuse)

	// The successor dies with it. We cannot tell the thief from the victim,
	// so the only safe response is to end the session — which means the
	// token the legitimate client is holding must stop working too.
	assert.Equal(t, 0, r.tokens.Live(now))

	_, err = r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: second.RefreshToken})
	require.Error(t, err)
}

func TestRefresh_RevocationSurvivesTheFailedRequest(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	r.seedActiveUser(t)

	first, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.NoError(t, err)
	_, err = r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: first})
	require.NoError(t, err)

	before := r.tx.Rollbacks
	_, err = r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: first})
	require.Error(t, err)

	// The revocation runs in its own transaction. Doing it inside one that
	// then returns an error would roll the revocation straight back and leave
	// the attack with no trace at all.
	assert.Equal(t, 0, r.tokens.Live(now))
	assert.Equal(t, before, r.tx.Rollbacks, "the revocation must commit, not roll back")
}

func TestRefresh_UnknownAndMalformedLookAlike(t *testing.T) {
	t.Parallel()
	r := newAuthRig()

	_, malformed := r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: "not-a-token"})
	requireAppErr(t, malformed, apperr.KindUnauthorized, apperr.CodeInvalidToken)

	value, err := domain.NewRefreshTokenValue()
	require.NoError(t, err)
	_, unknown := r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: value.Expose()})

	// Distinguishing them would confirm to an attacker that a guessed token
	// had the right shape, which is most of the work of guessing one.
	requireAppErr(t, unknown, apperr.KindUnauthorized, apperr.CodeInvalidToken)
}

func TestRefresh_SuspendedUserCannotRefresh(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	u := r.seedActiveUser(t)

	first, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.NoError(t, err)

	require.NoError(t, r.tx.Do(context.Background(), func(ctx context.Context) error {
		fresh, err := r.users.FindByID(ctx, u.ID())
		require.NoError(t, err)
		require.NoError(t, fresh.Suspend("abuse", now))
		return r.users.Save(ctx, fresh)
	}))

	// This is what makes suspension bite. The access token issued before the
	// suspension stays valid until it expires — the standing cost of
	// stateless tokens — but no new one can be obtained.
	_, err = r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: first})
	requireAppErr(t, err, apperr.KindForbidden, apperr.CodeAccountNotActive)
}

func TestRefresh_NeverOutlivesTheSessionDeadline(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	r.seedActiveUser(t)

	// A one-hour absolute session lifetime.
	short := command.NewLoginHandler(
		r.tx, r.users, r.roles, r.tokens, r.hasher, r.issuer, r.outbox,
		apptest.Clock(now), domain.DefaultLockoutPolicy(), time.Hour,
	)
	res, err := short.Handle(context.Background(), command.LoginCommand{
		Email: "an.nguyen@example.com", Password: goodPassword,
	})
	require.NoError(t, err)

	// Refresh with a thirty-day TTL: the successor must still expire when the
	// session does. Without the clamp, a client that refreshed often enough
	// would hold a session open forever and the maximum lifetime would be
	// decorative.
	later := now.Add(30 * time.Minute)
	rotator := command.NewRefreshSessionHandler(
		r.tx, r.users, r.roles, r.tokens, r.issuer, apptest.Clock(later), 30*24*time.Hour,
	)
	_, err = rotator.Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: res.RefreshToken})
	require.NoError(t, err)

	// Past the original deadline, nothing in the family is usable.
	assert.Equal(t, 0, r.tokens.Live(now.Add(2*time.Hour)))
}

// -------------------------------------------------------------------- logout

func TestLogout_EndsTheSession(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	r.seedActiveUser(t)

	token, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.NoError(t, err)

	require.NoError(t, r.logoutHandler().Handle(context.Background(),
		command.LogoutCommand{RefreshToken: token}))

	assert.Equal(t, 0, r.tokens.Live(now))

	_, err = r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: token})
	require.Error(t, err)
}

func TestLogout_IsIdempotentAndSilentAboutUnknownTokens(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	r.seedActiveUser(t)

	token, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.NoError(t, err)

	h := r.logoutHandler()
	require.NoError(t, h.Handle(context.Background(), command.LogoutCommand{RefreshToken: token}))
	require.NoError(t, h.Handle(context.Background(), command.LogoutCommand{RefreshToken: token}))

	// A 404 here would let anyone test whether a guessed token exists, and
	// there is no action a client could take on the distinction anyway: it
	// wanted the session gone, and the session is gone.
	require.NoError(t, h.Handle(context.Background(),
		command.LogoutCommand{RefreshToken: "complete-nonsense"}))

	value, err := domain.NewRefreshTokenValue()
	require.NoError(t, err)
	require.NoError(t, h.Handle(context.Background(),
		command.LogoutCommand{RefreshToken: value.Expose()}))
}

// requireAppErr asserts the category and stable code a client would branch on.
func requireAppErr(t *testing.T, err error, kind apperr.Kind, code string) {
	t.Helper()
	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, kind, appErr.Kind, "error category")
	assert.Equal(t, code, appErr.Code, "stable error code")
}

func TestRefresh_ReuseDetectedByTheRepositoryAlsoEndsTheSession(t *testing.T) {
	t.Parallel()
	r := newAuthRig()
	r.seedActiveUser(t)

	token, err := login(t, r, "an.nguyen@example.com", goodPassword)
	require.NoError(t, err)

	stored, err := r.tokens.FindByHash(context.Background(),
		mustParseToken(t, token).Hash())
	require.NoError(t, err)
	family := stored.FamilyID()

	// The genuine race: two refreshes both read the token while it was live,
	// and the repository's conditional UPDATE lets only one win. The loser
	// reaches the handler as ErrRefreshTokenReuse from INSIDE the
	// transaction, which is a different code path from the in-memory
	// EnsureUsable check.
	r.tokens.FailOnRotate = domain.ErrRefreshTokenReuse

	_, err = r.refreshHandler().Handle(context.Background(),
		command.RefreshSessionCommand{RefreshToken: token})
	requireAppErr(t, err, apperr.KindUnauthorized, apperr.CodeRefreshTokenReuse)

	// This is the assertion that matters, and the one the handler used to
	// fail: returning 401 without revoking leaves whoever won the race — who
	// may well be the thief — holding a live session. Detecting a replay and
	// then not ending the session is worse than not detecting it, because it
	// looks handled.
	assert.True(t, r.tokens.FamilyRevoked(family),
		"a replay caught by the repository must end the session, exactly as one caught in memory does")
}

func mustParseToken(t *testing.T, raw string) domain.RefreshTokenValue {
	t.Helper()
	v, err := domain.ParseRefreshTokenValue(raw)
	require.NoError(t, err)
	return v
}
