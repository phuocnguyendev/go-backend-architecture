package api_test

import (
	"net/http"
	"sort"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
)

func loginBody(email, password string) map[string]string {
	return map[string]string{"email": email, "password": password}
}

func TestAPI_LoginReturnsASession(t *testing.T) {
	a := setup(t)
	id := a.seedUser("an.nguyen@example.com", "An Nguyen", "support")

	r := a.do(http.MethodPost, "/api/v1/auth/login", "",
		loginBody("an.nguyen@example.com", testPassword)).
		requireStatus(http.StatusOK)

	var res authResult
	r.decode(&res)

	assert.NotEmpty(t, res.AccessToken)
	assert.NotEmpty(t, res.RefreshToken)
	assert.Equal(t, "Bearer", res.TokenType)
	assert.Equal(t, 900, res.ExpiresIn, "ExpiresIn describes the ACCESS token")
	assert.Equal(t, id, res.User.ID)
	assert.Equal(t, []string{"support"}, res.User.Roles)

	// The refresh token is the plaintext; the table holds only its SHA-256.
	var stored int64
	require.NoError(t, a.db.Raw(
		`SELECT count(*) FROM refresh_tokens WHERE token_hash = sha256(?::bytea)`,
		res.RefreshToken).Scan(&stored).Error)
	assert.EqualValues(t, 1, stored,
		"the stored hash must be the SHA-256 of exactly what we handed the client")
}

func TestAPI_LoginIsCaseInsensitiveOnTheAddress(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")

	// Normalisation happens in the Email value object, so the lookup finds
	// the row that the partial unique index protects.
	a.do(http.MethodPost, "/api/v1/auth/login", "",
		loginBody("AN.NGUYEN@EXAMPLE.COM", testPassword)).
		requireStatus(http.StatusOK)
}

func TestAPI_WrongPasswordAndUnknownAccountAreIndistinguishable(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")

	wrong := a.do(http.MethodPost, "/api/v1/auth/login", "",
		loginBody("an.nguyen@example.com", "NotThePassword9")).
		requireError(http.StatusUnauthorized, apperr.CodeInvalidCredentials)

	unknown := a.do(http.MethodPost, "/api/v1/auth/login", "",
		loginBody("nobody@example.com", testPassword)).
		requireError(http.StatusUnauthorized, apperr.CodeInvalidCredentials)

	// Byte-identical to the client. A distinct "no such account" response
	// turns the login endpoint into an account enumerator, and the timing is
	// equalised in the handler for the same reason.
	assert.Equal(t, unknown.Error.Message, wrong.Error.Message)
}

func TestAPI_PendingAccountCannotSignIn(t *testing.T) {
	a := setup(t)
	a.seedPendingUser("pending@example.com", "Pending Person")

	// 403, not 401: the credentials were correct. The message does not say
	// which state the account is in, because that tells an attacker which
	// accounts are worth continuing to target.
	a.do(http.MethodPost, "/api/v1/auth/login", "",
		loginBody("pending@example.com", testPassword)).
		requireError(http.StatusForbidden, apperr.CodeAccountNotActive)
}

func TestAPI_LoginRejectsAMalformedBody(t *testing.T) {
	a := setup(t)

	a.raw(http.MethodPost, "/api/v1/auth/login", "", `{"email":`).
		requireError(http.StatusUnprocessableEntity, apperr.CodeMalformedBody)

	a.raw(http.MethodPost, "/api/v1/auth/login", "", ``).
		requireError(http.StatusUnprocessableEntity, apperr.CodeMalformedBody)

	body := a.do(http.MethodPost, "/api/v1/auth/login", "",
		map[string]string{"email": "not-an-email", "password": "x"}).
		requireError(http.StatusUnprocessableEntity, apperr.CodeValidation)

	// Errors name the JSON field, not the Go field. The client sent JSON and
	// the error must speak JSON.
	require.NotEmpty(t, body.Error.Details)
	assert.Equal(t, "email", body.Error.Details[0].Field)
}

func TestAPI_RefreshRotatesTheToken(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")
	first := a.login("an.nguyen@example.com")

	r := a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": first.RefreshToken}).
		requireStatus(http.StatusOK)

	var second authResult
	r.decode(&second)
	assert.NotEqual(t, first.RefreshToken, second.RefreshToken)
	assert.NotEmpty(t, second.AccessToken)

	// One live token in the family: the successor. The consumed one is
	// revoked and linked to its replacement.
	var live int64
	require.NoError(t, a.db.Raw(
		`SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL`).Scan(&live).Error)
	assert.EqualValues(t, 1, live)

	var replaced int64
	require.NoError(t, a.db.Raw(
		`SELECT count(*) FROM refresh_tokens WHERE replaced_by IS NOT NULL`).Scan(&replaced).Error)
	assert.EqualValues(t, 1, replaced, "the consumed token must point at its successor")
}

func TestAPI_ReplayingAConsumedTokenDestroysTheSession(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")
	first := a.login("an.nguyen@example.com")

	r := a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": first.RefreshToken}).
		requireStatus(http.StatusOK)
	var second authResult
	r.decode(&second)

	// The stolen token is presented a second time.
	a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": first.RefreshToken}).
		requireError(http.StatusUnauthorized, apperr.CodeRefreshTokenReuse)

	// The whole family dies, including the token the legitimate client holds.
	// We cannot tell the thief from the victim, and ending the session is the
	// only answer that does not leave an attacker with access.
	var live int64
	require.NoError(t, a.db.Raw(
		`SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL`).Scan(&live).Error)
	assert.EqualValues(t, 0, live)

	a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": second.RefreshToken}).
		requireError(http.StatusUnauthorized, apperr.CodeRefreshTokenReuse)
}

func TestAPI_RevocationCommitsEvenThoughTheRequestFails(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")
	first := a.login("an.nguyen@example.com")

	a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": first.RefreshToken}).
		requireStatus(http.StatusOK)
	a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": first.RefreshToken}).
		requireStatus(http.StatusUnauthorized)

	// This is the assertion that needs a real database. Revoking inside the
	// transaction that then returns the error would roll the revocation
	// straight back, and the attack would leave no trace at all — which an
	// in-memory fake cannot distinguish from the correct behaviour.
	var revoked int64
	require.NoError(t, a.db.Raw(
		`SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NOT NULL`).Scan(&revoked).Error)
	assert.EqualValues(t, 2, revoked)
}

func TestAPI_RefreshRejectsUnknownAndMalformedAlike(t *testing.T) {
	a := setup(t)

	a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": "not-a-token"}).
		requireError(http.StatusUnauthorized, apperr.CodeInvalidToken)

	// A well-formed token that was never issued. Distinguishing it from the
	// malformed one would confirm that a guess had the right shape.
	a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}).
		requireError(http.StatusUnauthorized, apperr.CodeInvalidToken)
}

func TestAPI_SuspendedUserCannotRefresh(t *testing.T) {
	a := setup(t)
	id := a.seedUser("an.nguyen@example.com", "An Nguyen")
	session := a.login("an.nguyen@example.com")

	require.NoError(t, a.db.Exec(
		`UPDATE users SET status = 'suspended', version = version + 1 WHERE id = ?`, id).Error)

	// What makes suspension bite. The access token issued before the
	// suspension stays valid until it expires — the standing cost of
	// stateless tokens — but no new one can be obtained.
	a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": session.RefreshToken}).
		requireError(http.StatusForbidden, apperr.CodeAccountNotActive)
}

func TestAPI_LogoutEndsTheSessionAndIsIdempotent(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")
	session := a.login("an.nguyen@example.com")

	a.do(http.MethodPost, "/api/v1/auth/logout", "",
		map[string]string{"refresh_token": session.RefreshToken}).
		requireStatus(http.StatusNoContent)

	a.do(http.MethodPost, "/api/v1/auth/refresh", "",
		map[string]string{"refresh_token": session.RefreshToken}).
		requireStatus(http.StatusUnauthorized)

	// Logging out twice succeeds, and so does logging out with a token that
	// never existed. A 404 would let anyone test whether a guessed token is
	// real, and there is no action a client could take on the distinction
	// anyway: it wanted the session gone, and the session is gone.
	a.do(http.MethodPost, "/api/v1/auth/logout", "",
		map[string]string{"refresh_token": session.RefreshToken}).
		requireStatus(http.StatusNoContent)
	a.do(http.MethodPost, "/api/v1/auth/logout", "",
		map[string]string{"refresh_token": "complete-nonsense"}).
		requireStatus(http.StatusNoContent)
}

func TestAPI_RepeatedFailuresLockTheAccount(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")

	for i := 0; i < 5; i++ {
		a.do(http.MethodPost, "/api/v1/auth/login", "",
			loginBody("an.nguyen@example.com", "NotThePassword9")).
			requireStatus(http.StatusUnauthorized)
	}

	// The counter survives in the database, not in process memory — so it
	// cannot be reset by restarting the service or by hitting another
	// replica.
	var failed int
	var status string
	require.NoError(t, a.db.Raw(
		`SELECT failed_logins, status FROM users WHERE email = 'an.nguyen@example.com'`).
		Row().Scan(&failed, &status))
	assert.Equal(t, 5, failed)
	assert.Equal(t, "suspended", status)

	// And now even the correct password is refused, with the code that says
	// the account rather than the credentials is the problem.
	a.do(http.MethodPost, "/api/v1/auth/login", "",
		loginBody("an.nguyen@example.com", testPassword)).
		requireError(http.StatusForbidden, apperr.CodeAccountNotActive)
}

func TestAPI_SuccessfulLoginClearsTheFailureCounter(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")

	a.do(http.MethodPost, "/api/v1/auth/login", "",
		loginBody("an.nguyen@example.com", "NotThePassword9")).
		requireStatus(http.StatusUnauthorized)
	a.login("an.nguyen@example.com")

	// GORM skips zero values when updating from a struct, which would leave
	// failed_logins at 1 forever and lock out anyone who mistyped five times
	// across five months. The repository uses an explicit column map for
	// exactly this reason; this is the assertion that proves it.
	var failed int
	require.NoError(t, a.db.Raw(
		`SELECT failed_logins FROM users WHERE email = 'an.nguyen@example.com'`).
		Scan(&failed).Error)
	assert.Zero(t, failed)
}

func TestAPI_LoginWritesTheSessionAudit(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")
	a.login("an.nguyen@example.com")

	var ip, ua string
	require.NoError(t, a.db.Raw(
		`SELECT host(ip_address), user_agent FROM refresh_tokens LIMIT 1`).
		Row().Scan(&ip, &ua))

	// The INET column with an explicit ?::inet cast. An untyped parameter
	// against INET is exactly the kind of thing that works in one driver
	// version and fails in the next, which is why the insert is raw SQL.
	assert.Equal(t, "203.0.113.7", ip)
	assert.NotEmpty(t, ua)
}

func TestAPI_ConcurrentRefreshWithOneTokenEndsTheSession(t *testing.T) {
	a := setup(t)
	a.seedUser("an.nguyen@example.com", "An Nguyen")
	session := a.login("an.nguyen@example.com")

	// Two requests present the SAME refresh token at the same moment. Both
	// read the row while it was live; the conditional UPDATE lets exactly one
	// win. This is the real theft scenario — thief and victim refreshing
	// within the same instant — and it reaches the handler through a
	// different code path from a sequential replay.
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		codes []int
	)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := a.do(http.MethodPost, "/api/v1/auth/refresh", "",
				map[string]string{"refresh_token": session.RefreshToken})
			mu.Lock()
			defer mu.Unlock()
			codes = append(codes, r.Code)
		}()
	}
	wg.Wait()

	// Exactly one winner and one loser.
	sort.Ints(codes)
	assert.Equal(t, []int{http.StatusOK, http.StatusUnauthorized}, codes,
		"one request rotates, the other is a replay")

	// The assertion that matters. Detecting the replay and returning 401
	// without revoking leaves the winner — who may be the thief — holding a
	// live session, which is the exact outcome reuse detection exists to
	// prevent. Before this was fixed the loser's error came from the
	// repository inside the transaction, rolled back, and never reached the
	// revocation.
	var live int64
	require.NoError(t, a.db.Raw(
		`SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL`).Scan(&live).Error)
	assert.Zero(t, live, "a replay must end the whole family, including the successor just issued")
}
