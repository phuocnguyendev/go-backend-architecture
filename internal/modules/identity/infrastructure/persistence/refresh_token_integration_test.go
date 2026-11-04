package persistence_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// The refresh-token repository is where reuse detection actually lives. The
// in-memory fake models the conditional update, but only a real database can
// prove that `AND revoked_at IS NULL` serialises two concurrent consumers —
// which is the entire mechanism.

// issueFor persists a user and opens a session for them.
func (f *fixture) issueFor(t *testing.T, email string, ttl time.Duration) (*domain.User, *domain.RefreshToken, domain.RefreshTokenValue) {
	t.Helper()

	u := newUser(t, email, "An Nguyen", now)
	f.save(t, u)

	token, value, err := domain.IssueRefreshToken(u.ID(), kernel.NilID, ttl,
		domain.SessionMeta{UserAgent: "integration", IPAddress: "203.0.113.7"}, now)
	require.NoError(t, err)

	require.NoError(t, f.tx.Do(context.Background(), func(ctx context.Context) error {
		return f.tokens.Create(ctx, token)
	}))
	return u, token, value
}

func TestRefreshTokenRepository_RoundTrip(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u, token, value := f.issueFor(t, "an.nguyen@example.com", 24*time.Hour)

	got, err := f.tokens.FindByHash(ctx, value.Hash())
	require.NoError(t, err)

	assert.Equal(t, token.ID(), got.ID())
	assert.Equal(t, u.ID(), got.UserID())
	assert.Equal(t, token.FamilyID(), got.FamilyID())
	assert.True(t, got.Hash().Equal(value.Hash()))
	assert.False(t, got.IsRevoked())
	assert.WithinDuration(t, token.ExpiresAt(), got.ExpiresAt(), time.Second)

	// The INET column with an explicit ?::inet cast, and the user agent.
	assert.Equal(t, "203.0.113.7", got.Meta().IPAddress)
	assert.Equal(t, "integration", got.Meta().UserAgent)
}

func TestRefreshTokenRepository_StoresOnlyTheHash(t *testing.T) {
	f := setup(t)
	_, _, value := f.issueFor(t, "an.nguyen@example.com", time.Hour)

	// The plaintext must appear nowhere in the table. A database dump then
	// yields no usable sessions.
	var matches int64
	require.NoError(t, f.db.Raw(
		`SELECT count(*) FROM refresh_tokens WHERE encode(token_hash, 'escape') LIKE '%' || ? || '%'`,
		value.Expose()).Scan(&matches).Error)
	assert.Zero(t, matches)

	// And the stored bytes are exactly SHA-256 of what we handed the client.
	var stored int64
	require.NoError(t, f.db.Raw(
		`SELECT count(*) FROM refresh_tokens WHERE token_hash = sha256(?::bytea)`,
		value.Expose()).Scan(&stored).Error)
	assert.EqualValues(t, 1, stored)
}

func TestRefreshTokenRepository_RefusesToRunOutsideATransaction(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	f.save(t, u)
	token, _, err := domain.IssueRefreshToken(u.ID(), kernel.NilID, time.Hour, domain.SessionMeta{}, now)
	require.NoError(t, err)

	// A session created outside the login transaction could survive a
	// rollback of the login itself, leaving a usable token for an event that
	// never happened.
	err = f.tokens.Create(ctx, token)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must run inside a transaction")
}

func TestRefreshTokenRepository_FindByHashReturnsRevokedRows(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	_, token, value := f.issueFor(t, "an.nguyen@example.com", time.Hour)

	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.tokens.RevokeFamily(ctx, token.FamilyID(), now)
	}))

	got, err := f.tokens.FindByHash(ctx, value.Hash())
	// Deliberately NOT filtered. The obvious "WHERE revoked_at IS NULL" that
	// looks like a sensible default would turn every reuse attempt into an
	// ordinary "token not found" and make the attack invisible.
	require.NoError(t, err)
	assert.True(t, got.IsRevoked())
	assert.ErrorIs(t, got.EnsureUsable(now), domain.ErrRefreshTokenReuse)
}

func TestRefreshTokenRepository_UnknownHashIsNotFound(t *testing.T) {
	f := setup(t)

	value, err := domain.NewRefreshTokenValue()
	require.NoError(t, err)

	_, err = f.tokens.FindByHash(context.Background(), value.Hash())
	assert.ErrorIs(t, err, domain.ErrRefreshTokenNotFound)
}

func TestRefreshTokenRepository_RotateConsumesAndLinks(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	_, token, value := f.issueFor(t, "an.nguyen@example.com", 24*time.Hour)

	successor, nextValue, err := token.Rotate(24*time.Hour, domain.SessionMeta{}, now.Add(time.Minute))
	require.NoError(t, err)

	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.tokens.Rotate(ctx, token, successor)
	}))

	consumed, err := f.tokens.FindByHash(ctx, value.Hash())
	require.NoError(t, err)
	assert.True(t, consumed.IsRevoked())
	require.NotNil(t, consumed.ReplacedBy())
	// replaced_by is a self-referencing FK, so this also proves the successor
	// row exists: the insert would have failed otherwise.
	assert.Equal(t, successor.ID(), *consumed.ReplacedBy())

	live, err := f.tokens.FindByHash(ctx, nextValue.Hash())
	require.NoError(t, err)
	assert.NoError(t, live.EnsureUsable(now.Add(time.Minute)))
	assert.Equal(t, token.FamilyID(), live.FamilyID())
}

func TestRefreshTokenRepository_RotateIsAtomic(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	_, token, value := f.issueFor(t, "an.nguyen@example.com", time.Hour)
	successor, _, err := token.Rotate(time.Hour, domain.SessionMeta{}, now)
	require.NoError(t, err)

	boom := assert.AnError
	err = f.tx.Do(ctx, func(ctx context.Context) error {
		if err := f.tokens.Rotate(ctx, token, successor); err != nil {
			return err
		}
		return boom
	})
	require.ErrorIs(t, err, boom)

	// Splitting the two writes would leave two failure modes that only show
	// up under load: a revoked token with no successor logs the user out at
	// random, and two live tokens in one family make the next legitimate
	// refresh look like an attack.
	stored, err := f.tokens.FindByHash(ctx, value.Hash())
	require.NoError(t, err)
	assert.False(t, stored.IsRevoked(), "the consumption must roll back with the insert")

	var count int64
	require.NoError(t, f.db.Raw(`SELECT count(*) FROM refresh_tokens`).Scan(&count).Error)
	assert.EqualValues(t, 1, count)
}

func TestRefreshTokenRepository_RotateDetectsAConcurrentConsumer(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	_, token, _ := f.issueFor(t, "an.nguyen@example.com", time.Hour)

	// Two refreshes read the same live row before either wrote. Both build a
	// successor and both arrive at the UPDATE.
	firstSuccessor, _, err := token.Rotate(time.Hour, domain.SessionMeta{}, now)
	require.NoError(t, err)
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.tokens.Rotate(ctx, token, firstSuccessor)
	}))

	// The loser's view of the row still says "live", because it was read
	// before the winner committed. This is the exact in-memory state the
	// second request would hold.
	stale, err := domain.RehydrateRefreshToken(domain.RehydrateRefreshTokenParams{
		ID: token.ID(), UserID: token.UserID(), FamilyID: token.FamilyID(),
		TokenHash: token.Hash().Bytes(), ExpiresAt: token.ExpiresAt(), CreatedAt: now,
	})
	require.NoError(t, err)
	secondSuccessor, _, err := stale.Rotate(time.Hour, domain.SessionMeta{}, now)
	require.NoError(t, err)

	err = f.tx.Do(ctx, func(ctx context.Context) error {
		return f.tokens.Rotate(ctx, stale, secondSuccessor)
	})

	// `AND revoked_at IS NULL` matched nothing, and zero rows affected is not
	// a condition to log and ignore — it is the signal that someone is
	// replaying a token.
	assert.ErrorIs(t, err, domain.ErrRefreshTokenReuse)
}

func TestRefreshTokenRepository_RevokeFamilyEndsEveryLiveMember(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	_, token, _ := f.issueFor(t, "an.nguyen@example.com", 24*time.Hour)

	// Grow the family through three rotations.
	current := token
	for i := 0; i < 3; i++ {
		next, _, err := current.Rotate(24*time.Hour, domain.SessionMeta{}, now.Add(time.Duration(i)*time.Minute))
		require.NoError(t, err)
		require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
			return f.tokens.Rotate(ctx, current, next)
		}))
		current = next
	}

	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.tokens.RevokeFamily(ctx, token.FamilyID(), now.Add(time.Hour))
	}))

	var live int64
	require.NoError(t, f.db.Raw(
		`SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NULL`).Scan(&live).Error)
	assert.Zero(t, live, "a session ends as a unit, including a successor just created")
}

func TestRefreshTokenRepository_RevokeFamilyKeepsTheOriginalTimestamps(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	_, token, _ := f.issueFor(t, "an.nguyen@example.com", time.Hour)

	first := now.Add(time.Minute)
	second := now.Add(time.Hour)
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.tokens.RevokeFamily(ctx, token.FamilyID(), first)
	}))
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.tokens.RevokeFamily(ctx, token.FamilyID(), second)
	}))

	var revokedAt time.Time
	require.NoError(t, f.db.Raw(
		`SELECT revoked_at FROM refresh_tokens WHERE id = ?`, token.ID()).Scan(&revokedAt).Error)

	// `AND revoked_at IS NULL` means a second revocation costs nothing and
	// keeps the original timestamp, which is what an incident
	// reconstruction needs.
	assert.WithinDuration(t, first, revokedAt, time.Second)
}

func TestRefreshTokenRepository_CascadesWhenTheUserRowGoes(t *testing.T) {
	f := setup(t)

	u, _, _ := f.issueFor(t, "an.nguyen@example.com", time.Hour)

	// A hard delete is not something the application does — soft delete is —
	// but the FK must still be right, because a stray token row pointing at
	// a user who no longer exists would authenticate as nobody.
	require.NoError(t, f.db.Exec(`DELETE FROM users WHERE id = ?`, u.ID()).Error)

	var count int64
	require.NoError(t, f.db.Raw(`SELECT count(*) FROM refresh_tokens`).Scan(&count).Error)
	assert.Zero(t, count)
}

func TestRefreshTokenRepository_RejectsAShortHash(t *testing.T) {
	f := setup(t)

	// The table's CHECK (octet_length(token_hash) = 32) is the last line of
	// defence if a future caller bypasses the domain.
	err := f.db.Exec(`
		INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, expires_at)
		VALUES (?, ?, ?, '\x0102'::bytea, now() + interval '1 hour')`,
		kernel.NewID(), kernel.NewID(), kernel.NewID()).Error
	require.Error(t, err)
}
