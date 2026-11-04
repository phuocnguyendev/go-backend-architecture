package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

var at = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

func issue(t *testing.T, ttl time.Duration) (*domain.RefreshToken, domain.RefreshTokenValue) {
	t.Helper()
	token, value, err := domain.IssueRefreshToken(
		kernel.NewID(), kernel.NilID, ttl,
		domain.SessionMeta{UserAgent: "test", IPAddress: "203.0.113.7"}, at,
	)
	require.NoError(t, err)
	return token, value
}

func TestRefreshTokenValue_NeverLeaksThroughFormatting(t *testing.T) {
	_, value := issue(t, time.Hour)

	// String() masks so that a stray %v, a log line or a struct dump cannot
	// put a live session token into a log index. Expose() is the single
	// greppable accessor, which makes "where does the plaintext go" a
	// one-command question.
	assert.Equal(t, "***refresh-token***", value.String())
	assert.NotContains(t, value.String(), value.Expose())
	assert.NotEmpty(t, value.Expose())
}

func TestRefreshTokenValue_IsFullEntropyAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		v, err := domain.NewRefreshTokenValue()
		require.NoError(t, err)
		assert.False(t, seen[v.Expose()], "the CSPRNG must not repeat")
		seen[v.Expose()] = true

		// 32 bytes, base64url without padding: 43 characters.
		assert.Len(t, v.Expose(), 43)
		assert.False(t, strings.Contains(v.Expose(), "="), "padding would break round-tripping")
	}
}

func TestParseRefreshTokenValue_RejectsAnythingNotTokenShaped(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":       "",
		"not base64":  "not a token!!",
		"too short":   "YWJj",
		"too long":    strings.Repeat("A", 100),
		"with equals": "YWJjZA==",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := domain.ParseRefreshTokenValue(raw)
			// Checking the shape here means a garbage value costs a base64
			// decode rather than a database round trip — and returns the same
			// error a genuine miss produces.
			assert.ErrorIs(t, err, domain.ErrRefreshTokenInvalid)
		})
	}
}

func TestParseRefreshTokenValue_RoundTrips(t *testing.T) {
	_, value := issue(t, time.Hour)

	parsed, err := domain.ParseRefreshTokenValue(value.Expose())
	require.NoError(t, err)

	// The hash is what the lookup is by, so a round trip that produced a
	// different hash would mean every refresh failed.
	assert.True(t, parsed.Hash().Equal(value.Hash()))
}

func TestRefreshTokenHash_RejectsTheWrongLength(t *testing.T) {
	_, err := domain.RefreshTokenHashFromBytes([]byte("short"))
	assert.ErrorIs(t, err, domain.ErrRefreshTokenInvalid)

	_, err = domain.RefreshTokenHashFromBytes(nil)
	assert.ErrorIs(t, err, domain.ErrRefreshTokenInvalid)
}

func TestRefreshTokenHash_BytesAreACopy(t *testing.T) {
	_, value := issue(t, time.Hour)
	h := value.Hash()

	b := h.Bytes()
	b[0] ^= 0xFF

	// A caller mutating the returned slice must not be able to change the
	// hash itself; otherwise one careless caller invalidates a session.
	assert.True(t, h.Equal(value.Hash()))
}

func TestIssueRefreshToken_StartsAFamilyAndSetsExpiry(t *testing.T) {
	token, _ := issue(t, 24*time.Hour)

	assert.False(t, kernel.IsNil(token.FamilyID()))
	assert.Equal(t, at.Add(24*time.Hour), token.ExpiresAt())
	assert.False(t, token.IsRevoked())
	assert.NoError(t, token.EnsureUsable(at))
}

func TestIssueRefreshToken_RejectsNonsenseInput(t *testing.T) {
	_, _, err := domain.IssueRefreshToken(kernel.NilID, kernel.NilID, time.Hour, domain.SessionMeta{}, at)
	assert.ErrorIs(t, err, domain.ErrUserNotFound)

	// A zero TTL would make every token expire the instant it was created —
	// a failure that looks like a mysterious intermittent logout rather than
	// a configuration error.
	_, _, err = domain.IssueRefreshToken(kernel.NewID(), kernel.NilID, 0, domain.SessionMeta{}, at)
	assert.ErrorIs(t, err, domain.ErrRefreshTokenInvalid)
}

func TestSessionMeta_DropsAnUnparseableAddress(t *testing.T) {
	token, _, err := domain.IssueRefreshToken(
		kernel.NewID(), kernel.NilID, time.Hour,
		domain.SessionMeta{IPAddress: "not-an-ip", UserAgent: "ua"}, at,
	)
	require.NoError(t, err)

	// The column is INET, so an unparseable value would make the INSERT fail.
	// Behind a misconfigured proxy this field is routinely junk, and failing
	// the login over it would turn a cosmetic problem into an outage.
	assert.Empty(t, token.Meta().IPAddress)
	assert.Equal(t, "ua", token.Meta().UserAgent)
}

func TestSessionMeta_TruncatesAnAbsurdUserAgent(t *testing.T) {
	token, _, err := domain.IssueRefreshToken(
		kernel.NewID(), kernel.NilID, time.Hour,
		domain.SessionMeta{UserAgent: strings.Repeat("x", 5000)}, at,
	)
	require.NoError(t, err)

	// Without a cap, a client can write megabytes into the table on every
	// login.
	assert.Len(t, token.Meta().UserAgent, domain.MaxUserAgentLength)
}

func TestEnsureUsable_ReportsReuseBeforeExpiry(t *testing.T) {
	token, _ := issue(t, time.Hour)
	token.Revoke(at)

	// Order is load-bearing. A revoked token replayed after it expired is
	// still an attack, and reporting it as a plain expiry would hide an
	// active compromise behind a routine condition.
	assert.ErrorIs(t, token.EnsureUsable(at.Add(2*time.Hour)), domain.ErrRefreshTokenReuse)
}

func TestEnsureUsable_ExpiresAtTheBoundary(t *testing.T) {
	token, _ := issue(t, time.Hour)

	assert.NoError(t, token.EnsureUsable(at.Add(time.Hour-time.Nanosecond)))
	// Exactly at expiry is expired, not valid-for-one-more-instant.
	assert.ErrorIs(t, token.EnsureUsable(at.Add(time.Hour)), domain.ErrRefreshTokenExpired)
}

func TestRotate_LinksTheFamilyAndConsumesThePredecessor(t *testing.T) {
	token, _ := issue(t, 24*time.Hour)

	successor, value, err := token.Rotate(24*time.Hour, domain.SessionMeta{}, at.Add(time.Minute))
	require.NoError(t, err)

	// Same session, new token.
	assert.Equal(t, token.FamilyID(), successor.FamilyID())
	assert.Equal(t, token.UserID(), successor.UserID())
	assert.NotEqual(t, token.ID(), successor.ID())
	assert.False(t, value.IsZero())

	// The predecessor is consumed, and points at what replaced it so an
	// incident can be reconstructed.
	assert.True(t, token.IsRevoked())
	require.NotNil(t, token.ReplacedBy())
	assert.Equal(t, successor.ID(), *token.ReplacedBy())
}

func TestRotate_RefusesToRotateAConsumedToken(t *testing.T) {
	token, _ := issue(t, time.Hour)
	_, _, err := token.Rotate(time.Hour, domain.SessionMeta{}, at)
	require.NoError(t, err)

	// A stolen token works exactly once. The moment either party uses it
	// again, the replay lands here.
	_, _, err = token.Rotate(time.Hour, domain.SessionMeta{}, at)
	assert.ErrorIs(t, err, domain.ErrRefreshTokenReuse)
}

func TestRotate_ClampsToTheSessionDeadline(t *testing.T) {
	token, _ := issue(t, time.Hour)

	successor, _, err := token.Rotate(30*24*time.Hour, domain.SessionMeta{}, at.Add(time.Minute))
	require.NoError(t, err)

	// Without the clamp, a client that refreshed often enough would hold a
	// session open forever and the absolute lifetime would be decorative.
	assert.Equal(t, token.ExpiresAt(), successor.ExpiresAt())
}

func TestRevoke_KeepsTheFirstTimestamp(t *testing.T) {
	token, _ := issue(t, time.Hour)

	token.Revoke(at)
	token.Revoke(at.Add(time.Hour))

	require.NotNil(t, token.RevokedAt())
	// The first revocation is the one that matters for an audit; a second
	// call must not rewrite history.
	assert.Equal(t, at, *token.RevokedAt())
}

func TestRehydrate_RefusesACorruptHash(t *testing.T) {
	_, err := domain.RehydrateRefreshToken(domain.RehydrateRefreshTokenParams{
		ID: kernel.NewID(), UserID: kernel.NewID(), FamilyID: kernel.NewID(),
		TokenHash: []byte{1, 2, 3},
	})

	// A row whose hash is the wrong length cannot have been written by this
	// code. Treating it as corrupt beats authenticating against it.
	assert.ErrorIs(t, err, domain.ErrRefreshTokenInvalid)
}
