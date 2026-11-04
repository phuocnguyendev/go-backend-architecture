package security_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/infrastructure/security"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// testParams use the smallest Argon2 cost the library accepts.
//
// Production parameters (64MB, t=3) take tens of milliseconds and allocate
// 64MB per call BY DESIGN. A test suite that used them would be slow and
// memory-hungry for no benefit: these tests verify the encoding, the
// round trip and the rehash logic, none of which depend on the cost.
func testParams() security.Argon2Params {
	return security.Argon2Params{
		Memory: 8 * 1024, Iterations: 1, Parallelism: 1,
		SaltLength: 16, KeyLength: 32,
	}
}

func rawPassword(t *testing.T, s string) domain.RawPassword {
	t.Helper()
	p, err := domain.NewRawPassword(s, domain.DefaultPasswordPolicy())
	require.NoError(t, err)
	return p
}

// ------------------------------------------------------------------ argon2

func TestArgon2_HashIsPHCEncodedAndSalted(t *testing.T) {
	t.Parallel()
	h := security.NewArgon2Hasher(testParams())
	pw := rawPassword(t, "CorrectHorse7Battery")

	first, err := h.Hash(pw)
	require.NoError(t, err)
	second, err := h.Hash(pw)
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(first.String(), "$argon2id$v=19$"))
	assert.Contains(t, first.String(), "m=8192,t=1,p=1")

	// Different salts mean identical passwords produce different hashes. This
	// is what stops an attacker who steals the table from seeing which users
	// share a password, and what makes a precomputed rainbow table useless.
	assert.NotEqual(t, first.String(), second.String())

	// The plaintext must not be recoverable from, or visible in, the encoding.
	assert.NotContains(t, first.String(), "CorrectHorse")
}

func TestArgon2_VerifyRoundTrip(t *testing.T) {
	t.Parallel()
	h := security.NewArgon2Hasher(testParams())

	stored, err := h.Hash(rawPassword(t, "CorrectHorse7Battery"))
	require.NoError(t, err)

	ok, needsRehash, err := h.Verify(stored, "CorrectHorse7Battery")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.False(t, needsRehash)

	// Wrong password: a clean false, never an error. An error here would tempt
	// a caller into treating "wrong password" as a 500.
	ok, _, err = h.Verify(stored, "CorrectHorse7Batterx")
	require.NoError(t, err)
	assert.False(t, ok)

	ok, _, err = h.Verify(stored, "")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestArgon2_RehashesWhenStoredParametersAreWeaker(t *testing.T) {
	t.Parallel()

	weak := security.NewArgon2Hasher(testParams())
	stored, err := weak.Hash(rawPassword(t, "CorrectHorse7Battery"))
	require.NoError(t, err)

	// The operator raises the cost; existing hashes keep their own parameters
	// inside the PHC string, so they still verify.
	strongParams := testParams()
	strongParams.Memory *= 2
	strong := security.NewArgon2Hasher(strongParams)

	ok, needsRehash, err := strong.Verify(stored, "CorrectHorse7Battery")
	require.NoError(t, err)
	assert.True(t, ok, "an old hash must still verify after a cost increase")

	// And the caller is told to upgrade. Login is the one moment the plaintext
	// is available, so the fleet migrates itself as users sign in rather than
	// requiring a mass password reset.
	assert.True(t, needsRehash)
}

func TestArgon2_RejectsMalformedStoredHashes(t *testing.T) {
	t.Parallel()
	h := security.NewArgon2Hasher(testParams())

	// A stored value we cannot parse is our bug. It must surface as an error
	// rather than as a silent "password incorrect", which would look to
	// everyone involved like the user forgot their password.
	for _, bad := range []string{
		"$argon2id$v=19$m=8192,t=1,p=1$short",         // missing a field
		"$bcrypt$v=19$m=8192,t=1,p=1$c2FsdA$aGFzaA",   // wrong algorithm
		"$argon2id$v=16$m=8192,t=1,p=1$c2FsdA$aGFzaA", // unsupported version
		"$argon2id$v=19$m=bad,t=1,p=1$c2FsdA$aGFzaA",  // unparseable params
		"$argon2id$v=19$m=8192,t=1,p=1$!!!!$aGFzaA",   // invalid base64 salt
	} {
		stored, err := domain.NewPasswordHash(bad)
		require.NoErrorf(t, err, "input %q", bad)

		ok, _, err := h.Verify(stored, "CorrectHorse7Battery")
		assert.Errorf(t, err, "input %q", bad)
		assert.False(t, ok)
	}
}

// --------------------------------------------------------------------- jwt

func testAuthConfig() config.Auth {
	return config.Auth{
		JWTSecret:      config.NewSecret("test-secret-that-is-at-least-32-bytes-long"),
		Issuer:         "backend-test",
		Audience:       "backend-api",
		AccessTokenTTL: 15 * time.Minute,
	}
}

func testClaims(now time.Time) port.AccessTokenClaims {
	return port.AccessTokenClaims{
		UserID:      kernel.NewID(),
		Email:       "an@example.com",
		Roles:       []string{"admin"},
		Permissions: []string{"user:create", "user:read"},
		IssuedAt:    now,
		ExpiresAt:   now.Add(15 * time.Minute),
		TokenID:     kernel.NewID().String(),
	}
}

func TestJWT_RoundTrip(t *testing.T) {
	t.Parallel()
	issuer := security.NewJWTIssuer(testAuthConfig())
	want := testClaims(time.Now().UTC())

	token, err := issuer.IssueAccessToken(want)
	require.NoError(t, err)

	got, err := issuer.ParseAccessToken(token)
	require.NoError(t, err)

	assert.Equal(t, want.UserID, got.UserID)
	assert.Equal(t, want.Email, got.Email)
	assert.Equal(t, want.Roles, got.Roles)
	// Permissions ride in the token so authorization costs no database round
	// trip on the hot path.
	assert.Equal(t, want.Permissions, got.Permissions)
	assert.Equal(t, want.TokenID, got.TokenID)
}

func TestJWT_RejectsATamperedToken(t *testing.T) {
	t.Parallel()
	issuer := security.NewJWTIssuer(testAuthConfig())

	token, err := issuer.IssueAccessToken(testClaims(time.Now().UTC()))
	require.NoError(t, err)

	// Flip one character of the signature.
	tampered := token[:len(token)-2] + pick(token[len(token)-2:], "ab", "cd")

	_, err = issuer.ParseAccessToken(tampered)
	assert.Error(t, err)
}

func TestJWT_RejectsAForeignSignature(t *testing.T) {
	t.Parallel()

	ours := security.NewJWTIssuer(testAuthConfig())

	otherCfg := testAuthConfig()
	otherCfg.JWTSecret = config.NewSecret("a-completely-different-secret-over-32-bytes")
	theirs := security.NewJWTIssuer(otherCfg)

	token, err := theirs.IssueAccessToken(testClaims(time.Now().UTC()))
	require.NoError(t, err)

	_, err = ours.ParseAccessToken(token)
	assert.Error(t, err, "a token signed with another key must never verify")
}

func TestJWT_RejectsTheAlgNoneForgery(t *testing.T) {
	t.Parallel()
	issuer := security.NewJWTIssuer(testAuthConfig())

	// The classic JWT attack: present an unsigned token and hope the verifier
	// trusts the header's `alg`. WithValidMethods plus the keyfunc check are
	// what refuse it.
	const algNone = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." +
		"eyJzdWIiOiIwMTkzMDAwMC0wMDAwLTcwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJpc3MiOiJiYWNrZW5kLXRlc3QifQ."

	_, err := issuer.ParseAccessToken(algNone)
	assert.Error(t, err)
}

func TestJWT_RejectsAWrongIssuerOrAudience(t *testing.T) {
	t.Parallel()

	foreignCfg := testAuthConfig()
	foreignCfg.Issuer = "someone-else"
	foreign := security.NewJWTIssuer(foreignCfg)

	token, err := foreign.IssueAccessToken(testClaims(time.Now().UTC()))
	require.NoError(t, err)

	// Same signing key, different issuer. Without the issuer check, a token
	// minted by a sibling service sharing the secret would be accepted here.
	ours := security.NewJWTIssuer(testAuthConfig())
	_, err = ours.ParseAccessToken(token)
	assert.Error(t, err)
}

func TestJWT_RejectsAnExpiredToken(t *testing.T) {
	t.Parallel()
	issuer := security.NewJWTIssuer(testAuthConfig())

	past := time.Now().UTC().Add(-2 * time.Hour)
	claims := testClaims(past)
	claims.ExpiresAt = past.Add(time.Minute) // expired well beyond the leeway

	token, err := issuer.IssueAccessToken(claims)
	require.NoError(t, err)

	_, err = issuer.ParseAccessToken(token)
	require.Error(t, err)
	// Expiry is the one failure a client can act on — refresh and retry — so
	// it is distinguishable. Every other failure collapses into one
	// indistinguishable error.
	assert.Contains(t, err.Error(), "TOKEN_EXPIRED")
}

func TestJWT_RejectsGarbage(t *testing.T) {
	t.Parallel()
	issuer := security.NewJWTIssuer(testAuthConfig())

	for _, s := range []string{"", "not.a.token", "a.b.c", strings.Repeat("x", 500)} {
		_, err := issuer.ParseAccessToken(s)
		assert.Errorf(t, err, "input %q", s)
	}
}

func pick(current, a, b string) string {
	if current == a {
		return b
	}
	return a
}
