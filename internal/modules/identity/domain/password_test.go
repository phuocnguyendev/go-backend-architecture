package domain_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
)

func TestNewRawPassword_AppliesPolicy(t *testing.T) {
	t.Parallel()
	policy := domain.DefaultPasswordPolicy()

	t.Run("accepts a compliant password", func(t *testing.T) {
		t.Parallel()
		p, err := domain.NewRawPassword("CorrectHorse7Battery", policy)
		require.NoError(t, err)
		assert.Equal(t, "CorrectHorse7Battery", p.Expose())
	})

	t.Run("reports every failure at once", func(t *testing.T) {
		t.Parallel()
		_, err := domain.NewRawPassword("short", policy)
		require.ErrorIs(t, err, domain.ErrWeakPassword)

		var pe *domain.PasswordPolicyError
		require.ErrorAs(t, err, &pe)
		// Collecting all reasons avoids walking the user through one
		// rejection per round trip.
		assert.GreaterOrEqual(t, len(pe.Reasons), 3)
	})

	t.Run("rejects an over-long password", func(t *testing.T) {
		t.Parallel()
		// The upper bound is a denial-of-service control: Argon2 over a
		// multi-megabyte input burns CPU and memory per attempt.
		_, err := domain.NewRawPassword("Aa1"+strings.Repeat("x", policy.MaxLength), policy)
		assert.ErrorIs(t, err, domain.ErrWeakPassword)
	})

	t.Run("rejects a known-common password", func(t *testing.T) {
		t.Parallel()
		_, err := domain.NewRawPassword("Password123", policy)
		assert.ErrorIs(t, err, domain.ErrWeakPassword)
	})

	t.Run("counts length in runes", func(t *testing.T) {
		t.Parallel()
		// 12 Vietnamese characters is 12 characters to the user, even though
		// it is far more than 12 bytes. Counting bytes would apply a different
		// rule to different scripts.
		_, err := domain.NewRawPassword("Mật7khẩurấtdàivàmạnh", policy)
		assert.NoError(t, err)
	})
}

func TestRawPassword_NeverPrintsItself(t *testing.T) {
	t.Parallel()

	p, err := domain.NewRawPassword("CorrectHorse7Battery", domain.DefaultPasswordPolicy())
	require.NoError(t, err)

	// %v and %s both route through String(). A password reaching a log line
	// through a struct dump is a reportable incident, so the type refuses.
	assert.NotContains(t, p.String(), "Correct")
	assert.Equal(t, "***redacted***", p.String())
}

func TestNewPasswordHash_RejectsPlaintext(t *testing.T) {
	t.Parallel()

	t.Run("accepts a PHC-formatted hash", func(t *testing.T) {
		t.Parallel()
		h, err := domain.NewPasswordHash("$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA")
		require.NoError(t, err)
		assert.False(t, h.IsZero())
	})

	// The guard that matters: if a bug ever passes the plaintext where the
	// hash belongs, this refuses instead of writing it to the database.
	for _, bad := range []string{"", "   ", "CorrectHorse7Battery", "notahash"} {
		_, err := domain.NewPasswordHash(bad)
		assert.ErrorIsf(t, err, domain.ErrPasswordHashing, "input %q", bad)
	}
}
