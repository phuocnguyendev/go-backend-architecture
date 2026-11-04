package domain_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
)

// Domain tests are pure: no database, no mocks, no fixtures, no setup. That is
// the dividend of keeping the domain free of infrastructure — these run in
// microseconds and never flake, so they can be exhaustive about the rules.

func TestNewEmail_NormalisesAndValidates(t *testing.T) {
	t.Parallel()

	t.Run("lowercases and trims", func(t *testing.T) {
		t.Parallel()
		e, err := domain.NewEmail("  An.Nguyen@Example.COM  ")
		require.NoError(t, err)
		// This normalisation is what makes the unique index meaningful:
		// without it "A@x.com" and "a@x.com" are two accounts.
		assert.Equal(t, "an.nguyen@example.com", e.String())
	})

	t.Run("preserves plus addressing", func(t *testing.T) {
		t.Parallel()
		e, err := domain.NewEmail("an+billing@example.com")
		require.NoError(t, err)
		// Deliberate: stripping "+tag" would silently merge addresses the user
		// considers distinct.
		assert.Equal(t, "an+billing@example.com", e.String())
	})

	invalid := map[string]string{
		"empty":            "",
		"whitespace only":  "   ",
		"no at sign":       "not-an-email",
		"no domain":        "user@",
		"no local part":    "@example.com",
		"undotted domain":  "user@localhost",
		"trailing dot":     "user@example.",
		"display name":     "An Nguyen <an@example.com>",
		"double at":        "a@b@example.com",
		"leading dot host": "user@.example.com",
	}
	for name, raw := range invalid {
		t.Run("rejects "+name, func(t *testing.T) {
			t.Parallel()
			_, err := domain.NewEmail(raw)
			assert.ErrorIs(t, err, domain.ErrInvalidEmail)
		})
	}

	t.Run("rejects over-length address", func(t *testing.T) {
		t.Parallel()
		long := make([]byte, domain.MaxEmailLength)
		for i := range long {
			long[i] = 'a'
		}
		_, err := domain.NewEmail(string(long) + "@example.com")
		assert.ErrorIs(t, err, domain.ErrInvalidEmail)
	})
}

func TestEmail_Equality(t *testing.T) {
	t.Parallel()
	// Value objects compare by value, not identity. Different capitalisation
	// must therefore produce equal values after normalisation.
	a := domain.MustEmail("User@Example.com")
	b := domain.MustEmail("user@example.com")
	assert.True(t, a.Equal(b))
}

func TestEmail_Masked_DoesNotLeakLocalPart(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"an.nguyen@example.com": "an*******@example.com",
		"ab@example.com":        "**@example.com",
		"a@example.com":         "**@example.com",
	}
	for in, want := range tests {
		got := domain.MustEmail(in).Masked()
		assert.Equal(t, want, got, "masking %q", in)
		assert.NotContains(t, got, "nguyen")
	}
}

func TestEmail_Domain(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "example.com", domain.MustEmail("a@example.com").Domain())
}
