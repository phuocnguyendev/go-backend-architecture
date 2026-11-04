package domain_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
)

// TestStatusTransitions exhaustively pins the lifecycle.
//
// Writing out every cell of the transition matrix looks tedious, and it is
// exactly the point: the next person who adds a status or an edge has to
// update this table, which forces them to think about all sixteen
// combinations rather than only the one they came to add.
func TestStatusTransitions(t *testing.T) {
	t.Parallel()

	all := domain.AllStatuses()

	allowed := map[domain.UserStatus]map[domain.UserStatus]bool{
		domain.StatusPending: {
			domain.StatusActive:      true,
			domain.StatusDeactivated: true,
		},
		domain.StatusActive: {
			domain.StatusSuspended:   true,
			domain.StatusDeactivated: true,
		},
		domain.StatusSuspended: {
			domain.StatusActive:      true,
			domain.StatusDeactivated: true,
		},
		// Terminal: closing an account is final by business decision. A person
		// who returns gets a new user, which keeps the audit trail honest.
		domain.StatusDeactivated: {},
	}

	for _, from := range all {
		for _, to := range all {
			want := allowed[from][to]
			got := from.CanTransitionTo(to)
			assert.Equalf(t, want, got, "%s -> %s", from, to)
		}
	}
}

func TestStatus_OnlyActiveCanAuthenticate(t *testing.T) {
	t.Parallel()

	// The security-critical assertion of this file: exactly one status may
	// sign in. If a future status is added and forgotten, this fails.
	for _, s := range domain.AllStatuses() {
		assert.Equalf(t, s == domain.StatusActive, s.CanAuthenticate(),
			"status %q authentication", s)
	}
}

func TestStatus_DeactivatedIsTerminal(t *testing.T) {
	t.Parallel()
	assert.True(t, domain.StatusDeactivated.IsTerminal())
	assert.False(t, domain.StatusActive.IsTerminal())
}

func TestStatus_IsValid(t *testing.T) {
	t.Parallel()
	for _, s := range domain.AllStatuses() {
		assert.True(t, s.IsValid(), s)
	}
	// Guards against a bad value arriving from an unvalidated source — a
	// hand-run UPDATE, a future import script.
	assert.False(t, domain.UserStatus("archived").IsValid())
	assert.False(t, domain.UserStatus("").IsValid())
}
