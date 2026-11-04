package domain

import (
	"context"

	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// UniqueEmailPolicy is a Domain Service.
//
// It exists because of a rule that belongs to no single aggregate: "no two
// active users may share an email address" is a statement about the whole set
// of users, and a User aggregate can only see itself. Putting the check on
// User would require handing the aggregate a repository, which turns a pure
// object into one that cannot be instantiated in a unit test.
//
// This is the correct trigger for a domain service, and the only one: a rule
// that is genuinely domain logic, is stateless, and spans more than one
// aggregate instance. A service that merely forwards to a repository is not a
// domain service, it is a pointless layer.
type UniqueEmailPolicy struct {
	users UserRepository
}

func NewUniqueEmailPolicy(users UserRepository) UniqueEmailPolicy {
	return UniqueEmailPolicy{users: users}
}

// EnsureAvailable returns ErrEmailInUse when the address is already taken.
//
// excludeUserID is passed when updating an existing user, so that keeping the
// current address does not count as a collision.
//
// This check is advisory, not authoritative. Two concurrent registrations can
// both pass it. The partial unique index
// `CREATE UNIQUE INDEX ... ON users (email) WHERE deleted_at IS NULL` is what
// actually guarantees the invariant; the repository translates its violation
// into the same ErrEmailInUse, so the caller handles one error either way.
func (p UniqueEmailPolicy) EnsureAvailable(
	ctx context.Context,
	email Email,
	excludeUserID *kernel.ID,
) error {
	if email.IsZero() {
		return ErrInvalidEmail
	}
	taken, err := p.users.ExistsByEmail(ctx, email, excludeUserID)
	if err != nil {
		return err
	}
	if taken {
		return ErrEmailInUse
	}
	return nil
}

// AccountLockoutPolicy groups the failed-login thresholds. It is a value
// object rather than loose constants so the numbers can differ per deployment
// without the rule itself moving out of the domain.
type AccountLockoutPolicy struct {
	// MaxFailedAttempts is how many consecutive failures suspend the account.
	// Zero disables lockout.
	MaxFailedAttempts int
}

func DefaultLockoutPolicy() AccountLockoutPolicy {
	// Five is the usual compromise: high enough that a legitimate user who
	// mistypes twice is unaffected, low enough that online brute force against
	// one account is pointless. Rate limiting, not this, is the defence
	// against credential stuffing spread across many accounts.
	return AccountLockoutPolicy{MaxFailedAttempts: 5}
}
