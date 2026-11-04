package domain

import (
	"context"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// UserRepository is the write-side port for the User aggregate.
//
// Why this interface lives in the domain package rather than next to its
// consumer: it speaks entirely in domain terms (User, Email, kernel.ID) and is
// part of how the domain expresses "users are a collection I can retrieve from
// and add to". The read-side port, which speaks in DTOs shaped for a specific
// screen, is an application concern and lives in application/port instead.
//
// The interface is deliberately narrow:
//
//   - It is aggregate-granular. There is no UpdateLastLogin(id, time) and no
//     SetStatus(id, status). Those would be SQL statements wearing a
//     repository's clothes, and every one of them is a way to change a user
//     without the aggregate's rules running.
//   - There are no query methods beyond identity lookups. Filtering, sorting
//     and paging belong to the read side, which does not pay the cost of
//     building aggregates it will only read fields from.
//   - Save handles both insert and update. The caller does not track which,
//     because the aggregate knows its own version.
type UserRepository interface {
	// FindByID returns the aggregate or ErrUserNotFound. Soft-deleted users
	// are excluded: a caller that needs them asks explicitly, so that
	// forgetting the filter cannot resurrect a deleted account.
	FindByID(ctx context.Context, id kernel.ID) (*User, error)

	// FindByEmail is the login lookup. It must be constant-time with respect
	// to whether the user exists from the caller's perspective — the handler
	// is responsible for that, not this method.
	FindByEmail(ctx context.Context, email Email) (*User, error)

	// ExistsByEmail supports a friendly pre-check before an insert. It is NOT
	// the uniqueness guarantee: between this call and the insert another
	// request can claim the address. The partial unique index is the
	// authority; this exists to produce a nice error in the common case.
	//
	// excludeID skips one user, so an update that keeps the same address does
	// not collide with itself.
	ExistsByEmail(ctx context.Context, email Email, excludeID *kernel.ID) (bool, error)

	// Save inserts or updates the aggregate and persists its role assignments.
	//
	// It must enforce optimistic locking: the UPDATE asserts the version that
	// was read, and a zero-row result is ErrVersionConflict rather than a
	// silent no-op. Silent no-ops here are how "I saved it and it didn't
	// change" bugs reach production.
	//
	// Save must run inside a transaction opened by the application layer, so
	// that the aggregate's state and its domain events commit together.
	Save(ctx context.Context, user *User) error

	// SoftDelete persists the deletion that the aggregate has already applied.
	SoftDelete(ctx context.Context, user *User) error
}

// RoleRepository is the port for the Role aggregate.
type RoleRepository interface {
	FindByID(ctx context.Context, id kernel.ID) (*Role, error)

	// FindByIDs resolves a set in one query. The command handler uses it to
	// validate that every requested role exists before assigning any of them —
	// one round trip rather than N, and an all-or-nothing outcome.
	FindByIDs(ctx context.Context, ids []kernel.ID) ([]*Role, error)

	FindByName(ctx context.Context, name string) (*Role, error)

	// PermissionsForUser resolves the effective permission set across all of a
	// user's roles. It is on the role repository rather than the user
	// repository because the join lives on the role side of the model.
	PermissionsForUser(ctx context.Context, userID kernel.ID) ([]Permission, error)
}

// RefreshTokenRepository is the port for session tokens.
//
// It is separate from UserRepository because refresh tokens are not part of
// the User aggregate: a user has an unbounded number of them over time, and
// loading a user must not mean loading a session history.
//
// Note what is absent. There is no FindByUser returning every token, and no
// generic Update. Each method here exists because exactly one use case needs
// it, which is the difference between a port and a thin wrapper over SQL.
type RefreshTokenRepository interface {
	// FindByHash is the lookup on every refresh. A miss is
	// ErrRefreshTokenNotFound; the caller must not be able to tell a miss from
	// any other failure.
	//
	// It deliberately returns revoked and expired tokens too: the handler has
	// to see a revoked row in order to detect reuse. A repository that
	// silently filtered them would make the attack invisible.
	FindByHash(ctx context.Context, hash RefreshTokenHash) (*RefreshToken, error)

	// Create persists a newly issued token.
	Create(ctx context.Context, token *RefreshToken) error

	// Rotate persists a consumption and its successor atomically.
	//
	// One method rather than two calls, because a crash between them would
	// either revoke a session with no replacement (the user is logged out at
	// random) or leave two live tokens in one family (the next legitimate
	// refresh looks like reuse and destroys the session). Both are
	// user-visible bugs that only appear under load.
	Rotate(ctx context.Context, consumed, successor *RefreshToken) error

	// RevokeFamily ends an entire session in one statement. It is the
	// response to reuse detection and the implementation of logout.
	RevokeFamily(ctx context.Context, familyID kernel.ID, now time.Time) error
}
