package persistence_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/infrastructure/persistence"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
	"github.com/phuocnguyendev/go-backend-architecture/test/containers"
)

// These tests run against a real PostgreSQL started by Testcontainers.
//
// They exist to verify the things a mock cannot: that the partial unique index
// actually rejects a duplicate, that the optimistic lock actually locks, that
// soft delete releases the email address, that keyset pagination is stable,
// and that the SQL in the read store is valid SQL. Every one of those is a
// property of the database and the migration, not of the Go code.

var now = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

type fixture struct {
	db     *gorm.DB
	tx     transaction.Manager
	users  *persistence.UserRepository
	roles  *persistence.RoleRepository
	store  *persistence.UserReadStore
	out    *persistence.Outbox
	tokens *persistence.RefreshTokenRepository
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db := containers.Postgres(t)
	containers.Reset(t, db)

	return &fixture{
		db:     db,
		tx:     database.NewTxManager(db),
		users:  persistence.NewUserRepository(db),
		roles:  persistence.NewRoleRepository(db),
		store:  persistence.NewUserReadStore(db),
		out:    persistence.NewOutbox(db),
		tokens: persistence.NewRefreshTokenRepository(db),
	}
}

func newUser(t *testing.T, email, name string, at time.Time) *domain.User {
	t.Helper()
	hash, err := domain.NewPasswordHash("$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$aGFzaGhhc2g")
	require.NoError(t, err)

	u, err := domain.NewUser(kernel.NewID(), domain.MustEmail(email),
		domain.MustFullName(name), hash, at)
	require.NoError(t, err)
	return u
}

// save is the shorthand for "persist this aggregate in its own transaction".
func (f *fixture) save(t *testing.T, u *domain.User) {
	t.Helper()
	err := f.tx.Do(context.Background(), func(ctx context.Context) error {
		return f.users.Save(ctx, u)
	})
	require.NoError(t, err)
}

// ------------------------------------------------------------- round tripping

func TestUserRepository_RoundTrip(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, u.Activate(now))
	f.save(t, u)

	got, err := f.users.FindByID(ctx, u.ID())
	require.NoError(t, err)

	// Every value object must survive the trip through the mapper and the
	// driver unchanged. A silent truncation or a lost timezone shows up here
	// and nowhere else.
	assert.Equal(t, u.ID(), got.ID())
	assert.Equal(t, "an.nguyen@example.com", got.Email().String())
	assert.Equal(t, "An Nguyen", got.FullName().String())
	assert.Equal(t, domain.StatusActive, got.Status())
	assert.Equal(t, u.PasswordHash().String(), got.PasswordHash().String())
	assert.False(t, got.IsDeleted())
	assert.True(t, u.CreatedAt().Equal(got.CreatedAt()))

	// Rehydration must not look like a business event.
	assert.False(t, got.HasEvents())

	// A loaded aggregate is not new, so the next Save must UPDATE rather than
	// attempt a second INSERT.
	assert.False(t, got.IsNew())
}

func TestUserRepository_FindByEmailIsCaseInsensitiveViaNormalisation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	f.save(t, newUser(t, "an.nguyen@example.com", "An Nguyen", now))

	// The VALUE OBJECT lowercases; the column stores lowercase; the query is a
	// plain equality that uses the index. There is no lower() in the SQL,
	// which is the point — lower(email) = lower(?) would not use the index and
	// would turn every login into a sequential scan.
	got, err := f.users.FindByEmail(ctx, domain.MustEmail("An.Nguyen@EXAMPLE.com"))
	require.NoError(t, err)
	assert.Equal(t, "an.nguyen@example.com", got.Email().String())
}

func TestUserRepository_NotFound(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	_, err := f.users.FindByID(ctx, kernel.NewID())
	assert.ErrorIs(t, err, domain.ErrUserNotFound)

	_, err = f.users.FindByEmail(ctx, domain.MustEmail("nobody@example.com"))
	assert.ErrorIs(t, err, domain.ErrUserNotFound)
}

func TestUserRepository_SaveRefusesToRunOutsideATransaction(t *testing.T) {
	f := setup(t)

	// Save must be atomic with the role replacement and with the outbox
	// append. Running on the pool would silently break that guarantee, so it
	// refuses instead.
	err := f.users.Save(context.Background(), newUser(t, "a@example.com", "A B", now))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must run inside a transaction")
}

// ----------------------------------------------------------------- uniqueness

func TestUserRepository_PartialUniqueIndexRejectsDuplicates(t *testing.T) {
	f := setup(t)

	f.save(t, newUser(t, "an.nguyen@example.com", "An Nguyen", now))

	// This is THE test for the partial unique index. The application's
	// ExistsByEmail pre-check is bypassed entirely here, exactly as it is when
	// two concurrent signups both see "available". The index must still stop
	// the second write, and the repository must translate the violation into
	// a domain error rather than letting a driver error escape.
	duplicate := newUser(t, "an.nguyen@example.com", "Someone Else", now)
	err := f.tx.Do(context.Background(), func(ctx context.Context) error {
		return f.users.Save(ctx, duplicate)
	})
	assert.ErrorIs(t, err, domain.ErrEmailInUse)
}

func TestUserRepository_SoftDeleteReleasesTheEmailAddress(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	original := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	f.save(t, original)

	require.NoError(t, original.SoftDelete(now.Add(time.Hour)))
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.users.SoftDelete(ctx, original)
	}))

	// The row is retained for audit and referential integrity...
	var count int64
	require.NoError(t, f.db.Raw(`SELECT COUNT(*) FROM users WHERE id = ?`, original.ID()).
		Scan(&count).Error)
	assert.EqualValues(t, 1, count)

	// ...but is invisible to ordinary lookups...
	_, err := f.users.FindByID(ctx, original.ID())
	assert.ErrorIs(t, err, domain.ErrUserNotFound)

	// ...and the address can be registered again, which only works because
	// the unique index is PARTIAL on `WHERE deleted_at IS NULL`. With a plain
	// unique index this would fail and the address would be burned forever.
	replacement := newUser(t, "an.nguyen@example.com", "A New Person", now.Add(2*time.Hour))
	f.save(t, replacement)

	got, err := f.users.FindByEmail(ctx, domain.MustEmail("an.nguyen@example.com"))
	require.NoError(t, err)
	assert.Equal(t, replacement.ID(), got.ID())
}

func TestUserRepository_ExistsByEmailExcludesSelfAndDeleted(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	f.save(t, u)

	exists, err := f.users.ExistsByEmail(ctx, domain.MustEmail("an.nguyen@example.com"), nil)
	require.NoError(t, err)
	assert.True(t, exists)

	// Excluding yourself is what lets a PATCH resend the current address
	// without colliding with its own row.
	id := u.ID()
	exists, err = f.users.ExistsByEmail(ctx, domain.MustEmail("an.nguyen@example.com"), &id)
	require.NoError(t, err)
	assert.False(t, exists)

	require.NoError(t, u.SoftDelete(now.Add(time.Hour)))
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.users.SoftDelete(ctx, u)
	}))

	exists, err = f.users.ExistsByEmail(ctx, domain.MustEmail("an.nguyen@example.com"), nil)
	require.NoError(t, err)
	assert.False(t, exists, "a deleted user must not block the address")
}

// ----------------------------------------------------------- optimistic lock

func TestUserRepository_OptimisticLockRejectsTheStaleWriter(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	f.save(t, u)
	require.Equal(t, 1, u.Version())

	// Two readers load the same row, as two concurrent requests would.
	first, err := f.users.FindByID(ctx, u.ID())
	require.NoError(t, err)
	second, err := f.users.FindByID(ctx, u.ID())
	require.NoError(t, err)

	require.NoError(t, first.ChangeFullName(domain.MustFullName("First Writer"), now))
	f.save(t, first)
	assert.Equal(t, 2, first.Version(), "a successful write advances the version")

	// The second writer still asserts version 1. Without the lock this would
	// silently overwrite the first writer's change — the classic lost update,
	// where both callers are told their save succeeded.
	require.NoError(t, second.ChangeFullName(domain.MustFullName("Second Writer"), now))
	err = f.tx.Do(ctx, func(ctx context.Context) error {
		return f.users.Save(ctx, second)
	})
	assert.ErrorIs(t, err, domain.ErrVersionConflict)

	after, err := f.users.FindByID(ctx, u.ID())
	require.NoError(t, err)
	assert.Equal(t, "First Writer", after.FullName().String())
}

func TestUserRepository_UpdateWritesZeroValues(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, u.Activate(now))
	f.save(t, u)

	loaded, err := f.users.FindByID(ctx, u.ID())
	require.NoError(t, err)
	loaded.RecordFailedLogin(10, now)
	loaded.RecordFailedLogin(10, now)
	f.save(t, loaded)

	reloaded, err := f.users.FindByID(ctx, u.ID())
	require.NoError(t, err)
	require.Equal(t, 2, reloaded.FailedLogins())

	require.NoError(t, reloaded.RecordSuccessfulLogin(now.Add(time.Hour)))
	f.save(t, reloaded)

	final, err := f.users.FindByID(ctx, u.ID())
	require.NoError(t, err)

	// The assertion that justifies the explicit column map in update().
	// GORM's Updates(&struct) skips zero values, so resetting the counter to 0
	// would be silently dropped — a bug invisible in review and obvious only
	// when a user complains they are still locked out.
	assert.Zero(t, final.FailedLogins())
	require.NotNil(t, final.LastLoginAt())
}

// ---------------------------------------------------------------------- roles

func TestUserRepository_RolesAreReplacedNotMerged(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	adminID := kernel.ID(uuidMust(t, containers.SeededRoleID(t, f.db, "admin")))
	supportID := kernel.ID(uuidMust(t, containers.SeededRoleID(t, f.db, "support")))

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, u.AssignRoles([]kernel.ID{adminID, supportID}, now))
	f.save(t, u)

	loaded, err := f.users.FindByID(ctx, u.ID())
	require.NoError(t, err)
	assert.ElementsMatch(t, []kernel.ID{adminID, supportID}, loaded.RoleIDs())

	require.NoError(t, loaded.AssignRoles([]kernel.ID{supportID}, now.Add(time.Hour)))
	f.save(t, loaded)

	final, err := f.users.FindByID(ctx, u.ID())
	require.NoError(t, err)
	assert.Equal(t, []kernel.ID{supportID}, final.RoleIDs(),
		"the removed role must be gone from the join table, not merely unlisted")
}

func TestUserRepository_UnknownRoleIsRejectedByTheForeignKey(t *testing.T) {
	f := setup(t)

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, u.AssignRoles([]kernel.ID{kernel.NewID()}, now))

	// The handler normally catches this with FindByIDs. The foreign key is
	// what covers the race where a role is deleted in between — and it must
	// surface as a domain error, not a driver error.
	err := f.tx.Do(context.Background(), func(ctx context.Context) error {
		return f.users.Save(ctx, u)
	})
	assert.ErrorIs(t, err, domain.ErrRoleNotFound)
}

func TestRoleRepository_ResolvesSeededPermissions(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	admin, err := f.roles.FindByName(ctx, "admin")
	require.NoError(t, err)
	assert.True(t, admin.IsSystem())
	assert.True(t, admin.Grants(domain.MustPermission("user:delete")))

	support, err := f.roles.FindByName(ctx, "support")
	require.NoError(t, err)
	assert.True(t, support.Grants(domain.MustPermission("user:read")))
	assert.False(t, support.Grants(domain.MustPermission("user:delete")),
		"support is read-only; this is the seeded RBAC contract")
}

func TestRoleRepository_FindByIDsIsShortWhenARoleIsMissing(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	adminID := kernel.ID(uuidMust(t, containers.SeededRoleID(t, f.db, "admin")))

	roles, err := f.roles.FindByIDs(ctx, []kernel.ID{adminID, kernel.NewID()})
	require.NoError(t, err)

	// The handler detects a missing role by comparing lengths, so the
	// repository must return only what exists rather than padding or erroring.
	assert.Len(t, roles, 1)
}

func TestRoleRepository_PermissionsForUserUnionsAcrossRoles(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	adminID := kernel.ID(uuidMust(t, containers.SeededRoleID(t, f.db, "admin")))
	supportID := kernel.ID(uuidMust(t, containers.SeededRoleID(t, f.db, "support")))

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, u.AssignRoles([]kernel.ID{adminID, supportID}, now))
	f.save(t, u)

	perms, err := f.roles.PermissionsForUser(ctx, u.ID())
	require.NoError(t, err)
	require.NotEmpty(t, perms)

	// DISTINCT across roles: user:read is granted by both admin and support
	// and must appear once, otherwise the JWT claim grows with every
	// overlapping role.
	seen := map[string]int{}
	for _, p := range perms {
		seen[p.String()]++
	}
	assert.Equal(t, 1, seen["user:read"])
}

func uuidMust(t *testing.T, s string) kernel.ID {
	t.Helper()
	id, err := kernel.ParseID(s)
	require.NoError(t, err)
	return id
}

func TestUserRepository_PreservesGrantedAtAcrossUnrelatedUpdates(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	adminID := uuidMust(t, containers.SeededRoleID(t, f.db, "admin"))

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, u.Activate(now))
	require.NoError(t, u.AssignRoles([]kernel.ID{adminID}, now))
	f.save(t, u)

	grantedAt := roleGrantedAt(t, f, u.ID())
	require.WithinDuration(t, now, grantedAt, time.Second)

	// An update that has nothing to do with roles — this is what every login
	// does, via RecordSuccessfulLogin.
	later := now.Add(48 * time.Hour)
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		fresh, err := f.users.FindByID(ctx, u.ID())
		require.NoError(t, err)
		require.NoError(t, fresh.RecordSuccessfulLogin(later))
		return f.users.Save(ctx, fresh)
	}))

	// replaceRoles deletes and re-inserts, stamping a new granted_at. Running
	// it unconditionally means the column that should answer "when was this
	// privilege granted" instead answers "when did this user last sign in",
	// and the real grant time is gone for good.
	assert.WithinDuration(t, grantedAt, roleGrantedAt(t, f, u.ID()), time.Second,
		"an update that did not touch roles must leave the grant alone")
}

func TestUserRepository_StampsGrantedAtWhenRolesActuallyChange(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	adminID := uuidMust(t, containers.SeededRoleID(t, f.db, "admin"))
	supportID := uuidMust(t, containers.SeededRoleID(t, f.db, "support"))

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, u.AssignRoles([]kernel.ID{adminID}, now))
	f.save(t, u)

	later := now.Add(48 * time.Hour)
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		fresh, err := f.users.FindByID(ctx, u.ID())
		require.NoError(t, err)
		require.NoError(t, fresh.AssignRoles([]kernel.ID{supportID}, later))
		return f.users.Save(ctx, fresh)
	}))

	// The other half of the rule: when roles DO change, the new grant is
	// stamped. Skipping the rewrite entirely would be the opposite bug.
	assert.WithinDuration(t, later, roleGrantedAt(t, f, u.ID()), time.Second)

	var roles []string
	require.NoError(t, f.db.Raw(`
		SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		 WHERE ur.user_id = ?`, u.ID()).Scan(&roles).Error)
	assert.Equal(t, []string{"support"}, roles, "assignment replaces rather than merges")
}

func roleGrantedAt(t *testing.T, f *fixture, userID kernel.ID) time.Time {
	t.Helper()
	var at time.Time
	require.NoError(t, f.db.Raw(
		`SELECT granted_at FROM user_roles WHERE user_id = ? LIMIT 1`, userID).Scan(&at).Error)
	return at
}
