package domain_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// A fixed clock. The domain takes `now` as a parameter precisely so tests can
// do this: no time.Now(), no clock interface to mock, no sleeping, no flake.
var (
	t0 = time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC)
	t1 = t0.Add(time.Hour)
	t2 = t0.Add(2 * time.Hour)
)

func newTestUser(t *testing.T) *domain.User {
	t.Helper()
	u, err := domain.NewUser(
		kernel.NewID(),
		domain.MustEmail("an.nguyen@example.com"),
		domain.MustFullName("An Nguyen"),
		mustHash(t, "$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$aGFzaGhhc2g"),
		t0,
	)
	require.NoError(t, err)
	// Drain the creation event so each test asserts only on what it triggers.
	u.PullEvents()
	return u
}

func mustHash(t *testing.T, encoded string) domain.PasswordHash {
	t.Helper()
	h, err := domain.NewPasswordHash(encoded)
	require.NoError(t, err)
	return h
}

// ------------------------------------------------------------------ creation

func TestNewUser_StartsPendingAndRecordsEvent(t *testing.T) {
	t.Parallel()

	id := kernel.NewID()
	u, err := domain.NewUser(id,
		domain.MustEmail("an@example.com"),
		domain.MustFullName("An Nguyen"),
		mustHash(t, "$argon2id$v=19$m=65536$c2FsdA$aGFzaA"),
		t0,
	)
	require.NoError(t, err)

	// The rule worth pinning: a newly created user can never sign in. If this
	// ever becomes "active", self-registration becomes an unverified-email
	// account-takeover vector.
	assert.Equal(t, domain.StatusPending, u.Status())
	assert.ErrorIs(t, u.EnsureCanAuthenticate(), domain.ErrNotAuthenticatable)

	assert.Equal(t, id, u.ID())
	assert.False(t, u.EmailVerified())
	assert.Equal(t, 1, u.Version())
	assert.Equal(t, t0, u.CreatedAt())

	events := u.PullEvents()
	require.Len(t, events, 1)
	created, ok := events[0].(domain.UserCreated)
	require.True(t, ok)
	assert.Equal(t, domain.EventUserCreated, created.EventName())
	assert.Equal(t, id, created.AggregateID())
	assert.Equal(t, "an@example.com", created.Email)

	// PullEvents must clear, otherwise a second Save would publish duplicates.
	assert.Empty(t, u.PullEvents())
}

func TestNewUser_RejectsIncompleteInput(t *testing.T) {
	t.Parallel()

	validHash := mustHash(t, "$argon2id$v=19$m=65536$c2FsdA$aGFzaA")

	t.Run("nil id", func(t *testing.T) {
		_, err := domain.NewUser(kernel.NilID, domain.MustEmail("a@b.com"),
			domain.MustFullName("A B"), validHash, t0)
		assert.Error(t, err)
	})
	t.Run("zero email", func(t *testing.T) {
		_, err := domain.NewUser(kernel.NewID(), domain.Email{},
			domain.MustFullName("A B"), validHash, t0)
		assert.ErrorIs(t, err, domain.ErrInvalidEmail)
	})
	t.Run("zero hash", func(t *testing.T) {
		_, err := domain.NewUser(kernel.NewID(), domain.MustEmail("a@b.com"),
			domain.MustFullName("A B"), domain.PasswordHash{}, t0)
		assert.ErrorIs(t, err, domain.ErrPasswordHashing)
	})
}

// -------------------------------------------------------------- email change

func TestChangeEmail_UnverifiesTheAddress(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.VerifyEmail(t1))
	require.True(t, u.EmailVerified())
	u.PullEvents()

	require.NoError(t, u.ChangeEmail(domain.MustEmail("new@example.com"), t2))

	// THE rule of this method. Carrying the verified flag across an address
	// change would let anyone point an account at an address they do not own
	// and inherit its trust.
	assert.False(t, u.EmailVerified())
	assert.Equal(t, "new@example.com", u.Email().String())
	assert.Equal(t, t2, u.UpdatedAt())

	events := u.PullEvents()
	require.Len(t, events, 1)
	changed, ok := events[0].(domain.UserEmailChanged)
	require.True(t, ok)
	// Both addresses travel, so a consumer can unsubscribe the old one.
	assert.Equal(t, "an.nguyen@example.com", changed.OldEmail)
	assert.Equal(t, "new@example.com", changed.NewEmail)
}

func TestChangeEmail_IsIdempotent(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.ChangeEmail(domain.MustEmail("an.nguyen@example.com"), t1))

	// Setting the same value is a no-op: no event, no updated_at churn. This
	// matters because a PATCH that resends every field would otherwise emit a
	// stream of meaningless "email changed" events.
	assert.Empty(t, u.PullEvents())
	assert.Equal(t, t0, u.UpdatedAt())
}

// ----------------------------------------------------------------- lifecycle

func TestActivate_FromPending(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.Activate(t1))

	assert.Equal(t, domain.StatusActive, u.Status())
	assert.NoError(t, u.EnsureCanAuthenticate())

	events := u.PullEvents()
	require.Len(t, events, 1)
	assert.Equal(t, domain.EventUserActivated, events[0].EventName())
}

func TestActivate_FromSuspendedEmitsReinstated(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.Activate(t1))
	require.NoError(t, u.Suspend("abuse investigation", t1))
	u.PullEvents()

	require.NoError(t, u.Activate(t2))

	// Same target status, different business event. A consumer that sends
	// "welcome aboard" must not fire when an account is un-suspended.
	events := u.PullEvents()
	require.Len(t, events, 1)
	assert.Equal(t, domain.EventUserReinstated, events[0].EventName())
}

func TestDeactivate_IsTerminal(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.Activate(t1))
	require.NoError(t, u.Deactivate("user closed their account", t2))
	u.PullEvents()

	err := u.Activate(t2)
	require.ErrorIs(t, err, domain.ErrInvalidStateTransition)

	// The typed error names the attempted move, so the log line is actionable
	// rather than a bare 409.
	var ste *domain.StateTransitionError
	require.ErrorAs(t, err, &ste)
	assert.Equal(t, domain.StatusDeactivated, ste.From)
	assert.Equal(t, domain.StatusActive, ste.To)

	assert.Equal(t, domain.StatusDeactivated, u.Status())
	assert.Empty(t, u.PullEvents(), "a rejected transition must record no event")
}

func TestSuspend_RejectedFromPending(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	// There is nothing to suspend before activation; allowing it would create
	// a state ("pending and suspended") with no defined way out.
	assert.ErrorIs(t, u.Suspend("spam", t1), domain.ErrInvalidStateTransition)
	assert.Equal(t, domain.StatusPending, u.Status())
}

func TestVerifyEmail_ActivatesPendingUser(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.VerifyEmail(t1))

	assert.True(t, u.EmailVerified())
	assert.Equal(t, domain.StatusActive, u.Status())

	// One business action, both effects, one transaction. Splitting these
	// would allow "verified but pending", which nothing knows how to resolve.
	events := u.PullEvents()
	require.Len(t, events, 1)
	assert.Equal(t, domain.EventUserActivated, events[0].EventName())
}

// --------------------------------------------------------------- login rules

func TestRecordFailedLogin_SuspendsAtThreshold(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.Activate(t1))
	u.PullEvents()

	policy := domain.DefaultLockoutPolicy()
	for i := 1; i < policy.MaxFailedAttempts; i++ {
		suspended := u.RecordFailedLogin(policy.MaxFailedAttempts, t1)
		assert.Falsef(t, suspended, "attempt %d must not suspend", i)
		assert.Equal(t, domain.StatusActive, u.Status())
	}

	suspended := u.RecordFailedLogin(policy.MaxFailedAttempts, t1)
	assert.True(t, suspended)
	assert.Equal(t, domain.StatusSuspended, u.Status())
	assert.ErrorIs(t, u.EnsureCanAuthenticate(), domain.ErrNotAuthenticatable)

	events := u.PullEvents()
	require.Len(t, events, 1)
	assert.Equal(t, domain.EventUserSuspended, events[0].EventName())
}

func TestSuccessfulLogin_ClearsFailureCounter(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.Activate(t1))
	u.RecordFailedLogin(5, t1)
	u.RecordFailedLogin(5, t1)
	require.Equal(t, 2, u.FailedLogins())

	require.NoError(t, u.RecordSuccessfulLogin(t2))

	// Lockout counts *consecutive* failures. Without the reset, a user who
	// mistypes occasionally over months is eventually locked out for no reason.
	assert.Zero(t, u.FailedLogins())
	require.NotNil(t, u.LastLoginAt())
	assert.Equal(t, t2, *u.LastLoginAt())
}

func TestSetPasswordHash_ClearsFailureCounter(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.Activate(t1))
	u.RecordFailedLogin(10, t1)
	u.PullEvents()

	require.NoError(t, u.SetPasswordHash(
		mustHash(t, "$argon2id$v=19$m=65536$bmV3c2FsdA$bmV3aGFzaA"), t2))

	assert.Zero(t, u.FailedLogins())

	events := u.PullEvents()
	require.Len(t, events, 1)
	assert.Equal(t, domain.EventUserPasswordSet, events[0].EventName())

	// The event must never carry the hash or the password: it lands in the
	// outbox and then the broker, both with weaker access control than the
	// users table.
	_, carriesSecret := events[0].(interface{ Hash() string })
	assert.False(t, carriesSecret)
}

func TestLogin_RefusedForNonActiveUser(t *testing.T) {
	t.Parallel()

	u := newTestUser(t) // pending
	assert.ErrorIs(t, u.RecordSuccessfulLogin(t1), domain.ErrNotAuthenticatable)
	assert.Nil(t, u.LastLoginAt())
}

// --------------------------------------------------------------------- roles

func TestAssignRoles_DeduplicatesAndReplaces(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	a, b := kernel.NewID(), kernel.NewID()

	require.NoError(t, u.AssignRoles([]kernel.ID{a, b, a}, t1))
	assert.Len(t, u.RoleIDs(), 2)

	// Replace semantics: the new set is exactly what was asked for, so an
	// admin UI that sends the full list cannot leave a stale role behind.
	require.NoError(t, u.AssignRoles([]kernel.ID{b}, t2))
	assert.Equal(t, []kernel.ID{b}, u.RoleIDs())
}

func TestAssignRoles_SameSetEmitsNoEvent(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	a, b := kernel.NewID(), kernel.NewID()
	require.NoError(t, u.AssignRoles([]kernel.ID{a, b}, t1))
	u.PullEvents()

	// Order must not count as a change.
	require.NoError(t, u.AssignRoles([]kernel.ID{b, a}, t2))
	assert.Empty(t, u.PullEvents())
}

func TestAssignRoles_EnforcesUpperBound(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	ids := make([]kernel.ID, domain.MaxRolesPerUser+1)
	for i := range ids {
		ids[i] = kernel.NewID()
	}
	// The bound exists because permissions ride in the JWT; an unbounded role
	// list produces a token some proxies will reject.
	assert.ErrorIs(t, u.AssignRoles(ids, t1), domain.ErrInvalidStateTransition)
	assert.Empty(t, u.RoleIDs())
}

func TestRoleIDs_ReturnsCopy(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.AssignRoles([]kernel.ID{kernel.NewID()}, t1))

	stolen := u.RoleIDs()
	stolen[0] = kernel.NewID()

	// Returning the internal slice would let any caller mutate aggregate state
	// without passing a single invariant.
	assert.NotEqual(t, stolen[0], u.RoleIDs()[0])
}

// ------------------------------------------------------------------- deletion

func TestSoftDelete_MakesUserImmutable(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.Activate(t1))
	u.PullEvents()

	require.NoError(t, u.SoftDelete(t2))
	assert.True(t, u.IsDeleted())
	assert.Equal(t, domain.StatusDeactivated, u.Status())

	events := u.PullEvents()
	require.Len(t, events, 1)
	assert.Equal(t, domain.EventUserDeleted, events[0].EventName())

	// Every mutating method shares one guard, so a new method added later
	// cannot forget it as long as it calls mutable().
	assert.Error(t, u.ChangeEmail(domain.MustEmail("x@example.com"), t2))
	assert.Error(t, u.ChangeFullName(domain.MustFullName("X Y"), t2))
	assert.Error(t, u.Activate(t2))
	assert.ErrorIs(t, u.EnsureCanAuthenticate(), domain.ErrNotAuthenticatable)
	assert.Empty(t, u.PullEvents())
}

func TestSoftDelete_IsIdempotent(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.SoftDelete(t1))
	u.PullEvents()

	require.NoError(t, u.SoftDelete(t2))
	assert.Empty(t, u.PullEvents(), "a second delete must not re-emit the event")
}

// ---------------------------------------------------------------- rehydration

func TestRehydrateUser_SkipsRulesAndEvents(t *testing.T) {
	t.Parallel()

	id := kernel.NewID()
	deletedAt := t2
	u := domain.RehydrateUser(domain.RehydrateUserParams{
		ID:           id,
		Email:        "stored@example.com",
		FullName:     "Stored User",
		PasswordHash: "$argon2id$v=19$m=65536$c2FsdA$aGFzaA",
		// A status that the current rules would never allow to be created
		// directly: rows written under older rules must still load.
		Status:    domain.StatusDeactivated,
		Version:   7,
		CreatedAt: t0,
		UpdatedAt: t1,
		DeletedAt: &deletedAt,
	})

	assert.Equal(t, id, u.ID())
	assert.Equal(t, 7, u.Version())
	assert.True(t, u.IsDeleted())
	// Loading a row must never look like a domain event; otherwise every read
	// would republish the aggregate's history.
	assert.Empty(t, u.PullEvents())
}

func TestDeletedAt_ReturnsCopy(t *testing.T) {
	t.Parallel()

	u := newTestUser(t)
	require.NoError(t, u.SoftDelete(t1))

	got := u.DeletedAt()
	require.NotNil(t, got)
	*got = t2

	// Returning the pointer itself would let a caller rewrite the deletion
	// timestamp from outside the aggregate.
	assert.Equal(t, t1, *u.DeletedAt())
}

func TestUser_RolesChangedTracksOnlyRealChanges(t *testing.T) {
	u := newTestUser(t)
	roleA, roleB := kernel.NewID(), kernel.NewID()

	// A fresh aggregate has nothing to write yet.
	require.False(t, u.RolesChanged())

	require.NoError(t, u.AssignRoles([]kernel.ID{roleA}, t0))
	assert.True(t, u.RolesChanged())

	// The repository clears the flag once the join table matches.
	u.MarkPersisted(u.Version())
	assert.False(t, u.RolesChanged())

	// Re-assigning the same set is a no-op, so the join table must not be
	// rewritten — rewriting it would stamp a fresh granted_at over the real
	// grant time.
	require.NoError(t, u.AssignRoles([]kernel.ID{roleA}, t0))
	assert.False(t, u.RolesChanged())

	// Order must not matter either: {A} then {A} in a different order is
	// still the same set.
	require.NoError(t, u.AssignRoles([]kernel.ID{roleB, roleA}, t0))
	assert.True(t, u.RolesChanged())
	u.MarkPersisted(u.Version())
	require.NoError(t, u.AssignRoles([]kernel.ID{roleA, roleB}, t0))
	assert.False(t, u.RolesChanged(), "the same set in a different order is not a change")

	// An unrelated mutation does not mark roles dirty.
	require.NoError(t, u.Activate(at))
	require.NoError(t, u.RecordSuccessfulLogin(at))
	assert.False(t, u.RolesChanged())
}
