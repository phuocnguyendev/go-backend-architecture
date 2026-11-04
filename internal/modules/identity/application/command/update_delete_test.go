package command_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/apptest"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/command"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/errs"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

func (r *rig) updateHandler() *command.UpdateUserHandler {
	return command.NewUpdateUserHandler(r.tx, r.users, r.roles, r.outbox, r.cache, apptest.Clock(now))
}

func (r *rig) deleteHandler() *command.DeleteUserHandler {
	return command.NewDeleteUserHandler(r.tx, r.users, r.outbox, r.cache, apptest.Clock(now))
}

// seedActiveUser puts an activated user in the store without going through
// CreateUser, so update and delete tests start from the state they care about.
func (r *rig) seedActiveUser(t *testing.T, email string) *domain.User {
	t.Helper()
	hash, err := domain.NewPasswordHash("$fake$v=1$CorrectHorse7Battery")
	require.NoError(t, err)

	u, err := domain.NewUser(kernel.NewID(), domain.MustEmail(email),
		domain.MustFullName("An Nguyen"), hash, now)
	require.NoError(t, err)
	require.NoError(t, u.Activate(now))
	u.PullEvents()
	u.MarkPersisted(1)
	r.users.Seed(u)
	return u
}

func strptr(s string) *string { return &s }

// -------------------------------------------------------------------- update

func TestUpdateUser_ChangingEmailClearsVerification(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "old@example.com")

	got, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID: u.ID(),
		Email:  strptr("New@Example.com"),
	})
	require.NoError(t, err)

	assert.Equal(t, "new@example.com", got.Email)
	// The aggregate's rule, surfacing through the use case: a changed address
	// is unverified until proven, otherwise email change is an account-takeover
	// primitive.
	assert.False(t, got.EmailVerified)
	assert.Equal(t, []string{domain.EventUserEmailChanged}, r.outbox.EventNames())
	assert.Equal(t, 1, r.tx.Commits)
}

func TestUpdateUser_RejectsAnEmailAnotherUserHolds(t *testing.T) {
	t.Parallel()
	r := newRig()
	taken := r.seedActiveUser(t, "taken@example.com")
	subject := r.seedActiveUser(t, "mine@example.com")
	_ = taken

	_, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID: subject.ID(),
		Email:  strptr("taken@example.com"),
	})

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.CodeUserEmailTaken, appErr.Code)
	assert.Equal(t, 1, r.tx.Rollbacks)
	assert.Empty(t, r.outbox.Events)
}

func TestUpdateUser_KeepingYourOwnEmailIsNotAConflict(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "mine@example.com")

	// Without the excludeID argument in the uniqueness check, a PATCH that
	// resends every field would collide with the user's own row — a classic
	// and very confusing bug.
	got, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID:   u.ID(),
		Email:    strptr("mine@example.com"),
		FullName: strptr("An Thi Nguyen"),
	})
	require.NoError(t, err)
	assert.Equal(t, "An Thi Nguyen", got.FullName)
	// Email did not actually change, so only the rename is announced.
	assert.Equal(t, []string{domain.EventUserNameChanged}, r.outbox.EventNames())
}

func TestUpdateUser_EmptyPatchIsRejected(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "mine@example.com")

	_, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID: u.ID(),
	})

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.KindValidation, appErr.Kind)
	// Returning 200 for a request that changes nothing teaches the client that
	// its payload was understood when it was not.
	assert.Zero(t, r.tx.Commits)
}

func TestUpdateUser_NotFound(t *testing.T) {
	t.Parallel()
	r := newRig()

	_, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID:   kernel.NewID(),
		FullName: strptr("Someone Else"),
	})

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.KindNotFound, appErr.Kind)
	assert.Equal(t, apperr.CodeUserNotFound, appErr.Code)
}

func TestUpdateUser_VersionConflictSurfacesAsConflict(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "mine@example.com")

	// Simulate another writer having committed first: the stored row moves to
	// version 2 while our aggregate still asserts version 1.
	other, err := r.users.FindByID(context.Background(), u.ID())
	require.NoError(t, err)
	require.NoError(t, other.ChangeFullName(domain.MustFullName("Concurrent Writer"), now))
	require.NoError(t, r.users.Save(context.Background(), other))

	// A second writer that read the row before that change now tries to save.
	stale, err := r.users.FindByID(context.Background(), u.ID())
	require.NoError(t, err)
	stale.MarkPersisted(1) // pretend it was read at version 1
	require.NoError(t, stale.ChangeFullName(domain.MustFullName("Loser"), now))

	err = r.users.Save(context.Background(), stale)
	require.ErrorIs(t, err, domain.ErrVersionConflict)

	// And that the translation reaches the client as a retryable 409 rather
	// than a silent overwrite.
	var appErr *apperr.Error
	require.ErrorAs(t, errs.Translate(err), &appErr)
	assert.Equal(t, apperr.KindConflict, appErr.Kind)
	assert.Equal(t, apperr.CodeUserVersionConflict, appErr.Code)
}

func TestUpdateUser_ReplacesRoles(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "mine@example.com")

	adminID := r.roles.AddRole("admin", "user:create")
	supportID := r.roles.AddRole("support", "user:read")

	_, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID:  u.ID(),
		RoleIDs: &[]kernel.ID{adminID, supportID},
	})
	require.NoError(t, err)

	got, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID:  u.ID(),
		RoleIDs: &[]kernel.ID{supportID},
	})
	require.NoError(t, err)

	// Replace, not merge: an admin UI that submits the full list must be able
	// to remove a role, and a forgotten removal is a privilege-retention bug.
	assert.Equal(t, []string{"support"}, got.Roles)
}

func TestUpdateUser_OmittingRolesPreservesThem(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "mine@example.com")
	supportID := r.roles.AddRole("support", "user:read")

	_, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID:  u.ID(),
		RoleIDs: &[]kernel.ID{supportID},
	})
	require.NoError(t, err)

	got, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID:   u.ID(),
		FullName: strptr("Renamed Person"),
	})
	require.NoError(t, err)

	// A response claiming the user lost their roles would be a lie, and a
	// client that round-trips the response would then make it true.
	assert.Equal(t, []string{"support"}, got.Roles)
}

// -------------------------------------------------------------------- delete

func TestDeleteUser_SoftDeletesAndAnnounces(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "mine@example.com")

	err := r.deleteHandler().Handle(context.Background(), command.DeleteUserCommand{
		UserID:      u.ID(),
		RequestedBy: kernel.NewID(),
	})
	require.NoError(t, err)

	// The row is retained but invisible to ordinary lookups.
	_, err = r.users.FindByID(context.Background(), u.ID())
	assert.ErrorIs(t, err, domain.ErrUserNotFound)
	assert.Equal(t, 1, r.users.Count(), "soft delete retains the row")

	assert.Equal(t, []string{domain.EventUserDeleted}, r.outbox.EventNames())
}

func TestDeleteUser_RefusesSelfDeletion(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "mine@example.com")

	err := r.deleteHandler().Handle(context.Background(), command.DeleteUserCommand{
		UserID:      u.ID(),
		RequestedBy: u.ID(),
	})

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.KindForbidden, appErr.Kind)

	// An operational policy about the caller, not a domain invariant — which
	// is why it lives in the handler and not on the aggregate.
	found, err := r.users.FindByID(context.Background(), u.ID())
	require.NoError(t, err)
	assert.False(t, found.IsDeleted())
	assert.Equal(t, 1, r.tx.Rollbacks)
}

func TestDeleteUser_NotFound(t *testing.T) {
	t.Parallel()
	r := newRig()

	err := r.deleteHandler().Handle(context.Background(), command.DeleteUserCommand{
		UserID:      kernel.NewID(),
		RequestedBy: kernel.NewID(),
	})

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.KindNotFound, appErr.Kind)
}

// --------------------------------------------------------- cache eviction

func TestUpdateUser_EvictsTheCachedProjection(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "an.nguyen@example.com")

	name := "An Nguyen Van"
	_, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID:   u.ID(),
		FullName: &name,
	})
	require.NoError(t, err)

	// Without this, the most common interaction in any admin UI — save a
	// user, land back on their detail page — shows the old values for the
	// rest of the TTL, and users report that as data loss.
	assert.True(t, r.cache.Evicted(u.ID()))
}

func TestDeleteUser_EvictsTheCachedProjection(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "an.nguyen@example.com")

	require.NoError(t, r.deleteHandler().Handle(context.Background(),
		command.DeleteUserCommand{UserID: u.ID(), RequestedBy: kernel.NewID()}))

	// A deleted user still served from cache is worse than a stale field:
	// the record reads as though it exists.
	assert.True(t, r.cache.Evicted(u.ID()))
}

func TestUpdateUser_DoesNotEvictWhenTheWriteFailed(t *testing.T) {
	t.Parallel()
	r := newRig()
	u := r.seedActiveUser(t, "an.nguyen@example.com")
	r.outbox.FailOnAppend = apptest.ErrBoom

	name := "An Nguyen Van"
	_, err := r.updateHandler().Handle(context.Background(), command.UpdateUserCommand{
		UserID:   u.ID(),
		FullName: &name,
	})
	require.Error(t, err)

	// Evicting here would be harmless in itself, but it would mean the
	// eviction is not actually tied to the commit — and the version that
	// evicts BEFORE the transaction has a real bug behind it: a concurrent
	// read repopulates from the pre-commit snapshot and the stale value then
	// outlives the transaction that caused it.
	assert.False(t, r.cache.Evicted(u.ID()))
}
