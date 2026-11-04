package command_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/apptest"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/command"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

var now = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

// rig bundles the fakes so each test reads as arrange / act / assert rather
// than ten lines of wiring.
type rig struct {
	users  *apptest.UserRepository
	roles  *apptest.RoleRepository
	hasher *apptest.PasswordHasher
	outbox *apptest.Outbox
	cache  *apptest.UserCache
	tx     *apptest.TxManager
}

func newRig() *rig {
	users := apptest.NewUserRepository()
	outbox := apptest.NewOutbox()
	return &rig{
		users:  users,
		roles:  apptest.NewRoleRepository(),
		hasher: apptest.NewPasswordHasher(),
		outbox: outbox,
		cache:  apptest.NewUserCache(),
		tx:     apptest.NewTxManager(users, outbox),
	}
}

func (r *rig) createHandler() *command.CreateUserHandler {
	return command.NewCreateUserHandler(
		r.tx, r.users, r.roles, r.hasher, r.outbox,
		apptest.Clock(now), domain.DefaultPasswordPolicy(),
	)
}

func validCreate() command.CreateUserCommand {
	return command.CreateUserCommand{
		Email:    "An.Nguyen@Example.com",
		FullName: "  An   Nguyen ",
		Password: "CorrectHorse7Battery",
	}
}

func TestCreateUser_Success(t *testing.T) {
	t.Parallel()
	r := newRig()

	got, err := r.createHandler().Handle(context.Background(), validCreate())
	require.NoError(t, err)

	// Value objects normalised the input on the way in. The response reflects
	// what was stored, not what was sent.
	assert.Equal(t, "an.nguyen@example.com", got.Email)
	assert.Equal(t, "An Nguyen", got.FullName)

	// The invariant that matters: a new user can never sign in.
	assert.Equal(t, string(domain.StatusPending), got.Status)
	assert.False(t, got.EmailVerified)

	assert.Equal(t, now, got.CreatedAt)
	assert.Empty(t, got.Roles)
	assert.NotEmpty(t, got.ID)

	assert.Equal(t, 1, r.users.Count())
	assert.Equal(t, 1, r.hasher.Calls)
	assert.Equal(t, 1, r.tx.Commits)
	assert.Zero(t, r.tx.Rollbacks)

	// Exactly one event, appended inside the same transaction as the row.
	assert.Equal(t, []string{domain.EventUserCreated}, r.outbox.EventNames())
}

func TestCreateUser_StoresAHashNotThePassword(t *testing.T) {
	t.Parallel()
	r := newRig()

	_, err := r.createHandler().Handle(context.Background(), validCreate())
	require.NoError(t, err)

	stored, err := r.users.FindByEmail(context.Background(),
		domain.MustEmail("an.nguyen@example.com"))
	require.NoError(t, err)

	// A cheap assertion that has caught a real bug more than once: the column
	// must not contain the plaintext.
	assert.NotEqual(t, "CorrectHorse7Battery", stored.PasswordHash().String())
	assert.Contains(t, stored.PasswordHash().String(), "$")
}

func TestCreateUser_RejectsDuplicateEmail(t *testing.T) {
	t.Parallel()
	r := newRig()
	h := r.createHandler()

	_, err := h.Handle(context.Background(), validCreate())
	require.NoError(t, err)

	// Different capitalisation: normalisation is what makes this a duplicate.
	second := validCreate()
	second.Email = "AN.NGUYEN@example.com"

	_, err = h.Handle(context.Background(), second)
	require.Error(t, err)

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.KindConflict, appErr.Kind)
	assert.Equal(t, apperr.CodeUserEmailTaken, appErr.Code)
	require.Len(t, appErr.Details, 1)
	assert.Equal(t, "email", appErr.Details[0].Field)

	assert.Equal(t, 1, r.users.Count())
	assert.Len(t, r.outbox.Events, 1, "the failed command must publish nothing")
}

func TestCreateUser_RejectsInvalidInputBeforeHashing(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		mutate   func(*command.CreateUserCommand)
		wantKind apperr.Kind
		wantCode string
	}{
		"invalid email": {
			mutate:   func(c *command.CreateUserCommand) { c.Email = "not-an-email" },
			wantKind: apperr.KindValidation,
			wantCode: apperr.CodeUserInvalidEmail,
		},
		"blank name": {
			mutate:   func(c *command.CreateUserCommand) { c.FullName = "   " },
			wantKind: apperr.KindValidation,
			wantCode: apperr.CodeUserInvalidName,
		},
		"weak password": {
			mutate:   func(c *command.CreateUserCommand) { c.Password = "short" },
			wantKind: apperr.KindValidation,
			wantCode: apperr.CodeUserWeakPassword,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig()
			cmd := validCreate()
			tc.mutate(&cmd)

			_, err := r.createHandler().Handle(context.Background(), cmd)
			require.Error(t, err)

			var appErr *apperr.Error
			require.ErrorAs(t, err, &appErr)
			assert.Equal(t, tc.wantKind, appErr.Kind)
			assert.Equal(t, tc.wantCode, appErr.Code)

			// The point of the test: invalid input is rejected before the
			// expensive hash and before a database connection is taken. A
			// handler that validated inside the transaction would still pass
			// the error assertions above and fail these two.
			assert.Zero(t, r.hasher.Calls, "must not hash invalid input")
			assert.Zero(t, r.tx.Commits)
			assert.Zero(t, r.tx.Rollbacks, "must not even open a transaction")
		})
	}
}

func TestCreateUser_WeakPasswordReportsEveryReason(t *testing.T) {
	t.Parallel()
	r := newRig()

	cmd := validCreate()
	cmd.Password = "short"

	_, err := r.createHandler().Handle(context.Background(), cmd)
	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)

	// The client can show the user everything to fix at once, instead of one
	// rejection per round trip.
	assert.GreaterOrEqual(t, len(appErr.Details), 3)
	for _, d := range appErr.Details {
		assert.Equal(t, "password", d.Field)
	}
}

func TestCreateUser_AssignsRoles(t *testing.T) {
	t.Parallel()
	r := newRig()

	adminID := r.roles.AddRole("admin", "user:create", "user:delete")
	supportID := r.roles.AddRole("support", "user:read")

	cmd := validCreate()
	cmd.RoleIDs = []kernel.ID{adminID, supportID}

	got, err := r.createHandler().Handle(context.Background(), cmd)
	require.NoError(t, err)

	assert.ElementsMatch(t, []string{"admin", "support"}, got.Roles)
	assert.Equal(t, []string{domain.EventUserCreated, domain.EventUserRolesChanged},
		r.outbox.EventNames())
}

func TestCreateUser_UnknownRoleIsAllOrNothing(t *testing.T) {
	t.Parallel()
	r := newRig()

	known := r.roles.AddRole("support", "user:read")
	cmd := validCreate()
	cmd.RoleIDs = []kernel.ID{known, kernel.NewID()} // second does not exist

	_, err := r.createHandler().Handle(context.Background(), cmd)
	require.Error(t, err)

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.CodeRoleNotFound, appErr.Code)

	// All-or-nothing. A partially applied role assignment would tell the
	// caller a permission was granted when it was not, which is a security
	// bug rather than a convenience problem.
	assert.Zero(t, r.users.Count())
	assert.Equal(t, 1, r.tx.Rollbacks)
	assert.Empty(t, r.outbox.Events)
}

func TestCreateUser_RollsBackWhenTheOutboxFails(t *testing.T) {
	t.Parallel()
	r := newRig()
	r.outbox.FailOnAppend = apptest.ErrBoom

	_, err := r.createHandler().Handle(context.Background(), validCreate())
	require.Error(t, err)

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.KindInternal, appErr.Kind, "an unmapped failure must not leak detail")

	// This is the test that proves the outbox is doing its job. If the event
	// cannot be recorded, the user must not exist either — otherwise the
	// system has changed state and told nobody, which is the exact failure
	// the pattern exists to prevent.
	assert.Zero(t, r.users.Count())
	assert.Equal(t, 1, r.tx.Rollbacks)
}

func TestCreateUser_RollsBackWhenPersistenceFails(t *testing.T) {
	t.Parallel()
	r := newRig()
	r.users.FailOnSave = apptest.ErrBoom

	_, err := r.createHandler().Handle(context.Background(), validCreate())
	require.Error(t, err)

	assert.Zero(t, r.users.Count())
	assert.Empty(t, r.outbox.Events)
	assert.Equal(t, 1, r.tx.Rollbacks)
}
