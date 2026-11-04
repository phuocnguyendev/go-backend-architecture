package domain

import (
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// MaxRolesPerUser bounds how many roles one user may hold. The limit exists
// because permissions are embedded in the access token: an unbounded role list
// produces an unbounded JWT, and some proxies drop requests whose headers
// exceed 8KB.
const MaxRolesPerUser = 20

// User is the aggregate root of the identity context.
//
// Everything about its shape is deliberate:
//
//   - All fields are unexported. There is no way to put a User into an invalid
//     state from outside this package — no setters, no exported struct literal.
//     This is the entire point of the pattern: invariants that can only be
//     enforced if they cannot be bypassed.
//   - No `gorm` tags, no `json` tags. Persistence and transport concerns live
//     in infrastructure/persistence/model and presentation/http respectively.
//     The cost is a mapper; the benefit is that a schema change or an API
//     change cannot force a change to the business model.
//   - Methods take `now time.Time` rather than calling time.Now(). The domain
//     stays a pure function of its inputs, so testing "a token issued 31 days
//     ago" needs no clock interface and no sleeping.
//   - Behaviour methods, not data mutation. `Suspend(reason, now)` rather than
//     `SetStatus(...)`: the method name is the business operation, and the
//     rules travel with it.
//
// The aggregate boundary is User plus its role *assignments* — not the Role
// entities themselves. A user holds role IDs; roles are their own aggregate,
// loaded separately. The rule of thumb: an aggregate is the unit that must
// stay consistent within one transaction. "A user cannot hold more than 20
// roles" must hold transactionally; "the admin role grants user:delete" is a
// fact about a different aggregate.
type User struct {
	kernel.EventRecorder

	id              kernel.ID
	email           Email
	fullName        FullName
	passwordHash    PasswordHash
	status          UserStatus
	emailVerifiedAt *time.Time
	lastLoginAt     *time.Time
	failedLogins    int
	roleIDs         []kernel.ID

	// version implements optimistic locking. Every write asserts the version
	// it read, so two concurrent updates cannot silently overwrite one
	// another. It is cheaper and far easier to reason about than SELECT FOR
	// UPDATE, and it does not hold a row lock across application think-time.
	version int

	// persisted records whether this aggregate has ever been written.
	//
	// This is the one concession the model makes to persistence, and it is a
	// deliberate trade. The alternative — having the repository probe with a
	// SELECT, or attempt an UPDATE and fall back to an INSERT — costs an extra
	// round trip on every single write to avoid one boolean. Note that the
	// aggregate still knows nothing about *how* it is stored.
	persisted bool

	// rolesDirty records whether the role set has changed since it was last
	// written. The repository uses it to skip rewriting the join table on an
	// update that did not touch roles — which is most of them, and every
	// single login.
	rolesDirty bool

	createdAt time.Time
	updatedAt time.Time
	deletedAt *time.Time
}

// NewUser creates a user in the pending state.
//
// A new user is never active: they must verify their email first. Making that
// the constructor's behaviour rather than a caller's responsibility means no
// future code path can create a pre-activated account by forgetting a step.
func NewUser(
	id kernel.ID,
	email Email,
	fullName FullName,
	hash PasswordHash,
	now time.Time,
) (*User, error) {
	if kernel.IsNil(id) {
		return nil, ErrUserNotFound
	}
	if email.IsZero() {
		return nil, ErrInvalidEmail
	}
	if fullName.IsZero() {
		return nil, ErrInvalidFullName
	}
	if hash.IsZero() {
		return nil, ErrPasswordHashing
	}

	u := &User{
		id:           id,
		email:        email,
		fullName:     fullName,
		passwordHash: hash,
		status:       StatusPending,
		version:      1,
		createdAt:    now,
		updatedAt:    now,
	}
	u.Record(newUserCreated(u, now))
	return u, nil
}

// RehydrateUserParams carries the stored state back into the aggregate.
//
// Two decisions here:
//
//   - A parameter struct rather than fourteen positional arguments: positional
//     arguments of the same type are a latent bug waiting for someone to swap
//     createdAt and updatedAt.
//   - The string fields take the STORAGE representation, not value objects.
//     That keeps unchecked construction inside this package: the repository
//     cannot build a malformed Email, and the domain does not have to export
//     a validation-skipping constructor for every value object it owns.
type RehydrateUserParams struct {
	ID              kernel.ID
	Email           string
	FullName        string
	PasswordHash    string
	Status          UserStatus
	EmailVerifiedAt *time.Time
	LastLoginAt     *time.Time
	FailedLogins    int
	RoleIDs         []kernel.ID
	Version         int
	CreatedAt       time.Time
	UpdatedAt       time.Time
	DeletedAt       *time.Time
}

// RehydrateUser reconstructs a User from persistence.
//
// It deliberately skips the creation rules and records no events. Rows already
// in the database were valid when written; re-validating them on every read
// would make a tightened rule retroactively break existing data, and emitting
// a "created" event on every load would be a disaster. Only a repository calls
// this.
func RehydrateUser(p RehydrateUserParams) *User {
	return &User{
		id: p.ID,
		// Unchecked by design: these rows were valid when written. Re-running
		// today's rules over yesterday's data would mean that tightening a
		// validation rule retroactively breaks every existing record.
		email:           Email{value: p.Email},
		fullName:        FullName{value: p.FullName},
		passwordHash:    PasswordHash{encoded: p.PasswordHash},
		status:          p.Status,
		emailVerifiedAt: p.EmailVerifiedAt,
		lastLoginAt:     p.LastLoginAt,
		failedLogins:    p.FailedLogins,
		roleIDs:         p.RoleIDs,
		version:         p.Version,
		persisted:       true, // it came from the database, so it exists there
		createdAt:       p.CreatedAt,
		updatedAt:       p.UpdatedAt,
		deletedAt:       p.DeletedAt,
	}
}

// ---------------------------------------------------------------- accessors

func (u *User) ID() kernel.ID              { return u.id }
func (u *User) Email() Email               { return u.email }
func (u *User) FullName() FullName         { return u.fullName }
func (u *User) PasswordHash() PasswordHash { return u.passwordHash }
func (u *User) Status() UserStatus         { return u.status }
func (u *User) Version() int               { return u.version }
func (u *User) CreatedAt() time.Time       { return u.createdAt }
func (u *User) UpdatedAt() time.Time       { return u.updatedAt }
func (u *User) FailedLogins() int          { return u.failedLogins }
func (u *User) IsDeleted() bool            { return u.deletedAt != nil }
func (u *User) EmailVerified() bool        { return u.emailVerifiedAt != nil }

func (u *User) EmailVerifiedAt() *time.Time { return copyTime(u.emailVerifiedAt) }
func (u *User) LastLoginAt() *time.Time     { return copyTime(u.lastLoginAt) }
func (u *User) DeletedAt() *time.Time       { return copyTime(u.deletedAt) }

// RoleIDs returns a copy, so a caller cannot append to the aggregate's slice
// and bypass MaxRolesPerUser.
func (u *User) RoleIDs() []kernel.ID {
	out := make([]kernel.ID, len(u.roleIDs))
	copy(out, u.roleIDs)
	return out
}

// IsNew reports whether this aggregate has never been written. The repository
// uses it to choose INSERT over UPDATE without an extra round trip.
func (u *User) IsNew() bool { return !u.persisted }

// MarkPersisted is called by the repository after a successful write so the
// in-memory aggregate matches the row. It is exported only because the
// repository lives in another package; no other caller should touch it.
//
// Calling it is not optional: skipping it leaves the aggregate asserting a
// stale version, so a second Save in the same transaction would fail as a
// version conflict against a row we ourselves just wrote.
func (u *User) MarkPersisted(version int) {
	u.version = version
	u.persisted = true
	u.rolesDirty = false
}

// RolesChanged reports whether the role set differs from what was last
// written.
//
// It exists so the repository can leave the join table alone when nothing
// about roles changed. Rewriting it unconditionally is not merely wasteful:
// the rows are deleted and re-inserted with a fresh granted_at, so "when was
// this privilege granted" silently becomes "when did this user last sign in",
// and the real grant time is gone.
func (u *User) RolesChanged() bool { return u.rolesDirty }

// ----------------------------------------------------------------- behaviour

// ChangeEmail moves the user to a new address and un-verifies it.
//
// Un-verifying is the rule that matters: without it, a user could change to an
// address they do not control and inherit the verified status of the old one,
// which turns email change into an account-takeover primitive.
//
// Uniqueness is NOT checked here. The aggregate cannot see other users; that
// is a job for the UniqueEmailPolicy domain service, called by the handler
// before this method, and backed by a unique index that is the real authority.
func (u *User) ChangeEmail(newEmail Email, now time.Time) error {
	if err := u.mutable("change the email of"); err != nil {
		return err
	}
	if newEmail.IsZero() {
		return ErrInvalidEmail
	}
	if u.email.Equal(newEmail) {
		return nil // idempotent: no change, no event
	}

	old := u.email
	u.email = newEmail
	u.emailVerifiedAt = nil
	u.touch(now)

	u.Record(UserEmailChanged{
		BaseEvent: kernel.NewBaseEvent(EventUserEmailChanged, AggregateTypeUser, u.id, now),
		OldEmail:  old.String(),
		NewEmail:  newEmail.String(),
	})
	return nil
}

// ChangeFullName updates the display name.
func (u *User) ChangeFullName(name FullName, now time.Time) error {
	if err := u.mutable("rename"); err != nil {
		return err
	}
	if name.IsZero() {
		return ErrInvalidFullName
	}
	if u.fullName.Equal(name) {
		return nil
	}

	old := u.fullName
	u.fullName = name
	u.touch(now)

	u.Record(UserNameChanged{
		BaseEvent:   kernel.NewBaseEvent(EventUserNameChanged, AggregateTypeUser, u.id, now),
		OldFullName: old.String(),
		NewFullName: name.String(),
	})
	return nil
}

// SetPasswordHash stores a new password hash.
//
// Changing a password also clears the failed-login counter: the user has just
// proved control of the account, so holding a lockout against them would be
// punishing the victim of whoever caused the failures.
func (u *User) SetPasswordHash(hash PasswordHash, now time.Time) error {
	if err := u.mutable("change the password of"); err != nil {
		return err
	}
	if hash.IsZero() {
		return ErrPasswordHashing
	}

	u.passwordHash = hash
	u.failedLogins = 0
	u.touch(now)

	u.Record(UserPasswordSet{
		BaseEvent: kernel.NewBaseEvent(EventUserPasswordSet, AggregateTypeUser, u.id, now),
	})
	return nil
}

// VerifyEmail marks the address as confirmed and activates a pending user in
// the same step, because "verified but still pending" is a state with no
// meaning and someone would eventually have to handle it.
func (u *User) VerifyEmail(now time.Time) error {
	if err := u.mutable("verify the email of"); err != nil {
		return err
	}
	if u.emailVerifiedAt == nil {
		t := now
		u.emailVerifiedAt = &t
	}
	if u.status == StatusPending {
		return u.Activate(now)
	}
	u.touch(now)
	return nil
}

// Activate moves a pending or suspended user to active.
func (u *User) Activate(now time.Time) error {
	if err := u.mutable("activate"); err != nil {
		return err
	}
	if u.status == StatusActive {
		return nil
	}
	if !u.status.CanTransitionTo(StatusActive) {
		return &StateTransitionError{From: u.status, To: StatusActive, Action: "activate"}
	}

	wasSuspended := u.status == StatusSuspended
	u.status = StatusActive
	u.failedLogins = 0
	u.touch(now)

	if wasSuspended {
		u.Record(UserReinstated{
			BaseEvent: kernel.NewBaseEvent(EventUserReinstated, AggregateTypeUser, u.id, now),
		})
	} else {
		u.Record(UserActivated{
			BaseEvent: kernel.NewBaseEvent(EventUserActivated, AggregateTypeUser, u.id, now),
		})
	}
	return nil
}

// Suspend reversibly blocks sign-in.
func (u *User) Suspend(reason string, now time.Time) error {
	if err := u.mutable("suspend"); err != nil {
		return err
	}
	if u.status == StatusSuspended {
		return nil
	}
	if !u.status.CanTransitionTo(StatusSuspended) {
		return &StateTransitionError{From: u.status, To: StatusSuspended, Action: "suspend"}
	}

	u.status = StatusSuspended
	u.touch(now)
	u.Record(UserSuspended{
		BaseEvent: kernel.NewBaseEvent(EventUserSuspended, AggregateTypeUser, u.id, now),
		Reason:    reason,
	})
	return nil
}

// Deactivate permanently closes the account. Terminal by design: see
// UserStatus.
func (u *User) Deactivate(reason string, now time.Time) error {
	if err := u.mutable("deactivate"); err != nil {
		return err
	}
	if u.status == StatusDeactivated {
		return nil
	}
	if !u.status.CanTransitionTo(StatusDeactivated) {
		return &StateTransitionError{From: u.status, To: StatusDeactivated, Action: "deactivate"}
	}

	u.status = StatusDeactivated
	u.touch(now)
	u.Record(UserDeactivated{
		BaseEvent: kernel.NewBaseEvent(EventUserDeactivated, AggregateTypeUser, u.id, now),
		Reason:    reason,
	})
	return nil
}

// AssignRoles replaces the user's role set.
//
// Replace rather than add: "set the roles to exactly this list" is idempotent
// and matches how an administration UI actually behaves, whereas an additive
// API makes removing a role a separate call that is easy to forget.
func (u *User) AssignRoles(roleIDs []kernel.ID, now time.Time) error {
	if err := u.mutable("change the roles of"); err != nil {
		return err
	}

	seen := make(map[kernel.ID]struct{}, len(roleIDs))
	cleaned := make([]kernel.ID, 0, len(roleIDs))
	for _, id := range roleIDs {
		if kernel.IsNil(id) {
			return ErrRoleNotFound
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		cleaned = append(cleaned, id)
	}
	if len(cleaned) > MaxRolesPerUser {
		return &StateTransitionError{From: u.status, To: u.status, Action: "assign more than the permitted number of roles to"}
	}
	if sameIDs(u.roleIDs, cleaned) {
		return nil
	}

	u.roleIDs = cleaned
	u.rolesDirty = true
	u.touch(now)
	u.Record(UserRolesChanged{
		BaseEvent: kernel.NewBaseEvent(EventUserRolesChanged, AggregateTypeUser, u.id, now),
		RoleIDs:   idsToStrings(cleaned),
	})
	return nil
}

// EnsureCanAuthenticate is the single gate every sign-in path must pass.
//
// Centralising it here rather than in the login handler means a second entry
// point — SSO, an API key exchange, an impersonation feature — cannot forget
// one of the conditions.
func (u *User) EnsureCanAuthenticate() error {
	if u.IsDeleted() {
		return ErrNotAuthenticatable
	}
	if !u.status.CanAuthenticate() {
		return ErrNotAuthenticatable
	}
	return nil
}

// RecordSuccessfulLogin is called after credentials verify.
func (u *User) RecordSuccessfulLogin(now time.Time) error {
	if err := u.EnsureCanAuthenticate(); err != nil {
		return err
	}
	t := now
	u.lastLoginAt = &t
	u.failedLogins = 0
	u.touch(now)
	return nil
}

// RecordFailedLogin increments the counter and suspends the account once the
// threshold is crossed.
//
// Returning (suspended bool) rather than an error: a failed login is an
// expected outcome, not an exceptional one, and the caller needs to know
// whether to tell the user their account is now locked.
func (u *User) RecordFailedLogin(threshold int, now time.Time) (suspended bool) {
	u.failedLogins++
	u.touch(now)

	if threshold > 0 && u.failedLogins >= threshold && u.status == StatusActive {
		// Suspend cannot fail from active, but ignore the error explicitly
		// rather than silently: a future lifecycle change should break loudly.
		if err := u.Suspend("exceeded failed login threshold", now); err == nil {
			return true
		}
	}
	return false
}

// SoftDelete marks the user as deleted while retaining the row.
//
// The row stays because other tables reference it (audit logs, orders) and
// because "who did this" must remain answerable. Uniqueness of the email is
// released by the partial unique index `WHERE deleted_at IS NULL`, so the
// address can be registered again.
func (u *User) SoftDelete(now time.Time) error {
	if u.IsDeleted() {
		return nil
	}
	t := now
	u.deletedAt = &t
	// Deactivate first where the lifecycle allows, so a deleted user is never
	// left in a status that claims they could sign in.
	if u.status.CanTransitionTo(StatusDeactivated) {
		u.status = StatusDeactivated
	}
	u.touch(now)

	u.Record(UserDeleted{
		BaseEvent: kernel.NewBaseEvent(EventUserDeleted, AggregateTypeUser, u.id, now),
		Email:     u.email.String(),
	})
	return nil
}

// ------------------------------------------------------------------ internals

// mutable guards every state-changing method with the one precondition they
// all share: a deleted user is immutable.
func (u *User) mutable(action string) error {
	if u.IsDeleted() {
		return &StateTransitionError{From: u.status, To: u.status, Action: action + " a deleted user"}
	}
	return nil
}

func (u *User) touch(now time.Time) { u.updatedAt = now }

func copyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

func sameIDs(a, b []kernel.ID) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[kernel.ID]struct{}, len(a))
	for _, id := range a {
		set[id] = struct{}{}
	}
	for _, id := range b {
		if _, ok := set[id]; !ok {
			return false
		}
	}
	return true
}
