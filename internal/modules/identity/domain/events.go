package domain

import (
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// Event names are the public contract with consumers. They are versioned by
// name ("...v2") if their payload ever changes incompatibly, never edited in
// place: a consumer deployed last month is still reading the old shape.
const (
	AggregateTypeUser = "user"

	EventUserCreated      = "identity.user.created"
	EventUserEmailChanged = "identity.user.email_changed"
	EventUserNameChanged  = "identity.user.name_changed"
	EventUserPasswordSet  = "identity.user.password_set"
	EventUserActivated    = "identity.user.activated"
	EventUserSuspended    = "identity.user.suspended"
	EventUserReinstated   = "identity.user.reinstated"
	EventUserDeactivated  = "identity.user.deactivated"
	EventUserRolesChanged = "identity.user.roles_changed"
	EventUserDeleted      = "identity.user.deleted"
)

// Events carry the data a consumer needs and nothing more.
//
// Two rules that matter in production:
//
//  1. Never put a password hash, a token or any other secret in an event. The
//     payload lands in a durable outbox table and then in a broker, both of
//     which have different access control from the users table.
//  2. Never embed the aggregate. Events are serialised and replayed; a
//     pointer to a live object is meaningless by the time a consumer reads it.

type UserCreated struct {
	kernel.BaseEvent
	Email    string   `json:"email"`
	FullName string   `json:"full_name"`
	Status   string   `json:"status"`
	RoleIDs  []string `json:"role_ids,omitempty"`
}

func newUserCreated(u *User, at time.Time) UserCreated {
	return UserCreated{
		BaseEvent: kernel.NewBaseEvent(EventUserCreated, AggregateTypeUser, u.id, at),
		Email:     u.email.String(),
		FullName:  u.fullName.String(),
		Status:    u.status.String(),
		RoleIDs:   idsToStrings(u.roleIDs),
	}
}

// UserEmailChanged carries both addresses: a consumer updating a mailing list
// needs the old one to remove it, and asking the consumer to have kept its own
// copy is how data drifts apart.
type UserEmailChanged struct {
	kernel.BaseEvent
	OldEmail string `json:"old_email"`
	NewEmail string `json:"new_email"`
}

type UserNameChanged struct {
	kernel.BaseEvent
	OldFullName string `json:"old_full_name"`
	NewFullName string `json:"new_full_name"`
}

// UserPasswordSet deliberately carries no hash and no password — only the fact
// and the time, which is what a "your password was changed" notification and a
// security audit need.
type UserPasswordSet struct {
	kernel.BaseEvent
}

type UserActivated struct {
	kernel.BaseEvent
}

type UserSuspended struct {
	kernel.BaseEvent
	Reason string `json:"reason"`
}

type UserReinstated struct {
	kernel.BaseEvent
}

type UserDeactivated struct {
	kernel.BaseEvent
	Reason string `json:"reason"`
}

type UserRolesChanged struct {
	kernel.BaseEvent
	RoleIDs []string `json:"role_ids"`
}

// UserDeleted is emitted on soft delete. Downstream systems that must honour
// an erasure request (GDPR Article 17) subscribe to this and purge their own
// copies; the row here is retained for referential integrity and audit.
type UserDeleted struct {
	kernel.BaseEvent
	Email string `json:"email"`
}

func idsToStrings(ids []kernel.ID) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}
