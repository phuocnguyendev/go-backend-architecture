package domain

// UserStatus is the user lifecycle.
//
// Modelling this as a value object with explicit transitions, rather than a
// bare string column that any code can set, is what stops the classic bug
// where a deactivated user is quietly reactivated by a bulk update. The only
// way to change status is through an aggregate method, and the only way a
// method succeeds is if the transition is in the table below.
type UserStatus string

const (
	// StatusPending is a registered user who has not verified their email.
	// They exist, but they cannot sign in.
	StatusPending UserStatus = "pending"

	// StatusActive is the only status that may authenticate.
	StatusActive UserStatus = "active"

	// StatusSuspended is a reversible block — failed-login lockout, an abuse
	// investigation, non-payment. Data is retained and sign-in is refused.
	StatusSuspended UserStatus = "suspended"

	// StatusDeactivated is terminal. The account is closed; the row is kept
	// for audit and referential integrity, but there is no path back. A
	// returning person gets a new user.
	StatusDeactivated UserStatus = "deactivated"
)

// AllStatuses is the source of truth for the SQL CHECK constraint and for API
// documentation. Keep migrations in step with it.
func AllStatuses() []UserStatus {
	return []UserStatus{StatusPending, StatusActive, StatusSuspended, StatusDeactivated}
}

func (s UserStatus) String() string { return string(s) }

func (s UserStatus) IsValid() bool {
	switch s {
	case StatusPending, StatusActive, StatusSuspended, StatusDeactivated:
		return true
	default:
		return false
	}
}

// transitions is the complete lifecycle, in one readable place.
//
// Note the deliberate omissions:
//   - deactivated has no outgoing edges: it is terminal by business decision.
//   - pending cannot go to suspended: there is nothing to suspend yet.
var transitions = map[UserStatus][]UserStatus{
	StatusPending:     {StatusActive, StatusDeactivated},
	StatusActive:      {StatusSuspended, StatusDeactivated},
	StatusSuspended:   {StatusActive, StatusDeactivated},
	StatusDeactivated: {},
}

// CanTransitionTo reports whether the lifecycle permits the move.
func (s UserStatus) CanTransitionTo(target UserStatus) bool {
	for _, allowed := range transitions[s] {
		if allowed == target {
			return true
		}
	}
	return false
}

// CanAuthenticate is the single authority on whether a status may sign in.
// Every login path asks this; none of them re-implements it.
func (s UserStatus) CanAuthenticate() bool { return s == StatusActive }

// IsTerminal reports whether no further transition is possible.
func (s UserStatus) IsTerminal() bool { return len(transitions[s]) == 0 }
