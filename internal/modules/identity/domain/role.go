package domain

import (
	"strings"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// Permission is a value object of the form "<resource>:<action>", for example
// "user:create" or "user:read".
//
// A flat, string-typed permission beats a hierarchy of permission entities
// here: it is cheap to embed in a JWT claim, trivial to check with a set
// lookup, and readable in a log line. Resist the urge to model it as a tree
// until there is a concrete requirement that a flat list cannot express.
type Permission struct {
	value string
}

func NewPermission(raw string) (Permission, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	resource, action, found := strings.Cut(v, ":")
	if !found || resource == "" || action == "" || strings.Contains(action, ":") {
		return Permission{}, ErrInvalidPermission
	}
	for _, r := range v {
		// Restricting the character set is a security control, not tidiness:
		// permissions are compared as strings and appear in JWT claims, so
		// anything that could be interpreted elsewhere (quotes, angle
		// brackets, whitespace) is refused at construction.
		isAllowed := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			r == ':' || r == '_' || r == '-' || r == '.' || r == '*'
		if !isAllowed {
			return Permission{}, ErrInvalidPermission
		}
	}
	return Permission{value: v}, nil
}

func MustPermission(raw string) Permission {
	p, err := NewPermission(raw)
	if err != nil {
		panic("domain.MustPermission: " + raw + ": " + err.Error())
	}
	return p
}

func (p Permission) String() string          { return p.value }
func (p Permission) IsZero() bool            { return p.value == "" }
func (p Permission) Equal(o Permission) bool { return p.value == o.value }
func (p Permission) Resource() string        { r, _, _ := strings.Cut(p.value, ":"); return r }
func (p Permission) Action() string          { _, a, _ := strings.Cut(p.value, ":"); return a }

// Grants reports whether holding p satisfies a requirement for want.
//
// Wildcards are supported in the held permission only ("user:*" grants
// "user:read"), never in the requirement — a route must always state exactly
// what it needs, otherwise an accidental "*" in a route definition would open
// everything.
func (p Permission) Grants(want Permission) bool {
	if p.value == want.value {
		return true
	}
	if p.value == "*:*" {
		return true
	}
	if p.Resource() == want.Resource() && p.Action() == "*" {
		return true
	}
	return false
}

// Role is an Entity, not a value object: two roles with the same name are the
// same role, its permission set changes over time, and it has its own
// identity and lifecycle.
//
// Role is also a small aggregate root of its own. It is NOT part of the User
// aggregate: a role is edited by administrators independently of any user, and
// putting it inside User would mean loading and locking a user to rename a
// role.
type Role struct {
	kernel.EventRecorder

	id          kernel.ID
	name        string
	description string
	permissions []Permission
	isSystem    bool
	createdAt   time.Time
	updatedAt   time.Time
}

// NewRole creates a role. Names are lowercased and must be unique, which the
// database enforces with a unique index.
func NewRole(id kernel.ID, name, description string, perms []Permission, now time.Time) (*Role, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || len(n) > 64 {
		return nil, ErrRoleNotFound
	}
	return &Role{
		id:          id,
		name:        n,
		description: strings.TrimSpace(description),
		permissions: dedupePermissions(perms),
		createdAt:   now,
		updatedAt:   now,
	}, nil
}

// RehydrateRole reconstructs a role from storage without re-running creation
// rules. Only a repository calls it, and it takes permission CODES rather than
// Permission values so that unchecked construction stays inside this package.
func RehydrateRole(
	id kernel.ID, name, description string, permissionCodes []string,
	isSystem bool, createdAt, updatedAt time.Time,
) *Role {
	perms := make([]Permission, 0, len(permissionCodes))
	for _, code := range permissionCodes {
		if code == "" {
			continue
		}
		perms = append(perms, Permission{value: code})
	}
	return &Role{
		id: id, name: name, description: description,
		permissions: perms, isSystem: isSystem,
		createdAt: createdAt, updatedAt: updatedAt,
	}
}

func (r *Role) ID() kernel.ID        { return r.id }
func (r *Role) Name() string         { return r.name }
func (r *Role) Description() string  { return r.description }
func (r *Role) IsSystem() bool       { return r.isSystem }
func (r *Role) CreatedAt() time.Time { return r.createdAt }
func (r *Role) UpdatedAt() time.Time { return r.updatedAt }

// Permissions returns a copy. Returning the slice itself would let a caller
// append to the aggregate's internal state from outside, bypassing every rule
// the aggregate enforces.
func (r *Role) Permissions() []Permission {
	out := make([]Permission, len(r.permissions))
	copy(out, r.permissions)
	return out
}

// Grants reports whether this role satisfies the required permission.
func (r *Role) Grants(want Permission) bool {
	for _, p := range r.permissions {
		if p.Grants(want) {
			return true
		}
	}
	return false
}

// SetPermissions replaces the permission set. System roles are immutable:
// allowing an admin to strip permissions from the "admin" role is how a tenant
// locks itself out of its own account permanently.
func (r *Role) SetPermissions(perms []Permission, now time.Time) error {
	if r.isSystem {
		return &StateTransitionError{Action: "modify a system role"}
	}
	r.permissions = dedupePermissions(perms)
	r.updatedAt = now
	return nil
}

func dedupePermissions(in []Permission) []Permission {
	seen := make(map[string]struct{}, len(in))
	out := make([]Permission, 0, len(in))
	for _, p := range in {
		if p.IsZero() {
			continue
		}
		if _, dup := seen[p.value]; dup {
			continue
		}
		seen[p.value] = struct{}{}
		out = append(out, p)
	}
	return out
}
