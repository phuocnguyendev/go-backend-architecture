package persistence

import (
	"time"

	"github.com/google/uuid"
)

// The GORM row structs.
//
// These are NOT the domain model, and keeping them separate is the single most
// load-bearing decision in this architecture. The cost is one mapper per
// aggregate; what it buys:
//
//   - The domain has no `gorm` tags, so a schema change cannot force a change
//     to a business rule, and the aggregate can keep its fields private.
//   - Nullable columns stay as pointers HERE, instead of pushing *string and
//     *time.Time through the business logic.
//   - The aggregate can model things the table does not, and vice versa:
//     roles live in a join table, status is an enum-like value object.
//
// They are unexported, so the separation is enforced by the compiler rather
// than by convention: no package outside this one can even name these types,
// let alone pass a half-populated row into a use case.

// userRow mirrors the users table exactly.
//
// Note the two autoCreateTime/autoUpdateTime:false tags. By default GORM
// overwrites any field named CreatedAt or UpdatedAt on every write. That would
// silently discard the timestamp the domain set, turning updated_at into "when
// a row was touched" rather than "when the business state changed" — and the
// difference matters the first time someone audits a record.
type userRow struct {
	ID              uuid.UUID  `gorm:"column:id;type:uuid;primaryKey"`
	Email           string     `gorm:"column:email"`
	EmailVerifiedAt *time.Time `gorm:"column:email_verified_at"`
	PasswordHash    string     `gorm:"column:password_hash"`
	FullName        string     `gorm:"column:full_name"`
	Status          string     `gorm:"column:status"`
	FailedLogins    int        `gorm:"column:failed_logins"`
	LastLoginAt     *time.Time `gorm:"column:last_login_at"`
	Version         int        `gorm:"column:version"`
	CreatedAt       time.Time  `gorm:"column:created_at;autoCreateTime:false"`
	UpdatedAt       time.Time  `gorm:"column:updated_at;autoUpdateTime:false"`

	// Deliberately *time.Time and not gorm.DeletedAt.
	//
	// gorm.DeletedAt makes every query silently append `deleted_at IS NULL`.
	// Convenient until the day you need to read a deleted row and cannot work
	// out why the query returns nothing, or until a raw SQL path forgets the
	// filter GORM was adding invisibly everywhere else. Here the filter is
	// written out in each query, where a reviewer can see it.
	DeletedAt *time.Time `gorm:"column:deleted_at"`
}

func (userRow) TableName() string { return "users" }

type userRoleRow struct {
	UserID    uuid.UUID  `gorm:"column:user_id;type:uuid;primaryKey"`
	RoleID    uuid.UUID  `gorm:"column:role_id;type:uuid;primaryKey"`
	GrantedAt time.Time  `gorm:"column:granted_at;autoCreateTime:false"`
	GrantedBy *uuid.UUID `gorm:"column:granted_by;type:uuid"`
}

func (userRoleRow) TableName() string { return "user_roles" }

type roleRow struct {
	ID          uuid.UUID `gorm:"column:id;type:uuid;primaryKey"`
	Name        string    `gorm:"column:name"`
	Description string    `gorm:"column:description"`
	IsSystem    bool      `gorm:"column:is_system"`
	CreatedAt   time.Time `gorm:"column:created_at;autoCreateTime:false"`
	UpdatedAt   time.Time `gorm:"column:updated_at;autoUpdateTime:false"`
}

func (roleRow) TableName() string { return "roles" }

type permissionRow struct {
	ID          uuid.UUID `gorm:"column:id;type:uuid;primaryKey"`
	Code        string    `gorm:"column:code"`
	Description string    `gorm:"column:description"`
	CreatedAt   time.Time `gorm:"column:created_at;autoCreateTime:false"`
}

func (permissionRow) TableName() string { return "permissions" }

type rolePermissionRow struct {
	RoleID       uuid.UUID `gorm:"column:role_id;type:uuid;primaryKey"`
	PermissionID uuid.UUID `gorm:"column:permission_id;type:uuid;primaryKey"`
	GrantedAt    time.Time `gorm:"column:granted_at;autoCreateTime:false"`
}

func (rolePermissionRow) TableName() string { return "role_permissions" }

// refreshTokenRow mirrors the refresh_tokens table.
//
// TokenHash is []byte against a BYTEA column; the table's
// CHECK (octet_length(token_hash) = 32) is what stops a short or empty value
// ever being written, including by a future caller that bypasses the domain.
//
// IPAddress is a *string against an INET column. Writes go through raw SQL
// with an explicit ?::inet cast rather than a struct insert, because an
// untyped parameter against INET is exactly the sort of thing that works in
// one driver version and fails in the next.
type refreshTokenRow struct {
	ID         uuid.UUID  `gorm:"column:id;type:uuid;primaryKey"`
	UserID     uuid.UUID  `gorm:"column:user_id;type:uuid"`
	FamilyID   uuid.UUID  `gorm:"column:family_id;type:uuid"`
	TokenHash  []byte     `gorm:"column:token_hash"`
	ExpiresAt  time.Time  `gorm:"column:expires_at"`
	RevokedAt  *time.Time `gorm:"column:revoked_at"`
	ReplacedBy *uuid.UUID `gorm:"column:replaced_by;type:uuid"`
	UserAgent  *string    `gorm:"column:user_agent"`
	IPAddress  *string    `gorm:"column:ip_address"`
	CreatedAt  time.Time  `gorm:"column:created_at;autoCreateTime:false"`
}

func (refreshTokenRow) TableName() string { return "refresh_tokens" }
