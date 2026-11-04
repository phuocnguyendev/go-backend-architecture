// Package persistence implements the identity module's repository and read
// store ports against PostgreSQL.
//
// Two distinct styles live here on purpose, and the split is the CQRS Lite
// seam made concrete:
//
//	user_repository.go   GORM. Writes whole aggregates. GORM is good at this:
//	                     a single row plus its join table, with the struct
//	                     describing the columns.
//	user_read_store.go   Hand-written SQL. Reads projections. GORM's query
//	                     builder is bad at this: it hides the cost of joins,
//	                     makes the generated SQL hard to predict, and invites
//	                     N+1 patterns that only show up under production load.
package persistence

import (
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// toModel projects an aggregate onto its row.
//
// Every value object is unwrapped to its storage form here, and nowhere else.
func toModel(u *domain.User) userRow {
	return userRow{
		ID:              u.ID(),
		Email:           u.Email().String(),
		EmailVerifiedAt: u.EmailVerifiedAt(),
		PasswordHash:    u.PasswordHash().String(),
		FullName:        u.FullName().String(),
		Status:          u.Status().String(),
		FailedLogins:    u.FailedLogins(),
		LastLoginAt:     u.LastLoginAt(),
		Version:         u.Version(),
		CreatedAt:       u.CreatedAt(),
		UpdatedAt:       u.UpdatedAt(),
		DeletedAt:       u.DeletedAt(),
	}
}

// toDomain reconstructs the aggregate from a row and its role assignments.
//
// It calls RehydrateUser, which deliberately skips the creation rules and
// records no events: rows in the database were valid when written, and loading
// one is not a business event.
func toDomain(m userRow, roleIDs []kernel.ID) *domain.User {
	return domain.RehydrateUser(domain.RehydrateUserParams{
		ID:              m.ID,
		Email:           m.Email,
		FullName:        m.FullName,
		PasswordHash:    m.PasswordHash,
		Status:          domain.UserStatus(m.Status),
		EmailVerifiedAt: m.EmailVerifiedAt,
		LastLoginAt:     m.LastLoginAt,
		FailedLogins:    m.FailedLogins,
		RoleIDs:         roleIDs,
		Version:         m.Version,
		CreatedAt:       m.CreatedAt,
		UpdatedAt:       m.UpdatedAt,
		DeletedAt:       m.DeletedAt,
	})
}

// roleToDomain reconstructs a Role from its row plus the permission codes
// resolved from role_permissions.
func roleToDomain(m roleRow, permissionCodes []string) *domain.Role {
	return domain.RehydrateRole(
		m.ID, m.Name, m.Description, permissionCodes,
		m.IsSystem, m.CreatedAt, m.UpdatedAt,
	)
}

// toUserRoleRows builds the join-table rows for a user's current assignments.
func toUserRoleRows(u *domain.User, now time.Time) []userRoleRow {
	ids := u.RoleIDs()
	rows := make([]userRoleRow, 0, len(ids))
	for _, id := range ids {
		rows = append(rows, userRoleRow{
			UserID:    u.ID(),
			RoleID:    id,
			GrantedAt: now,
		})
	}
	return rows
}
