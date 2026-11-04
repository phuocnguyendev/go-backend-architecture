// Package command holds the write-side use cases.
//
// A command handler's job is orchestration, and only orchestration:
//
//	parse input into value objects  -> validation errors surface here
//	open a transaction              -> the boundary is owned by this layer
//	load the aggregate              -> through the repository port
//	invoke a behaviour method       -> the domain enforces its invariants
//	persist and append events       -> same transaction, no dual write
//
// Business rules do not live here. If a handler contains an `if` that encodes
// a policy ("a suspended user may not..."), that rule belongs on the aggregate
// where it cannot be bypassed by a second caller.
package command

import (
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// toDetailDTO projects a freshly written aggregate into the response model.
//
// Building the DTO from the aggregate we already hold avoids a read-after-write
// round trip. It is also the one place a command legitimately produces a read
// model: the caller of a POST wants the resource it just created, and making
// them issue a second GET to see it is a worse API.
func toDetailDTO(u *domain.User, roleNames []string) dto.UserDetail {
	if roleNames == nil {
		roleNames = []string{}
	}
	return dto.UserDetail{
		ID:              u.ID(),
		Email:           u.Email().String(),
		FullName:        u.FullName().String(),
		Status:          u.Status().String(),
		EmailVerified:   u.EmailVerified(),
		EmailVerifiedAt: u.EmailVerifiedAt(),
		LastLoginAt:     u.LastLoginAt(),
		Roles:           roleNames,
		CreatedAt:       u.CreatedAt(),
		UpdatedAt:       u.UpdatedAt(),
	}
}

// resolveRoles loads every requested role and fails if any is missing.
//
// All-or-nothing on purpose: partially applying a role assignment would leave
// the caller believing a permission was granted when it was not, which is a
// security bug rather than a convenience problem. One query rather than N,
// because this runs inside the transaction.
func resolveRoles(roles []*domain.Role, requested []kernel.ID) ([]string, error) {
	if len(requested) == 0 {
		return []string{}, nil
	}
	if len(roles) != len(requested) {
		return nil, domain.ErrRoleNotFound
	}
	names := make([]string, 0, len(roles))
	for _, r := range roles {
		names = append(names, r.Name())
	}
	return names, nil
}
