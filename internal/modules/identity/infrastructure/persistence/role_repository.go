package persistence

import (
	"context"
	"fmt"

	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

type RoleRepository struct {
	db *gorm.DB
}

var _ domain.RoleRepository = (*RoleRepository)(nil)

func NewRoleRepository(db *gorm.DB) *RoleRepository {
	return &RoleRepository{db: db}
}

func (r *RoleRepository) conn(ctx context.Context) *gorm.DB {
	return database.FromContext(ctx, r.db)
}

func (r *RoleRepository) FindByID(ctx context.Context, id kernel.ID) (*domain.Role, error) {
	var m roleRow
	if err := r.conn(ctx).Where("id = ?", id).Take(&m).Error; err != nil {
		if database.IsNotFound(err) {
			return nil, domain.ErrRoleNotFound
		}
		return nil, fmt.Errorf("find role: %w", err)
	}

	codes, err := r.permissionCodes(ctx, []kernel.ID{id})
	if err != nil {
		return nil, err
	}
	return roleToDomain(m, codes[id]), nil
}

// FindByIDs resolves a set of roles in a bounded number of queries.
//
// Two queries total, never 1+N: one for the roles and one for all their
// permissions. The N+1 pattern — loop over roles, query permissions for each —
// is invisible at three roles in development and is the reason an endpoint
// takes two seconds in production.
func (r *RoleRepository) FindByIDs(ctx context.Context, ids []kernel.ID) ([]*domain.Role, error) {
	if len(ids) == 0 {
		return nil, nil
	}

	var rows []roleRow
	if err := r.conn(ctx).Where("id IN ?", ids).Order("name").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("find roles: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}

	found := make([]kernel.ID, 0, len(rows))
	for _, m := range rows {
		found = append(found, m.ID)
	}
	codes, err := r.permissionCodes(ctx, found)
	if err != nil {
		return nil, err
	}

	out := make([]*domain.Role, 0, len(rows))
	for _, m := range rows {
		out = append(out, roleToDomain(m, codes[m.ID]))
	}
	// The caller compares len(out) against len(ids): a short result means at
	// least one requested role does not exist, and role assignment is
	// all-or-nothing.
	return out, nil
}

func (r *RoleRepository) FindByName(ctx context.Context, name string) (*domain.Role, error) {
	var m roleRow
	if err := r.conn(ctx).Where("name = ?", name).Take(&m).Error; err != nil {
		if database.IsNotFound(err) {
			return nil, domain.ErrRoleNotFound
		}
		return nil, fmt.Errorf("find role by name: %w", err)
	}
	codes, err := r.permissionCodes(ctx, []kernel.ID{m.ID})
	if err != nil {
		return nil, err
	}
	return roleToDomain(m, codes[m.ID]), nil
}

// PermissionsForUser resolves the effective permission set across every role a
// user holds.
//
// Raw SQL rather than the query builder: this is a three-table join with a
// DISTINCT, and written out it is obvious which indexes serve it
// (user_roles PK, then role_permissions PK, then the permissions PK). The same
// join expressed through a builder is harder to read and easier to make
// accidentally quadratic.
func (r *RoleRepository) PermissionsForUser(ctx context.Context, userID kernel.ID) ([]domain.Permission, error) {
	const q = `
		SELECT DISTINCT p.code
		FROM user_roles ur
		JOIN role_permissions rp ON rp.role_id = ur.role_id
		JOIN permissions p       ON p.id = rp.permission_id
		WHERE ur.user_id = ?
		ORDER BY p.code`

	var codes []string
	if err := r.conn(ctx).Raw(q, userID).Scan(&codes).Error; err != nil {
		return nil, fmt.Errorf("load user permissions: %w", err)
	}

	out := make([]domain.Permission, 0, len(codes))
	for _, c := range codes {
		p, err := domain.NewPermission(c)
		if err != nil {
			// A stored permission that no longer parses is a data problem, not
			// a request problem. Skipping it silently would hand the user
			// fewer rights than intended, which is the safe direction to fail,
			// but it must not be invisible — hence the wrapped error.
			return nil, fmt.Errorf("stored permission %q is invalid: %w", c, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// permissionCodes loads the permission codes for several roles at once,
// returned keyed by role id.
func (r *RoleRepository) permissionCodes(ctx context.Context, roleIDs []kernel.ID) (map[kernel.ID][]string, error) {
	out := make(map[kernel.ID][]string, len(roleIDs))
	if len(roleIDs) == 0 {
		return out, nil
	}

	const q = `
		SELECT rp.role_id, p.code
		FROM role_permissions rp
		JOIN permissions p ON p.id = rp.permission_id
		WHERE rp.role_id IN ?
		ORDER BY rp.role_id, p.code`

	var rows []struct {
		RoleID kernel.ID `gorm:"column:role_id"`
		Code   string    `gorm:"column:code"`
	}
	if err := r.conn(ctx).Raw(q, roleIDs).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("load role permissions: %w", err)
	}

	for _, row := range rows {
		out[row.RoleID] = append(out[row.RoleID], row.Code)
	}
	return out, nil
}
