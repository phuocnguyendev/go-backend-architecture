package domain_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

func TestNewPermission_ParsesResourceAction(t *testing.T) {
	t.Parallel()

	p, err := domain.NewPermission("  User:Create ")
	require.NoError(t, err)
	assert.Equal(t, "user:create", p.String())
	assert.Equal(t, "user", p.Resource())
	assert.Equal(t, "create", p.Action())

	for _, bad := range []string{"", "user", ":create", "user:", "user:read:all", "user create", "user:<script>"} {
		_, err := domain.NewPermission(bad)
		assert.ErrorIsf(t, err, domain.ErrInvalidPermission, "input %q", bad)
	}
}

func TestPermission_Grants(t *testing.T) {
	t.Parallel()

	tests := []struct {
		held, want string
		grants     bool
	}{
		{"user:read", "user:read", true},
		{"user:read", "user:write", false},
		{"user:*", "user:read", true},
		{"user:*", "role:read", false},
		{"*:*", "anything:here", true},
		// A wildcard in the REQUIREMENT must never match a narrower grant.
		// Otherwise a route accidentally declared as "user:*" would be
		// satisfied by a user holding only "user:read".
		{"user:read", "user:*", false},
	}

	for _, tc := range tests {
		held := domain.MustPermission(tc.held)
		want := domain.MustPermission(tc.want)
		assert.Equalf(t, tc.grants, held.Grants(want), "%s grants %s", tc.held, tc.want)
	}
}

func TestRole_PermissionsAreCopiedOut(t *testing.T) {
	t.Parallel()

	r, err := domain.NewRole(kernel.NewID(), "Editor", "can edit content",
		[]domain.Permission{
			domain.MustPermission("user:read"),
			domain.MustPermission("user:read"), // duplicate
			domain.MustPermission("user:write"),
		}, t0)
	require.NoError(t, err)

	assert.Equal(t, "editor", r.Name(), "role names are normalised to lowercase")
	require.Len(t, r.Permissions(), 2, "duplicates are collapsed")

	stolen := r.Permissions()
	stolen[0] = domain.MustPermission("billing:refund")
	assert.False(t, r.Grants(domain.MustPermission("billing:refund")),
		"mutating the returned slice must not change the role")
}

func TestRole_SystemRolesAreImmutable(t *testing.T) {
	t.Parallel()

	admin := domain.RehydrateRole(kernel.NewID(), "admin", "built-in administrator",
		[]string{"*:*"}, true, t0, t0)

	// Without this guard, an administrator can strip permissions from the
	// admin role and permanently lock the organisation out of its own account.
	err := admin.SetPermissions([]domain.Permission{domain.MustPermission("user:read")}, t1)
	require.ErrorIs(t, err, domain.ErrInvalidStateTransition)
	assert.True(t, admin.Grants(domain.MustPermission("anything:at-all")))
}

func TestRole_NonSystemRolePermissionsCanChange(t *testing.T) {
	t.Parallel()

	r, err := domain.NewRole(kernel.NewID(), "support", "", nil, t0)
	require.NoError(t, err)

	require.NoError(t, r.SetPermissions([]domain.Permission{
		domain.MustPermission("user:read"),
	}, t1))

	assert.True(t, r.Grants(domain.MustPermission("user:read")))
	assert.False(t, r.Grants(domain.MustPermission("user:delete")))
	assert.Equal(t, t1, r.UpdatedAt())
}
