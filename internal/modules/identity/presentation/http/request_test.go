package http

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// TestRoleIDLimitMatchesTheDomain pins the one number this package duplicates.
//
// The binding tag `max=20` is a cheap filter that rejects an absurd payload
// before it reaches a database connection; domain.MaxRolesPerUser is the
// authority. Duplicating it is accepted, drifting from it is not — a tag that
// allowed more than the domain would turn a clean 422 into a confusing 500
// three layers down, and one that allowed fewer would silently cap a limit
// someone deliberately raised.
func TestRoleIDLimitMatchesTheDomain(t *testing.T) {
	assert.Equal(t, domain.MaxRolesPerUser, maxRoleIDs)
}

func TestParseIDs_EmptyInputIsAnEmptySlice(t *testing.T) {
	ids, err := parseIDs(nil, "role_ids")
	require.NoError(t, err)

	// Not nil: an explicitly empty array means "remove every role", and the
	// caller distinguishes "absent" from "empty" by the pointer, never by
	// nil-ness of the slice.
	assert.NotNil(t, ids)
	assert.Empty(t, ids)
}

func TestParseIDs_NamesTheOffendingIndex(t *testing.T) {
	good := kernel.NewID().String()

	_, err := parseIDs([]string{good, "not-a-uuid"}, "role_ids")
	require.Error(t, err)

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	require.Len(t, appErr.Details, 1)

	// "role_ids[1]" rather than "role_ids": with twenty ids in the body, a
	// field name without the index means the client has to bisect its own
	// payload to find the bad one.
	assert.Equal(t, "role_ids[1]", appErr.Details[0].Field)
	assert.Equal(t, "uuid", appErr.Details[0].Rule)
}

func TestUpdateRequest_DistinguishesAbsentFromEmpty(t *testing.T) {
	id := kernel.NewID()

	absent := UpdateUserRequest{}
	cmd, err := absent.toCommand(id)
	require.NoError(t, err)
	assert.Nil(t, cmd.RoleIDs, "an omitted field must stay omitted")
	assert.False(t, cmd.HasChanges())

	empty := UpdateUserRequest{RoleIDs: &[]string{}}
	cmd, err = empty.toCommand(id)
	require.NoError(t, err)
	// `"role_ids": []` is a request to remove every role. Collapsing it to
	// nil here would turn that into "leave roles alone" — the exact bug the
	// pointer exists to prevent.
	require.NotNil(t, cmd.RoleIDs)
	assert.Empty(t, *cmd.RoleIDs)
	assert.True(t, cmd.HasChanges())
}

func TestCreateRequest_ConvertsToACommand(t *testing.T) {
	roleID := kernel.NewID()

	req := CreateUserRequest{
		Email:    "An.Nguyen@Example.com",
		FullName: "An Nguyen",
		Password: "CorrectHorse7Battery",
		RoleIDs:  []string{roleID.String()},
	}

	cmd, err := req.toCommand()
	require.NoError(t, err)

	// The transport layer passes the input through verbatim. Normalising it
	// here would mean the value objects were no longer the single place that
	// decides what a valid email looks like.
	assert.Equal(t, "An.Nguyen@Example.com", cmd.Email)
	assert.Equal(t, []kernel.ID{roleID}, cmd.RoleIDs)
}

func TestUserSorts_MirrorsTheApplicationAllowlist(t *testing.T) {
	// The HTTP layer converts the application's plain map into its own type
	// so that application/query does not import platform/httpx. The
	// conversion must not lose or invent a key: an invented one would be a
	// column name reaching ORDER BY from a source the allowlist never
	// approved.
	require.Len(t, userSorts, 1)
	assert.Equal(t, "u.created_at", userSorts["created_at"])
}
