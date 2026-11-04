package api_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
	"github.com/phuocnguyendev/go-backend-architecture/test/containers"
)

func createBody(email string) map[string]any {
	return map[string]any{
		"email":     email,
		"full_name": "New Person",
		"password":  testPassword,
	}
}

// ------------------------------------------------------- authentication gate

func TestAPI_ProtectedRoutesRequireTheirToken(t *testing.T) {
	a := setup(t)
	id := a.seedUser("an.nguyen@example.com", "An Nguyen")

	// The single most valuable assertion in this file. A route registered
	// without its auth middleware is invisible to every unit test — the
	// handler still works, the fakes still cooperate, and the endpoint is
	// simply open. Here it shows up as a 401 that never arrives.
	cases := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/users"},
		{http.MethodGet, "/api/v1/users"},
		{http.MethodGet, "/api/v1/users/search?q=nguyen"},
		{http.MethodGet, "/api/v1/users/me"},
		{http.MethodGet, "/api/v1/users/" + id.String()},
		{http.MethodPatch, "/api/v1/users/" + id.String()},
		{http.MethodDelete, "/api/v1/users/" + id.String()},
	}

	for _, c := range cases {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			a.do(c.method, c.path, "", nil).
				requireError(http.StatusUnauthorized, apperr.CodeUnauthenticated)
		})
	}
}

func TestAPI_GarbageAndTamperedTokensAreRejected(t *testing.T) {
	a := setup(t)
	token := a.adminToken()

	for name, value := range map[string]string{
		"not a jwt":      "nonsense",
		"empty":          " ",
		"truncated":      token[:len(token)-5],
		"flipped suffix": token[:len(token)-1] + flip(token[len(token)-1]),
	} {
		t.Run(name, func(t *testing.T) {
			r := a.do(http.MethodGet, "/api/v1/users/me", value, nil)
			require.Equal(t, http.StatusUnauthorized, r.Code, "body: %s", r.Body.String())
		})
	}
}

func flip(b byte) string {
	if b == 'A' {
		return "B"
	}
	return "A"
}

// -------------------------------------------------------------- authorization

func TestAPI_OrdinaryUserCannotManageOtherUsers(t *testing.T) {
	a := setup(t)
	a.seedUser("plain@example.com", "Plain Person") // no roles, no permissions
	other := a.seedUser("other@example.com", "Other Person")
	token := a.login("plain@example.com").AccessToken

	a.do(http.MethodPost, "/api/v1/users", token, createBody("new@example.com")).
		requireError(http.StatusForbidden, apperr.CodePermissionDenied)
	a.do(http.MethodGet, "/api/v1/users", token, nil).
		requireError(http.StatusForbidden, apperr.CodePermissionDenied)
	a.do(http.MethodDelete, "/api/v1/users/"+other.String(), token, nil).
		requireError(http.StatusForbidden, apperr.CodePermissionDenied)
}

func TestAPI_SupportRoleCanReadButNotWrite(t *testing.T) {
	a := setup(t)
	a.seedUser("support@example.com", "Support Person", "support")
	other := a.seedUser("other@example.com", "Other Person")
	token := a.login("support@example.com").AccessToken

	// The permissions come from the real three-table join seeded by
	// migration 000002, not from a fixture that restates what we hope it says.
	a.do(http.MethodGet, "/api/v1/users", token, nil).requireStatus(http.StatusOK)
	a.do(http.MethodGet, "/api/v1/users/"+other.String(), token, nil).requireStatus(http.StatusOK)

	a.do(http.MethodDelete, "/api/v1/users/"+other.String(), token, nil).
		requireError(http.StatusForbidden, apperr.CodePermissionDenied)
}

func TestAPI_AnyoneMayReadTheirOwnRecord(t *testing.T) {
	a := setup(t)
	id := a.seedUser("plain@example.com", "Plain Person")
	other := a.seedUser("other@example.com", "Other Person")
	token := a.login("plain@example.com").AccessToken

	// The resource-level rule middleware cannot express, because at
	// middleware time the id has not been parsed. Reading your own record is
	// not a privilege; requiring user:read here would mean every ordinary
	// account needed the permission to see anyone.
	var self userDetail
	a.do(http.MethodGet, "/api/v1/users/"+id.String(), token, nil).
		requireStatus(http.StatusOK).decode(&self)
	assert.Equal(t, "plain@example.com", self.Email)

	a.do(http.MethodGet, "/api/v1/users/"+other.String(), token, nil).
		requireError(http.StatusForbidden, apperr.CodePermissionDenied)
}

func TestAPI_MeReturnsTheCaller(t *testing.T) {
	a := setup(t)
	id := a.seedUser("plain@example.com", "Plain Person")
	token := a.login("plain@example.com").AccessToken

	var me userDetail
	a.do(http.MethodGet, "/api/v1/users/me", token, nil).
		requireStatus(http.StatusOK).decode(&me)

	assert.Equal(t, id, me.ID)
	assert.Equal(t, "plain@example.com", me.Email)
	assert.NotNil(t, me.Roles, "an empty role list is [], never null")
}

func TestAPI_AssigningRolesNeedsItsOwnPermission(t *testing.T) {
	a := setup(t)
	adminRole := containers.SeededRoleID(t, a.db, "admin")

	// A role holding user:create and user:update but NOT role:assign. Without
	// the separate check, anyone who could create a user could mint
	// themselves an administrator, which makes every other permission
	// decorative.
	//
	// A purpose-built role rather than extra grants on a seeded one:
	// containers.Reset deliberately leaves the RBAC catalogue alone, so
	// mutating a seeded role would leak into every later test in this binary.
	roleID := kernel.NewID()
	require.NoError(t, a.db.Exec(
		`INSERT INTO roles (id, name, description, is_system) VALUES (?, 'creator', 'test', false)`,
		roleID).Error)
	require.NoError(t, a.db.Exec(`
		INSERT INTO role_permissions (role_id, permission_id)
		SELECT ?, id FROM permissions WHERE code IN ('user:create','user:update')`,
		roleID).Error)
	t.Cleanup(func() {
		a.db.Exec(`DELETE FROM role_permissions WHERE role_id = ?`, roleID)
		a.db.Exec(`DELETE FROM roles WHERE id = ?`, roleID)
	})

	a.seedUser("creator@example.com", "Creator Person", "creator")
	token := a.login("creator@example.com").AccessToken

	body := createBody("new@example.com")
	body["role_ids"] = []string{adminRole}
	a.do(http.MethodPost, "/api/v1/users", token, body).
		requireError(http.StatusForbidden, apperr.CodePermissionDenied)

	// The same request without role_ids is allowed.
	a.do(http.MethodPost, "/api/v1/users", token, createBody("new@example.com")).
		requireStatus(http.StatusCreated)
}

// --------------------------------------------------------------------- create

func TestAPI_CreateUser(t *testing.T) {
	a := setup(t)
	token := a.adminToken()
	roleID := containers.SeededRoleID(t, a.db, "support")

	body := createBody("New.Person@Example.com")
	body["role_ids"] = []string{roleID}

	r := a.do(http.MethodPost, "/api/v1/users", token, body).
		requireStatus(http.StatusCreated)

	var created userDetail
	r.decode(&created)

	// Value objects normalised on the way in; the response reflects what was
	// stored, not what was sent.
	assert.Equal(t, "new.person@example.com", created.Email)
	// The invariant no endpoint can bypass: a new user starts pending and
	// cannot sign in.
	assert.Equal(t, "pending", created.Status)
	assert.False(t, created.EmailVerified)
	assert.Equal(t, []string{"support"}, created.Roles)

	// A Location header, so a client can follow the resource it just made
	// without guessing the URL scheme.
	assert.Equal(t, "/api/v1/users/"+created.ID.String(), r.Header().Get("Location"))

	// The password is never echoed, at any depth.
	assert.NotContains(t, r.Body.String(), testPassword)
	assert.NotContains(t, r.Body.String(), "argon2")
}

func TestAPI_CreateUserRejectsADuplicateAddress(t *testing.T) {
	a := setup(t)
	token := a.adminToken()
	a.seedUser("taken@example.com", "Taken Person")

	body := a.do(http.MethodPost, "/api/v1/users", token, createBody("TAKEN@example.com")).
		requireError(http.StatusConflict, apperr.CodeUserEmailTaken)

	require.NotEmpty(t, body.Error.Details)
	assert.Equal(t, "email", body.Error.Details[0].Field)
	assert.Equal(t, "unique", body.Error.Details[0].Rule)
}

func TestAPI_CreateUserRejectsAWeakPassword(t *testing.T) {
	a := setup(t)
	token := a.adminToken()

	body := createBody("new@example.com")
	body["password"] = "alllowercasenodigits"

	// Long enough to pass the binding tag, so this exercises the DOMAIN
	// policy rather than the shape filter — and the reasons come back as
	// field details the client can show the user.
	res := a.do(http.MethodPost, "/api/v1/users", token, body).
		requireError(http.StatusUnprocessableEntity, apperr.CodeUserWeakPassword)
	assert.NotEmpty(t, res.Error.Details)
}

func TestAPI_CreateUserRejectsAnUnknownRole(t *testing.T) {
	a := setup(t)
	token := a.adminToken()

	body := createBody("new@example.com")
	body["role_ids"] = []string{kernel.NewID().String()}

	// All-or-nothing. Partially applying a role assignment would leave the
	// caller believing a permission was granted when it was not.
	a.do(http.MethodPost, "/api/v1/users", token, body).
		requireError(http.StatusUnprocessableEntity, apperr.CodeRoleNotFound)

	var count int64
	require.NoError(t, a.db.Raw(
		`SELECT count(*) FROM users WHERE email = 'new@example.com'`).Scan(&count).Error)
	assert.Zero(t, count, "the whole transaction must roll back")
}

// ----------------------------------------------------------------------- read

func TestAPI_GetUnknownUserIs404(t *testing.T) {
	a := setup(t)
	token := a.adminToken()

	a.do(http.MethodGet, "/api/v1/users/"+kernel.NewID().String(), token, nil).
		requireError(http.StatusNotFound, apperr.CodeUserNotFound)

	// A malformed id is a 404 too, not a 422: "/users/not-a-uuid" names no
	// resource, and a 422 would tell a prober what our id format is.
	a.do(http.MethodGet, "/api/v1/users/not-a-uuid", token, nil).
		requireError(http.StatusNotFound, apperr.CodeNotFound)
}

func TestAPI_ListPagesWithAnOpaqueCursor(t *testing.T) {
	a := setup(t)
	token := a.adminToken()
	for i := 0; i < 7; i++ {
		a.seedUser(fmt.Sprintf("user%02d@example.com", i), fmt.Sprintf("User Number%02d", i))
	}

	seen := map[kernel.ID]int{}
	path := "/api/v1/users?limit=3"

	for page := 0; page < 10; page++ {
		r := a.do(http.MethodGet, path, token, nil).requireStatus(http.StatusOK)

		var items []userListItem
		r.decode(&items)
		for _, it := range items {
			seen[it.ID]++
		}

		meta := r.meta()
		assert.Equal(t, 3, meta.Limit)
		if !meta.HasMore {
			assert.Empty(t, meta.NextCursor, "the last page offers no cursor")
			break
		}
		require.NotEmpty(t, meta.NextCursor)
		path = "/api/v1/users?limit=3&cursor=" + meta.NextCursor
	}

	// 7 seeded + the admin. The property OFFSET cannot give you: every row
	// appears exactly once across the pages.
	assert.Len(t, seen, 8)
	for id, n := range seen {
		assert.Equalf(t, 1, n, "row %s appeared %d times", id, n)
	}
}

func TestAPI_ListRejectsBadPaginationInput(t *testing.T) {
	a := setup(t)
	token := a.adminToken()

	// An unknown sort key is refused rather than silently ignored. Silently
	// ignoring it produces bug reports that take hours to track down.
	a.do(http.MethodGet, "/api/v1/users?sort=email", token, nil).
		requireError(http.StatusUnprocessableEntity, apperr.CodeInvalidSort)

	a.do(http.MethodGet, "/api/v1/users?cursor=not-a-cursor", token, nil).
		requireError(http.StatusUnprocessableEntity, apperr.CodeInvalidCursor)

	a.do(http.MethodGet, "/api/v1/users?status=nonsense", token, nil).
		requireError(http.StatusUnprocessableEntity, apperr.CodeValidation)

	// A limit above the cap is CLAMPED, not refused: a client asking for 1000
	// wants "as many as possible", and failing the request helps nobody.
	r := a.do(http.MethodGet, "/api/v1/users?limit=5000", token, nil).
		requireStatus(http.StatusOK)
	assert.Equal(t, 100, r.meta().Limit)
}

func TestAPI_Search(t *testing.T) {
	a := setup(t)
	token := a.adminToken()
	a.seedUser("an.nguyen@example.com", "An Nguyen")
	a.seedUser("bao.tran@example.com", "Bao Tran")

	var results []struct {
		userListItem
		Score float64 `json:"score"`
	}
	a.do(http.MethodGet, "/api/v1/users/search?q=nguyen", token, nil).
		requireStatus(http.StatusOK).decode(&results)

	require.NotEmpty(t, results, "pg_trgm must be enabled and the GIN indexes present")
	for i := 1; i < len(results); i++ {
		assert.LessOrEqual(t, results[i].Score, results[i-1].Score)
	}

	// An over-large limit is CLAMPED, exactly as it is on the list endpoint.
	// Rejecting it here while clamping there would make the same query
	// parameter mean two different things on two endpoints of one resource.
	a.do(http.MethodGet, "/api/v1/users/search?q=nguyen&limit=5000", token, nil).
		requireStatus(http.StatusOK)

	// Paging past the depth cap is refused rather than clamped, with a
	// message that says what to do instead: clamping would silently return
	// page 1 while the client believes it is on page 60.
	a.do(http.MethodGet, "/api/v1/users/search?q=nguyen&offset=99999", token, nil).
		requireError(http.StatusUnprocessableEntity, apperr.CodeValidation)

	// A term below the minimum is refused rather than run. A two-character
	// trigram search matches a large fraction of the table and then sorts it
	// — all the cost of a full scan, with none of the usefulness.
	a.do(http.MethodGet, "/api/v1/users/search?q=an", token, nil).
		requireError(http.StatusUnprocessableEntity, apperr.CodeValidation)

	// And the static segment is not swallowed by /users/:id.
	a.do(http.MethodGet, "/api/v1/users/search", token, nil).
		requireError(http.StatusUnprocessableEntity, apperr.CodeValidation)
}

// --------------------------------------------------------------------- update

func TestAPI_UpdateIsPartial(t *testing.T) {
	a := setup(t)
	token := a.adminToken()
	id := a.seedUser("an.nguyen@example.com", "An Nguyen")

	// Verify the address first, so the next assertion means something.
	require.NoError(t, a.db.Exec(
		`UPDATE users SET email_verified_at = now() WHERE id = ?`, id).Error)

	var updated userDetail
	a.do(http.MethodPatch, "/api/v1/users/"+id.String(), token,
		map[string]any{"full_name": "An Nguyen Van"}).
		requireStatus(http.StatusOK).decode(&updated)

	assert.Equal(t, "An Nguyen Van", updated.FullName)
	// The omitted field is untouched, and the response does not claim the
	// user lost the roles it never mentioned.
	assert.Equal(t, "an.nguyen@example.com", updated.Email)
	assert.True(t, updated.EmailVerified)

	// Changing the address clears verification — an account-takeover guard,
	// decided by the aggregate rather than by this handler.
	a.do(http.MethodPatch, "/api/v1/users/"+id.String(), token,
		map[string]any{"email": "new.address@example.com"}).
		requireStatus(http.StatusOK).decode(&updated)
	assert.Equal(t, "new.address@example.com", updated.Email)
	assert.False(t, updated.EmailVerified)
}

func TestAPI_UpdateRejectsAnEmptyPatch(t *testing.T) {
	a := setup(t)
	token := a.adminToken()
	id := a.seedUser("an.nguyen@example.com", "An Nguyen")

	// Returning 200 would teach the client that its request was understood
	// when it was not.
	a.do(http.MethodPatch, "/api/v1/users/"+id.String(), token, map[string]any{}).
		requireError(http.StatusUnprocessableEntity, apperr.CodeValidation)
}

func TestAPI_UpdateCanClearEveryRole(t *testing.T) {
	a := setup(t)
	token := a.adminToken()
	id := a.seedUser("an.nguyen@example.com", "An Nguyen", "support")

	var updated userDetail
	a.do(http.MethodPatch, "/api/v1/users/"+id.String(), token,
		map[string]any{"role_ids": []string{}}).
		requireStatus(http.StatusOK).decode(&updated)

	// `"role_ids": []` is a request to remove every role. Collapsing it to
	// nil on the way in would silently turn it into "leave roles alone" —
	// which is why the command carries a pointer to a slice.
	assert.Empty(t, updated.Roles)
}

// --------------------------------------------------------------------- delete

func TestAPI_DeleteIsSoftAndReleasesTheAddress(t *testing.T) {
	a := setup(t)
	token := a.adminToken()
	id := a.seedUser("an.nguyen@example.com", "An Nguyen")

	a.do(http.MethodDelete, "/api/v1/users/"+id.String(), token, nil).
		requireStatus(http.StatusNoContent)

	a.do(http.MethodGet, "/api/v1/users/"+id.String(), token, nil).
		requireError(http.StatusNotFound, apperr.CodeUserNotFound)

	// The row survives for audit, and the partial unique index lets the
	// address be registered again.
	var deleted int64
	require.NoError(t, a.db.Raw(
		`SELECT count(*) FROM users WHERE id = ? AND deleted_at IS NOT NULL`, id).
		Scan(&deleted).Error)
	assert.EqualValues(t, 1, deleted)

	a.do(http.MethodPost, "/api/v1/users", token, createBody("an.nguyen@example.com")).
		requireStatus(http.StatusCreated)
}

func TestAPI_CannotDeleteYourself(t *testing.T) {
	a := setup(t)
	id := a.seedUser("admin@example.com", "Admin Person", "admin")
	token := a.login("admin@example.com").AccessToken

	// RequestedBy comes from the token, never from the body — so this guard
	// cannot be sidestepped by claiming to be another administrator.
	a.do(http.MethodDelete, "/api/v1/users/"+id.String(), token, nil).
		requireError(http.StatusForbidden, apperr.CodePermissionDenied)
}

// ---------------------------------------------------------------- the router

func TestAPI_UnknownRoutesUseTheStandardEnvelope(t *testing.T) {
	a := setup(t)

	// An API that returns Gin's default HTML 404 forces every client to
	// special-case it.
	a.do(http.MethodGet, "/api/v1/nope", "", nil).
		requireError(http.StatusNotFound, apperr.CodeNotFound)
	a.do(http.MethodPut, "/api/v1/auth/login", "", nil).
		requireError(http.StatusNotFound, apperr.CodeNotFound)
}

func TestAPI_SecurityHeadersAndCorrelationIDAreAlwaysSent(t *testing.T) {
	a := setup(t)

	r := a.do(http.MethodGet, "/livez", "", nil).requireStatus(http.StatusOK)

	assert.Equal(t, "nosniff", r.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "DENY", r.Header().Get("X-Frame-Options"))
	assert.Equal(t, "no-store", r.Header().Get("Cache-Control"))
	// Echoed on every response, so a user can quote it in a support ticket.
	assert.NotEmpty(t, r.Header().Get("X-Request-ID"))
}
