// Package http is the identity module's transport layer.
//
// Its only job is translation, in both directions:
//
//	JSON + path + query  ->  a command or query struct
//	a DTO or an error    ->  a status code and an envelope
//
// There is no business logic here and there must not be. The test for whether
// a line belongs in this package: would it still be true if this service also
// spoke gRPC? "Only an admin may delete a user" would be — it lives in the
// application layer. "role_ids must be an array of UUID strings" would not —
// it lives here.
package http

import (
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/command"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/query"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// maxRoleIDs mirrors domain.MaxRolesPerUser.
//
// Duplicating the number is a deliberate, small cost. The tag is a cheap
// filter that rejects an absurd payload before it reaches a database
// connection; the domain constant is the authority. They are checked against
// each other in a unit test, so the duplication cannot drift silently.
const maxRoleIDs = 20

// CreateUserRequest is the POST /users body.
//
// The binding tags are stage 1 of three-stage validation: shape only. They
// deliberately do not encode the password policy's length rule, because that
// is configurable (AUTH_MIN_PASSWORD_LENGTH) and a hard-coded tag would
// contradict the configuration the moment someone changed it. min=8 is the
// absolute floor the config validator itself enforces, so it can never
// disagree; the real policy runs in the domain.
type CreateUserRequest struct {
	Email    string   `json:"email"     binding:"required,email,max=255"`
	FullName string   `json:"full_name" binding:"required,notblank,max=255"`
	Password string   `json:"password"  binding:"required,min=8,max=128,password"`
	RoleIDs  []string `json:"role_ids"  binding:"omitempty,max=20,dive,uuid"`
}

func (r CreateUserRequest) toCommand() (command.CreateUserCommand, error) {
	roleIDs, err := parseIDs(r.RoleIDs, "role_ids")
	if err != nil {
		return command.CreateUserCommand{}, err
	}
	return command.CreateUserCommand{
		Email:    r.Email,
		FullName: r.FullName,
		Password: r.Password,
		RoleIDs:  roleIDs,
	}, nil
}

// UpdateUserRequest is the PATCH /users/:id body.
//
// Every field is a pointer, which is what makes PATCH semantics expressible at
// all: a nil pointer means "not mentioned" and a non-nil one means "set to
// this". With plain strings, omitting full_name and setting it to "" are the
// same JSON, and the usual outcome is an endpoint that silently blanks fields
// nobody asked it to touch.
//
// Note `omitempty` on the binding tags, not on the json tags: validation must
// skip a field that was not supplied, but must still run on one that was.
type UpdateUserRequest struct {
	Email    *string   `json:"email"     binding:"omitempty,email,max=255"`
	FullName *string   `json:"full_name" binding:"omitempty,notblank,max=255"`
	RoleIDs  *[]string `json:"role_ids"  binding:"omitempty,max=20,dive,uuid"`
}

func (r UpdateUserRequest) toCommand(userID kernel.ID) (command.UpdateUserCommand, error) {
	cmd := command.UpdateUserCommand{
		UserID:   userID,
		Email:    r.Email,
		FullName: r.FullName,
	}
	if r.RoleIDs != nil {
		ids, err := parseIDs(*r.RoleIDs, "role_ids")
		if err != nil {
			return command.UpdateUserCommand{}, err
		}
		// The pointer must survive even when the slice is empty: `"role_ids":
		// []` is a request to remove every role, and collapsing it to nil
		// would turn that into "leave roles alone".
		cmd.RoleIDs = &ids
	}
	return cmd, nil
}

// LoginRequest is the POST /auth/login body.
//
// There is no `password` composition tag here, and no minimum length. A login
// must accept whatever the user's password actually is — including one set
// before the current policy existed. Validating it against today's rules would
// reject the correct password of every legacy account, which is a lockout
// dressed up as a security measure.
type LoginRequest struct {
	Email    string `json:"email"    binding:"required,email,max=255"`
	Password string `json:"password" binding:"required,max=128"`
}

// RefreshRequest is the POST /auth/refresh and /auth/logout body.
//
// The token travels in the body rather than a header or a query parameter.
// Query strings end up in access logs, proxy logs and browser history; a
// bearer-style header would invite clients to send it alongside the access
// token and eventually in the wrong one.
type RefreshRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required,max=512"`
}

// ListUsersParams is the GET /users query string.
//
// Pagination (limit, cursor, sort) is parsed separately by httpx.ParsePage,
// which owns the cursor format and the sort allowlist; this covers only the
// filters that are specific to users.
type ListUsersParams struct {
	Status        string     `form:"status"         binding:"omitempty,oneof=pending active suspended deactivated"`
	Query         string     `form:"q"              binding:"omitempty,max=255"`
	CreatedAfter  *time.Time `form:"created_after"  time_format:"2006-01-02T15:04:05Z07:00"`
	CreatedBefore *time.Time `form:"created_before" time_format:"2006-01-02T15:04:05Z07:00"`
}

func (p ListUsersParams) toQuery(page kernel.PageRequest) query.ListUsersQuery {
	return query.ListUsersQuery{
		Status:        p.Status,
		Query:         p.Query,
		CreatedAfter:  p.CreatedAfter,
		CreatedBefore: p.CreatedBefore,
		Page:          page,
	}
}

// SearchUsersParams is the GET /users/search query string.
//
// Offset rather than cursor, because the results are relevance-ranked; see the
// comment on port.UserReadStore.Search for why a score-bearing cursor silently
// skips rows.
// Limit carries no maximum, deliberately. The list endpoint CLAMPS an
// over-large limit rather than rejecting it — a client asking for 1000 wants
// "as many as possible", and failing the request helps nobody — so a `max`
// tag here would make the same query parameter mean two different things on
// two endpoints of the same resource. The handler clamps, exactly as
// httpx.ParsePage does.
//
// Offset has no maximum for a related reason: the handler refuses anything
// past MaxSearchOffset with a message that says what to do instead ("refine
// the search"), and a tag would pre-empt it with a bare "max: 1000".
type SearchUsersParams struct {
	Term   string `form:"q"      binding:"required,min=3,max=255"`
	Limit  int    `form:"limit"  binding:"omitempty,min=1"`
	Offset int    `form:"offset" binding:"omitempty,min=0"`
}
