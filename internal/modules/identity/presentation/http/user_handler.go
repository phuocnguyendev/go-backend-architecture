package http

import (
	"github.com/gin-gonic/gin"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/command"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/query"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/contract"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/httpx"
)

// UserHandler translates HTTP into the user use cases.
//
// It holds one field per use case rather than a single "service" with ten
// methods. The result is that each route's dependencies are visible at the
// top of this file, and a handler test constructs exactly the handlers it
// exercises — not a service that drags in everything.
type UserHandler struct {
	create *command.CreateUserHandler
	update *command.UpdateUserHandler
	delete *command.DeleteUserHandler

	getByID *query.GetUserByIDHandler
	list    *query.ListUsersHandler
	search  *query.SearchUsersHandler

	// guard answers resource-level authorization questions that middleware
	// cannot: "may this caller read THIS record". Middleware runs before the
	// id is known.
	guard *contract.Guard
}

func NewUserHandler(
	create *command.CreateUserHandler,
	update *command.UpdateUserHandler,
	del *command.DeleteUserHandler,
	getByID *query.GetUserByIDHandler,
	list *query.ListUsersHandler,
	search *query.SearchUsersHandler,
	guard *contract.Guard,
) *UserHandler {
	return &UserHandler{
		create: create, update: update, delete: del,
		getByID: getByID, list: list, search: search,
		guard: guard,
	}
}

// userSorts converts the application layer's allowlist into the HTTP layer's
// type.
//
// The conversion exists so that application/query does not import
// platform/httpx — the architecture test forbids it, and for good reason: a
// query package that knows about HTTP cannot be reused by the worker.
var userSorts = func() httpx.SortAllowlist {
	out := make(httpx.SortAllowlist, len(query.SortableFields))
	for k, v := range query.SortableFields {
		out[k] = v
	}
	return out
}()

// Create godoc
//
//	@Summary		Create a user
//	@Description	Creates a user in the `pending` state. The account cannot sign in until its email is verified.
//	@Tags			users
//	@Accept			json
//	@Produce		json
//	@Security		BearerAuth
//	@Param			body	body		CreateUserRequest	true	"User to create"
//	@Success		201		{object}	UserDetailResponse
//	@Failure		401		{object}	httpx.ErrorResponse	"No or invalid access token"
//	@Failure		403		{object}	httpx.ErrorResponse	"Missing user:create"
//	@Failure		409		{object}	httpx.ErrorResponse	"Email already registered"
//	@Failure		422		{object}	httpx.ErrorResponse	"Validation failed"
//	@Router			/users [post]
func (h *UserHandler) Create(c *gin.Context) {
	var req CreateUserRequest
	if err := bindJSON(c, &req); err != nil {
		httpx.Error(c, err)
		return
	}

	// Assigning roles is a privilege of its own. Without this check anyone
	// holding user:create could mint themselves an administrator, which makes
	// every other permission decorative.
	if len(req.RoleIDs) > 0 && !h.permits(c, contract.PermRoleAssign) {
		httpx.Error(c, apperr.Forbidden(apperr.CodePermissionDenied,
			"You do not have permission to assign roles"))
		return
	}

	cmd, err := req.toCommand()
	if err != nil {
		httpx.Error(c, err)
		return
	}

	user, err := h.create.Handle(c.Request.Context(), cmd)
	if err != nil {
		httpx.Error(c, err)
		return
	}

	// 201 with a Location header, so a client can follow the resource it just
	// made without guessing the URL scheme.
	httpx.Created(c, "/api/v1/users/"+user.ID.String(), user)
}

// GetByID godoc
//
//	@Summary		Get a user
//	@Description	Returns one user. A caller may always read their own record; reading anyone else's requires `user:read`.
//	@Tags			users
//	@Produce		json
//	@Security		BearerAuth
//	@Param			id	path		string	true	"User id"	format(uuid)
//	@Success		200	{object}	UserDetailResponse
//	@Failure		401	{object}	httpx.ErrorResponse
//	@Failure		403	{object}	httpx.ErrorResponse
//	@Failure		404	{object}	httpx.ErrorResponse
//	@Router			/users/{id} [get]
func (h *UserHandler) GetByID(c *gin.Context) {
	id, err := httpx.PathID(c, "id")
	if err != nil {
		httpx.Error(c, err)
		return
	}

	// The resource-level rule that middleware cannot express, because at
	// middleware time the id has not been parsed and the record has not been
	// loaded. Ownership checks belong next to the resource they are about.
	principal, ok := httpx.CurrentPrincipal(c)
	if !ok {
		httpx.Error(c, apperr.Unauthorized(apperr.CodeUnauthenticated, "An access token is required"))
		return
	}
	if principal.UserID != id && !h.guard.Permits(principal, contract.PermUserRead) {
		httpx.Error(c, apperr.Forbidden(apperr.CodePermissionDenied,
			"You do not have permission to read this user"))
		return
	}

	user, err := h.getByID.Handle(c.Request.Context(), query.GetUserByIDQuery{UserID: id})
	if err != nil {
		httpx.Error(c, err)
		return
	}
	httpx.OK(c, user)
}

// Me godoc
//
//	@Summary		Get the current user
//	@Description	Returns the record of the authenticated caller. Requires no permission beyond a valid token.
//	@Tags			users
//	@Produce		json
//	@Security		BearerAuth
//	@Success		200	{object}	UserDetailResponse
//	@Failure		401	{object}	httpx.ErrorResponse
//	@Router			/users/me [get]
func (h *UserHandler) Me(c *gin.Context) {
	principal, ok := httpx.CurrentPrincipal(c)
	if !ok {
		httpx.Error(c, apperr.Unauthorized(apperr.CodeUnauthenticated, "An access token is required"))
		return
	}

	user, err := h.getByID.Handle(c.Request.Context(),
		query.GetUserByIDQuery{UserID: principal.UserID})
	if err != nil {
		httpx.Error(c, err)
		return
	}
	httpx.OK(c, user)
}

// List godoc
//
//	@Summary		List users
//	@Description	Keyset-paginated. Follow `meta.next_cursor` rather than computing an offset; the cursor is opaque and its format is not part of the contract.
//	@Tags			users
//	@Produce		json
//	@Security		BearerAuth
//	@Param			limit			query		int		false	"Page size (max 100)"	default(20)
//	@Param			cursor			query		string	false	"Opaque cursor from meta.next_cursor"
//	@Param			sort			query		string	false	"Sort key; prefix with '-' for descending"	Enums(created_at, -created_at)	default(-created_at)
//	@Param			status			query		string	false	"Filter by status"							Enums(pending, active, suspended, deactivated)
//	@Param			q				query		string	false	"Substring match on name or email"
//	@Param			created_after	query		string	false	"RFC 3339 lower bound"	format(date-time)
//	@Param			created_before	query		string	false	"RFC 3339 upper bound"	format(date-time)
//	@Success		200				{object}	UserListResponse
//	@Failure		401				{object}	httpx.ErrorResponse
//	@Failure		403				{object}	httpx.ErrorResponse
//	@Failure		422				{object}	httpx.ErrorResponse	"Bad cursor, limit or sort key"
//	@Router			/users [get]
func (h *UserHandler) List(c *gin.Context) {
	var params ListUsersParams
	if err := bindQuery(c, &params); err != nil {
		httpx.Error(c, err)
		return
	}

	page, err := httpx.ParsePage(c, userSorts, query.DefaultSort)
	if err != nil {
		httpx.Error(c, err)
		return
	}

	result, err := h.list.Handle(c.Request.Context(), params.toQuery(page))
	if err != nil {
		httpx.Error(c, err)
		return
	}
	httpx.Paged(c, result)
}

// Search godoc
//
//	@Summary		Search users
//	@Description	Trigram search over name and email, ranked by similarity. Paged by offset rather than cursor, because relevance ordering shifts as data changes; depth is capped at 1000.
//	@Tags			users
//	@Produce		json
//	@Security		BearerAuth
//	@Param			q		query		string	true	"Search term, at least 3 characters"
//	@Param			limit	query		int		false	"Page size (max 100)"	default(20)
//	@Param			offset	query		int		false	"Result offset (max 1000)"
//	@Success		200		{object}	SearchResponse
//	@Failure		401		{object}	httpx.ErrorResponse
//	@Failure		403		{object}	httpx.ErrorResponse
//	@Failure		422		{object}	httpx.ErrorResponse
//	@Router			/users/search [get]
func (h *UserHandler) Search(c *gin.Context) {
	var params SearchUsersParams
	if err := bindQuery(c, &params); err != nil {
		httpx.Error(c, err)
		return
	}

	results, err := h.search.Handle(c.Request.Context(), query.SearchUsersQuery{
		Term:   params.Term,
		Limit:  params.Limit,
		Offset: params.Offset,
	})
	if err != nil {
		httpx.Error(c, err)
		return
	}
	httpx.OK(c, results)
}

// Update godoc
//
//	@Summary		Update a user
//	@Description	Partial update. Omitted fields are left alone; `"role_ids": []` removes every role. Changing `email` clears the verified flag.
//	@Tags			users
//	@Accept			json
//	@Produce		json
//	@Security		BearerAuth
//	@Param			id		path		string				true	"User id"	format(uuid)
//	@Param			body	body		UpdateUserRequest	true	"Fields to change"
//	@Success		200		{object}	UserDetailResponse
//	@Failure		401		{object}	httpx.ErrorResponse
//	@Failure		403		{object}	httpx.ErrorResponse	"Missing user:update, or role:assign when changing roles"
//	@Failure		404		{object}	httpx.ErrorResponse
//	@Failure		409		{object}	httpx.ErrorResponse	"Email taken, or the record changed concurrently"
//	@Failure		422		{object}	httpx.ErrorResponse
//	@Router			/users/{id} [patch]
func (h *UserHandler) Update(c *gin.Context) {
	id, err := httpx.PathID(c, "id")
	if err != nil {
		httpx.Error(c, err)
		return
	}

	var req UpdateUserRequest
	if err := bindJSON(c, &req); err != nil {
		httpx.Error(c, err)
		return
	}

	if req.RoleIDs != nil && !h.permits(c, contract.PermRoleAssign) {
		httpx.Error(c, apperr.Forbidden(apperr.CodePermissionDenied,
			"You do not have permission to assign roles"))
		return
	}

	cmd, err := req.toCommand(id)
	if err != nil {
		httpx.Error(c, err)
		return
	}

	user, err := h.update.Handle(c.Request.Context(), cmd)
	if err != nil {
		httpx.Error(c, err)
		return
	}
	httpx.OK(c, user)
}

// Delete godoc
//
//	@Summary		Delete a user
//	@Description	Soft delete. The row is retained for audit, the account is deactivated, and the email address is released for re-registration. A caller cannot delete their own account.
//	@Tags			users
//	@Security		BearerAuth
//	@Param			id	path	string	true	"User id"	format(uuid)
//	@Success		204	"Deleted"
//	@Failure		401	{object}	httpx.ErrorResponse
//	@Failure		403	{object}	httpx.ErrorResponse	"Missing user:delete, or attempting self-deletion"
//	@Failure		404	{object}	httpx.ErrorResponse
//	@Router			/users/{id} [delete]
func (h *UserHandler) Delete(c *gin.Context) {
	id, err := httpx.PathID(c, "id")
	if err != nil {
		httpx.Error(c, err)
		return
	}

	principal, _ := httpx.CurrentPrincipal(c)

	// RequestedBy comes from the token, never from the body or a query
	// parameter. A caller who could name the requester would be able to
	// attribute a deletion to someone else — and to sidestep the
	// self-deletion guard by claiming to be another administrator.
	err = h.delete.Handle(c.Request.Context(), command.DeleteUserCommand{
		UserID:      id,
		RequestedBy: principal.UserID,
	})
	if err != nil {
		httpx.Error(c, err)
		return
	}

	// 204, not 200 with a body. There is nothing meaningful to return, and an
	// invented `{"deleted": true}` is a field clients start depending on.
	httpx.NoContent(c)
}

// permits is the handler-side permission check.
func (h *UserHandler) permits(c *gin.Context, code string) bool {
	principal, ok := httpx.CurrentPrincipal(c)
	if !ok {
		return false
	}
	return h.guard.Permits(principal, code)
}
