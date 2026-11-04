package command

import (
	"context"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/errs"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// DeleteUserCommand soft-deletes a user.
//
// RequestedBy is carried for the audit trail and so the handler can refuse
// self-deletion. It is set from the authenticated principal by the HTTP layer,
// never from the request body — a caller must not be able to claim to be
// someone else.
type DeleteUserCommand struct {
	UserID      kernel.ID
	RequestedBy kernel.ID
}

type DeleteUserHandler struct {
	tx     transaction.Manager
	users  domain.UserRepository
	outbox port.Outbox
	cache  port.UserCache
	clock  port.Clock
}

func NewDeleteUserHandler(
	tx transaction.Manager,
	users domain.UserRepository,
	outbox port.Outbox,
	cache port.UserCache,
	clock port.Clock,
) *DeleteUserHandler {
	if cache == nil {
		cache = port.NoopUserCache{}
	}
	return &DeleteUserHandler{tx: tx, users: users, outbox: outbox, cache: cache, clock: clock}
}

func (h *DeleteUserHandler) Handle(ctx context.Context, cmd DeleteUserCommand) error {
	now := h.clock.Now()

	err := h.tx.Do(ctx, func(ctx context.Context) error {
		user, err := h.users.FindByID(ctx, cmd.UserID)
		if err != nil {
			return err
		}

		// A guard rail rather than a domain invariant: "an administrator
		// cannot delete their own account" is an operational policy about who
		// is asking, and the aggregate has no notion of a caller. Putting it
		// here is correct; putting it on User would mean passing the current
		// principal into the domain.
		if !kernel.IsNil(cmd.RequestedBy) && cmd.RequestedBy == cmd.UserID {
			return apperr.Forbidden(apperr.CodePermissionDenied,
				"You cannot delete your own account")
		}

		// The aggregate performs the deletion: it decides that the status also
		// moves to deactivated and that the event is recorded.
		if err := user.SoftDelete(now); err != nil {
			return err
		}

		if err := h.users.SoftDelete(ctx, user); err != nil {
			return err
		}
		return h.outbox.Append(ctx, user.PullEvents())
	})
	if err != nil {
		return errs.Translate(err)
	}

	// A deleted user that is still served from cache is worse than a stale
	// field: the record reads as if it exists. Evicting after the commit is
	// what makes the 404 immediate rather than TTL-delayed.
	h.cache.InvalidateUser(ctx, cmd.UserID)

	return nil
}
