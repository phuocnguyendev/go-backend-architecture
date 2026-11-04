package command

import (
	"context"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/errs"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// UpdateUserCommand expresses a partial update.
//
// Pointers distinguish "not supplied" from "supplied as empty". With plain
// strings, a PATCH that omits full_name is indistinguishable from one that
// sets it to "", and the usual result is a bug that silently blanks fields
// the caller never mentioned.
type UpdateUserCommand struct {
	UserID   kernel.ID
	Email    *string
	FullName *string
	RoleIDs  *[]kernel.ID
}

// HasChanges reports whether the command asks for anything at all.
func (c UpdateUserCommand) HasChanges() bool {
	return c.Email != nil || c.FullName != nil || c.RoleIDs != nil
}

type UpdateUserHandler struct {
	tx          transaction.Manager
	users       domain.UserRepository
	roles       domain.RoleRepository
	uniqueEmail domain.UniqueEmailPolicy
	outbox      port.Outbox
	cache       port.UserCache
	clock       port.Clock
}

func NewUpdateUserHandler(
	tx transaction.Manager,
	users domain.UserRepository,
	roles domain.RoleRepository,
	outbox port.Outbox,
	cache port.UserCache,
	clock port.Clock,
) *UpdateUserHandler {
	if cache == nil {
		cache = port.NoopUserCache{}
	}
	return &UpdateUserHandler{
		tx:          tx,
		users:       users,
		roles:       roles,
		uniqueEmail: domain.NewUniqueEmailPolicy(users),
		outbox:      outbox,
		cache:       cache,
		clock:       clock,
	}
}

func (h *UpdateUserHandler) Handle(ctx context.Context, cmd UpdateUserCommand) (dto.UserDetail, error) {
	var zero dto.UserDetail

	if !cmd.HasChanges() {
		// An empty PATCH is a client mistake worth reporting rather than a
		// successful no-op: returning 200 teaches the client that its request
		// was understood when it was not.
		return zero, apperr.Validation(apperr.CodeValidation,
			"The request must change at least one field")
	}

	// Parse value objects before opening the transaction, for the same reason
	// as in CreateUser: invalid input should never cost a connection.
	var (
		newEmail    domain.Email
		newFullName domain.FullName
		err         error
	)
	if cmd.Email != nil {
		if newEmail, err = domain.NewEmail(*cmd.Email); err != nil {
			return zero, errs.Translate(err)
		}
	}
	if cmd.FullName != nil {
		if newFullName, err = domain.NewFullName(*cmd.FullName); err != nil {
			return zero, errs.Translate(err)
		}
	}

	now := h.clock.Now()
	var (
		user      *domain.User
		roleNames []string
	)

	err = h.tx.Do(ctx, func(ctx context.Context) error {
		user, err = h.users.FindByID(ctx, cmd.UserID)
		if err != nil {
			return err
		}

		if cmd.Email != nil {
			// excludeID is the user being edited: keeping your own address
			// must not count as a collision with yourself.
			if err := h.uniqueEmail.EnsureAvailable(ctx, newEmail, &cmd.UserID); err != nil {
				return err
			}
			// The aggregate decides what changing an email means — here, that
			// it also clears the verified flag.
			if err := user.ChangeEmail(newEmail, now); err != nil {
				return err
			}
		}

		if cmd.FullName != nil {
			if err := user.ChangeFullName(newFullName, now); err != nil {
				return err
			}
		}

		if cmd.RoleIDs != nil {
			roles, err := h.roles.FindByIDs(ctx, *cmd.RoleIDs)
			if err != nil {
				return err
			}
			if roleNames, err = resolveRoles(roles, *cmd.RoleIDs); err != nil {
				return err
			}
			if err := user.AssignRoles(*cmd.RoleIDs, now); err != nil {
				return err
			}
		} else {
			// Roles were not part of this request, so report the ones the user
			// already has rather than an empty list — a response that claims
			// the user lost their roles would be a lie.
			current, err := h.roles.FindByIDs(ctx, user.RoleIDs())
			if err != nil {
				return err
			}
			roleNames = make([]string, 0, len(current))
			for _, r := range current {
				roleNames = append(roleNames, r.Name())
			}
		}

		// Save asserts the version that was read at the top of this
		// transaction. A concurrent writer that got there first turns this
		// into ErrVersionConflict rather than a silent overwrite.
		if err := h.users.Save(ctx, user); err != nil {
			return err
		}
		return h.outbox.Append(ctx, user.PullEvents())
	})
	if err != nil {
		return zero, errs.Translate(err)
	}

	// Evict AFTER the commit, never inside the transaction. Evicting inside it
	// leaves a window in which a concurrent read repopulates the entry from
	// the pre-commit snapshot — and that stale value then survives for the
	// full TTL, long after the transaction that caused it has gone.
	h.cache.InvalidateUser(ctx, cmd.UserID)

	return toDetailDTO(user, roleNames), nil
}
