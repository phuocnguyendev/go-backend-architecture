package command

import (
	"context"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/errs"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// CreateUserCommand is the intent, expressed in primitives.
//
// Primitives rather than value objects because the command crosses the
// transport boundary: it is built from JSON, and from a message consumer, and
// from a test. Converting to value objects is the handler's first job, and the
// point at which invalid input stops being possible.
type CreateUserCommand struct {
	Email    string
	FullName string
	Password string
	RoleIDs  []kernel.ID
}

// CreateUserHandler creates a user in the pending state.
//
// Dependencies are listed individually rather than as a container. The struct
// is therefore an honest declaration of what this use case touches, and a unit
// test constructs it with four fakes and no database.
type CreateUserHandler struct {
	tx          transaction.Manager
	users       domain.UserRepository
	roles       domain.RoleRepository
	uniqueEmail domain.UniqueEmailPolicy
	hasher      port.PasswordHasher
	outbox      port.Outbox
	clock       port.Clock
	policy      domain.PasswordPolicy
}

func NewCreateUserHandler(
	tx transaction.Manager,
	users domain.UserRepository,
	roles domain.RoleRepository,
	hasher port.PasswordHasher,
	outbox port.Outbox,
	clock port.Clock,
	policy domain.PasswordPolicy,
) *CreateUserHandler {
	return &CreateUserHandler{
		tx:          tx,
		users:       users,
		roles:       roles,
		uniqueEmail: domain.NewUniqueEmailPolicy(users),
		hasher:      hasher,
		outbox:      outbox,
		clock:       clock,
		policy:      policy,
	}
}

func (h *CreateUserHandler) Handle(ctx context.Context, cmd CreateUserCommand) (dto.UserDetail, error) {
	var zero dto.UserDetail

	// Stage 1: build value objects. Everything that can be rejected without
	// touching the database is rejected here, before a connection is taken
	// from the pool.
	email, err := domain.NewEmail(cmd.Email)
	if err != nil {
		return zero, errs.Translate(err)
	}
	fullName, err := domain.NewFullName(cmd.FullName)
	if err != nil {
		return zero, errs.Translate(err)
	}
	raw, err := domain.NewRawPassword(cmd.Password, h.policy)
	if err != nil {
		return zero, errs.Translate(err)
	}

	// Stage 2: hash OUTSIDE the transaction.
	//
	// This placement is load-bearing. Argon2id with 64MB and three passes
	// takes tens of milliseconds by design. Doing it inside the transaction
	// would hold a pooled database connection for that whole time while doing
	// no database work, and under a burst of signups the pool — not the CPU —
	// becomes the bottleneck. The hash depends on nothing we read, so there is
	// no reason for it to be in there.
	hash, err := h.hasher.Hash(raw)
	if err != nil {
		return zero, errs.Translate(err)
	}

	now := h.clock.Now()
	var (
		user      *domain.User
		roleNames []string
	)

	// Stage 3: the transaction. Everything inside it either commits together
	// or not at all — the user row, the role assignments and the outbox
	// events.
	err = h.tx.Do(ctx, func(ctx context.Context) error {
		// Advisory uniqueness check. It produces a clean 409 in the common
		// case; the partial unique index is what actually guarantees the
		// invariant when two signups race, and the repository translates that
		// violation into the same domain.ErrEmailInUse.
		if err := h.uniqueEmail.EnsureAvailable(ctx, email, nil); err != nil {
			return err
		}

		roles, err := h.roles.FindByIDs(ctx, cmd.RoleIDs)
		if err != nil {
			return err
		}
		roleNames, err = resolveRoles(roles, cmd.RoleIDs)
		if err != nil {
			return err
		}

		// The aggregate is the authority on what a valid new user is. Note
		// that nothing here sets the status: NewUser decides it is pending,
		// so no code path can create a pre-activated account.
		user, err = domain.NewUser(kernel.NewID(), email, fullName, hash, now)
		if err != nil {
			return err
		}
		if err := user.AssignRoles(cmd.RoleIDs, now); err != nil {
			return err
		}

		if err := h.users.Save(ctx, user); err != nil {
			return err
		}

		// PullEvents drains the aggregate, so these cannot be published twice.
		// Appending inside the transaction is what makes the state change and
		// its announcement atomic.
		return h.outbox.Append(ctx, user.PullEvents())
	})
	if err != nil {
		return zero, errs.Translate(err)
	}

	return toDetailDTO(user, roleNames), nil
}
