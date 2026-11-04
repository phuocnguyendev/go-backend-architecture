package query

import (
	"context"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/errs"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// GetUserByIDQuery fetches one user's detail projection.
type GetUserByIDQuery struct {
	UserID kernel.ID
}

// GetUserByIDHandler has exactly two dependencies, and that is the point: a
// read path that needs a transaction manager, a hasher and three repositories
// is a read path that is doing something it should not.
type GetUserByIDHandler struct {
	store port.UserReadStore
}

func NewGetUserByIDHandler(store port.UserReadStore) *GetUserByIDHandler {
	return &GetUserByIDHandler{store: store}
}

func (h *GetUserByIDHandler) Handle(ctx context.Context, q GetUserByIDQuery) (dto.UserDetail, error) {
	// No transaction. A single-statement read is already atomic in PostgreSQL,
	// and wrapping it in BEGIN/COMMIT adds two round trips plus a snapshot
	// held for no reason.
	user, err := h.store.GetByID(ctx, q.UserID)
	if err != nil {
		// port.ErrNotFound becomes a 404 in exactly the same way
		// domain.ErrUserNotFound does — the caller cannot tell which side of
		// the system failed to find the row, and should not be able to.
		return dto.UserDetail{}, errs.Translate(err)
	}
	return user, nil
}
