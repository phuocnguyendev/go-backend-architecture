package query

import (
	"context"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/errs"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// ListUsersQuery is a filtered, keyset-paginated listing.
type ListUsersQuery struct {
	Status        string
	Query         string
	CreatedAfter  *time.Time
	CreatedBefore *time.Time
	Page          kernel.PageRequest
}

type ListUsersHandler struct {
	store port.UserReadStore
}

func NewListUsersHandler(store port.UserReadStore) *ListUsersHandler {
	return &ListUsersHandler{store: store}
}

func (h *ListUsersHandler) Handle(ctx context.Context, q ListUsersQuery) (kernel.Page[dto.UserListItem], error) {
	var zero kernel.Page[dto.UserListItem]

	limit := q.Page.Limit
	if limit <= 0 {
		limit = kernel.DefaultLimit
	}
	if limit > kernel.MaxLimit {
		limit = kernel.MaxLimit
	}

	filter := port.ListUsersFilter{
		Status:        q.Status,
		Query:         q.Query,
		CreatedAfter:  q.CreatedAfter,
		CreatedBefore: q.CreatedBefore,
		Page:          q.Page,
	}
	// The read store fetches limit+1 rows. That single extra row is how we
	// answer "is there a next page?" without a COUNT(*), which on a filtered
	// table is an index or sequential scan executed on every page request.
	filter.Page.Limit = limit + 1

	rows, err := h.store.List(ctx, filter)
	if err != nil {
		return zero, errs.Translate(err)
	}

	// NewPage trims the sentinel row and derives the next cursor from the last
	// row it kept. The DTO knows its own keyset position, so the handler does
	// not need to know which columns the ORDER BY used.
	return kernel.NewPage(rows, limit, func(item dto.UserListItem) kernel.Cursor {
		return item.Cursor()
	}), nil
}
