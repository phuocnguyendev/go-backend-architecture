package query

import (
	"context"
	"strings"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/errs"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// MinSearchTermLength is the shortest term the search will run.
//
// A one- or two-character trigram search matches a large fraction of the table
// and then sorts it by similarity — all the cost of a full scan, with none of
// the usefulness. Rejecting it is better for the user (who gets a clear
// message instead of a slow page of noise) and for the database.
const MinSearchTermLength = 3

// SearchUsersQuery is a ranked search over name and email.
type SearchUsersQuery struct {
	Term   string
	Limit  int
	Offset int
}

type SearchUsersHandler struct {
	store port.UserReadStore
}

func NewSearchUsersHandler(store port.UserReadStore) *SearchUsersHandler {
	return &SearchUsersHandler{store: store}
}

func (h *SearchUsersHandler) Handle(ctx context.Context, q SearchUsersQuery) ([]dto.SearchResult, error) {
	term := strings.TrimSpace(q.Term)
	if len([]rune(term)) < MinSearchTermLength {
		return nil, apperr.Validation(apperr.CodeValidation,
			"The search term must be at least 3 characters").
			WithDetails(apperr.FieldError{Field: "q", Rule: "min", Param: "3"})
	}

	limit := q.Limit
	if limit <= 0 {
		limit = kernel.DefaultLimit
	}
	if limit > kernel.MaxLimit {
		limit = kernel.MaxLimit
	}

	offset := q.Offset
	if offset < 0 {
		offset = 0
	}
	if offset > MaxSearchOffset {
		// Refuse rather than clamp. Clamping would silently return page 1
		// while the client believes it is on page 60, which is far more
		// confusing than an error.
		return nil, apperr.Validation(apperr.CodeValidation,
			"Search results cannot be paged beyond the first 1000 entries; refine the search instead").
			WithDetails(apperr.FieldError{Field: "offset", Rule: "max", Param: "1000"})
	}

	results, err := h.store.Search(ctx, term, limit, offset)
	if err != nil {
		return nil, errs.Translate(err)
	}
	if results == nil {
		// An empty result set serialises as [], never null.
		results = []dto.SearchResult{}
	}
	return results, nil
}
