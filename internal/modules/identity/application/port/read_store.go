package port

import (
	"context"
	"time"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// ListUsersFilter is the input to a list query, already validated by the HTTP
// layer. Sort lives inside Page and its Field has been resolved from an
// allowlist, so the read store may use it in SQL.
type ListUsersFilter struct {
	// Status is empty when no status filter was requested.
	Status string
	// Query is an optional substring match over name and email.
	Query         string
	CreatedAfter  *time.Time
	CreatedBefore *time.Time
	Page          kernel.PageRequest
}

// UserReadStore is the query-side port.
//
// This is the CQRS Lite seam. It exists so that reads never travel through the
// aggregate:
//
//   - A list of 20 users via the write-side repository means hydrating 20
//     aggregates, each with its roles, to display five fields.
//   - Through this port it is one hand-written SELECT returning exactly the
//     five columns, served by the composite index.
//
// The methods therefore return DTOs, not entities, and the implementation is
// free to use any SQL it likes — including joins and aggregates that would be
// meaningless to express through a repository.
//
// Everything here is read-only. No method on this interface may write, and
// none of them run inside the command-side transaction.
type UserReadStore interface {
	// GetByID returns the detail projection, or ErrNotFound.
	GetByID(ctx context.Context, id kernel.ID) (dto.UserDetail, error)

	// List returns a keyset page.
	//
	// The implementation fetches limit+1 rows so the caller can tell whether a
	// next page exists without a COUNT(*), which on a filtered table is a scan
	// on every single request.
	List(ctx context.Context, filter ListUsersFilter) ([]dto.UserListItem, error)

	// Search ranks users by trigram similarity on name and email.
	//
	// It takes an offset rather than a cursor: a relevance-ordered keyset
	// needs the score in the cursor, and scores shift as data changes, so the
	// cursor would silently skip or repeat rows. Offset with a hard depth cap
	// is the honest choice for ranked results. Deep paging through search
	// results is not a real user behaviour; refining the query is.
	Search(ctx context.Context, query string, limit, offset int) ([]dto.SearchResult, error)

	// CountByStatus backs an administrative dashboard. It is a separate method
	// precisely so that an expensive aggregate is never run as a side effect
	// of an ordinary list request.
	CountByStatus(ctx context.Context) (map[string]int64, error)
}

// ErrNotFound is returned by the read store when a projection has no row.
//
// It is a distinct sentinel from domain.ErrUserNotFound because the read store
// is not the domain: it has no aggregate to speak about. The query handler
// translates it, which keeps the translation in one place either way.
var ErrNotFound = errNotFound{}

type errNotFound struct{}

func (errNotFound) Error() string { return "read model not found" }
