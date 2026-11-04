package query_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/apptest"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/query"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/apperr"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

var base = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

// These tests cover what the query HANDLER adds on top of the SQL: limit
// clamping, the limit+1 trick, cursor derivation and input rejection. The SQL
// itself is verified against a real PostgreSQL in the integration tests —
// asserting on a query string here would test nothing but my own typing.

func items(n int) []dto.UserListItem {
	out := make([]dto.UserListItem, 0, n)
	for i := range n {
		out = append(out, dto.UserListItem{
			ID:        kernel.NewID(),
			Email:     "user@example.com",
			FullName:  "A User",
			Status:    "active",
			CreatedAt: base.Add(-time.Duration(i) * time.Minute),
		})
	}
	return out
}

// ------------------------------------------------------------------ by id

func TestGetUserByID_ReturnsTheProjection(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()
	id := kernel.NewID()
	store.Detail = dto.UserDetail{ID: id, Email: "an@example.com", Status: "active"}

	got, err := query.NewGetUserByIDHandler(store).
		Handle(context.Background(), query.GetUserByIDQuery{UserID: id})

	require.NoError(t, err)
	assert.Equal(t, id, got.ID)
	assert.Equal(t, "an@example.com", got.Email)
}

func TestGetUserByID_MissingRowIsA404(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()
	store.DetailErr = port.ErrNotFound

	_, err := query.NewGetUserByIDHandler(store).
		Handle(context.Background(), query.GetUserByIDQuery{UserID: kernel.NewID()})

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	// The read store's own sentinel maps to the same 404 as the domain's, so
	// a caller cannot tell which side of the system failed to find the row.
	assert.Equal(t, apperr.KindNotFound, appErr.Kind)
	assert.Equal(t, apperr.CodeUserNotFound, appErr.Code)
}

func TestGetUserByID_InfrastructureFailureIsNotLeaked(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()
	store.DetailErr = apptest.ErrBoom

	_, err := query.NewGetUserByIDHandler(store).
		Handle(context.Background(), query.GetUserByIDQuery{UserID: kernel.NewID()})

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.KindInternal, appErr.Kind)
	assert.NotContains(t, appErr.Message, "boom", "the cause belongs in the logs, not the response")
}

// -------------------------------------------------------------------- list

func TestListUsers_FetchesOneExtraRowToDetectTheNextPage(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()
	store.Items = items(25)

	page, err := query.NewListUsersHandler(store).Handle(context.Background(),
		query.ListUsersQuery{Page: kernel.PageRequest{Limit: 20}})
	require.NoError(t, err)

	// limit+1 is how "has more" is answered without a COUNT(*), which on a
	// filtered table is a scan executed on every single page request.
	assert.Equal(t, 21, store.LastFilter.Page.Limit)

	assert.Len(t, page.Items, 20, "the sentinel row is trimmed off")
	assert.True(t, page.HasMore)
	assert.Equal(t, 20, page.Limit)
	assert.NotEmpty(t, page.NextCursor)
}

func TestListUsers_LastPageHasNoCursor(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()
	store.Items = items(5)

	page, err := query.NewListUsersHandler(store).Handle(context.Background(),
		query.ListUsersQuery{Page: kernel.PageRequest{Limit: 20}})
	require.NoError(t, err)

	assert.Len(t, page.Items, 5)
	assert.False(t, page.HasMore)
	assert.Empty(t, page.NextCursor, "a cursor on the last page would invite an empty extra request")
}

func TestListUsers_CursorRoundTripsToTheLastRow(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()
	store.Items = items(4)

	page, err := query.NewListUsersHandler(store).Handle(context.Background(),
		query.ListUsersQuery{Page: kernel.PageRequest{Limit: 3}})
	require.NoError(t, err)
	require.True(t, page.HasMore)

	decoded, err := kernel.DecodeCursor(page.NextCursor)
	require.NoError(t, err)

	// The cursor must describe the LAST returned row, not the sentinel —
	// otherwise the next page silently skips one record.
	last := page.Items[len(page.Items)-1]
	assert.Equal(t, last.ID, decoded.ID)
	assert.True(t, last.CreatedAt.Equal(decoded.CreatedAt))
}

func TestListUsers_ClampsTheLimit(t *testing.T) {
	t.Parallel()

	tests := map[string]struct{ asked, want int }{
		"zero falls back to the default": {0, kernel.DefaultLimit},
		"negative falls back":            {-5, kernel.DefaultLimit},
		"excessive is capped":            {5000, kernel.MaxLimit},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := apptest.NewUserReadStore()
			store.Items = items(3)

			page, err := query.NewListUsersHandler(store).Handle(context.Background(),
				query.ListUsersQuery{Page: kernel.PageRequest{Limit: tc.asked}})
			require.NoError(t, err)

			// Clamped rather than rejected: a client asking for 5000 means
			// "as many as possible", and failing the request helps nobody.
			// The cap still holds, which is what stops one request reading the
			// whole table.
			assert.Equal(t, tc.want, page.Limit)
			assert.Equal(t, tc.want+1, store.LastFilter.Page.Limit)
		})
	}
}

func TestListUsers_PassesFiltersThrough(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()
	after := base.Add(-24 * time.Hour)

	_, err := query.NewListUsersHandler(store).Handle(context.Background(), query.ListUsersQuery{
		Status:       "active",
		Query:        "nguyen",
		CreatedAfter: &after,
		Page:         kernel.PageRequest{Limit: 10},
	})
	require.NoError(t, err)

	assert.Equal(t, "active", store.LastFilter.Status)
	assert.Equal(t, "nguyen", store.LastFilter.Query)
	require.NotNil(t, store.LastFilter.CreatedAfter)
	assert.True(t, after.Equal(*store.LastFilter.CreatedAfter))
}

func TestListUsers_EmptyResultIsAnEmptyPage(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()

	page, err := query.NewListUsersHandler(store).Handle(context.Background(),
		query.ListUsersQuery{Page: kernel.PageRequest{Limit: 20}})
	require.NoError(t, err)

	assert.Empty(t, page.Items)
	assert.False(t, page.HasMore)
	assert.Empty(t, page.NextCursor)
}

// ------------------------------------------------------------------ search

func TestSearchUsers_RejectsShortTerms(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()
	h := query.NewSearchUsersHandler(store)

	for _, term := range []string{"", " ", "a", "ab", "  b "} {
		_, err := h.Handle(context.Background(), query.SearchUsersQuery{Term: term})

		var appErr *apperr.Error
		require.ErrorAsf(t, err, &appErr, "term %q", term)
		assert.Equal(t, apperr.KindValidation, appErr.Kind)
		// A two-character trigram search matches most of the table and then
		// sorts it: all the cost of a scan, none of the usefulness.
		assert.Zero(t, store.LastLimit, "a rejected term must never reach the database")
	}
}

func TestSearchUsers_RefusesDeepPaging(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()

	_, err := query.NewSearchUsersHandler(store).Handle(context.Background(),
		query.SearchUsersQuery{Term: "nguyen", Offset: query.MaxSearchOffset + 1})

	var appErr *apperr.Error
	require.ErrorAs(t, err, &appErr)
	assert.Equal(t, apperr.KindValidation, appErr.Kind)
	// Refused rather than clamped: silently returning page 1 while the client
	// believes it is on page 60 is more confusing than an error.
	assert.Zero(t, store.LastOffset)
}

func TestSearchUsers_ClampsLimitAndReturnsResults(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()
	store.Results = []dto.SearchResult{{
		UserListItem: dto.UserListItem{ID: kernel.NewID(), FullName: "An Nguyen"},
		Score:        0.82,
	}}

	got, err := query.NewSearchUsersHandler(store).Handle(context.Background(),
		query.SearchUsersQuery{Term: "nguyen", Limit: 9999})
	require.NoError(t, err)

	assert.Equal(t, kernel.MaxLimit, store.LastLimit)
	require.Len(t, got, 1)
	assert.InDelta(t, 0.82, got[0].Score, 0.001)
}

func TestSearchUsers_NoMatchesReturnsEmptySliceNotNil(t *testing.T) {
	t.Parallel()
	store := apptest.NewUserReadStore()

	got, err := query.NewSearchUsersHandler(store).Handle(context.Background(),
		query.SearchUsersQuery{Term: "nobody"})
	require.NoError(t, err)

	// The API must render [], never null: a client should not have to
	// nil-check a collection.
	assert.NotNil(t, got)
	assert.Empty(t, got)
}
