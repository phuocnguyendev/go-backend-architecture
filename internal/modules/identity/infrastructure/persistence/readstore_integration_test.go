package persistence_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
	"github.com/phuocnguyendev/go-backend-architecture/test/containers"
)

// Read-store tests are where the hand-written SQL is verified. A unit test
// with a fake read store cannot tell you that string_agg produces what the DTO
// expects, that the keyset predicate pages correctly, or that the query is
// even valid SQL.

// seedUsers creates n users one minute apart so ordering is deterministic.
func (f *fixture) seedUsers(t *testing.T, n int, status domain.UserStatus) []*domain.User {
	t.Helper()
	out := make([]*domain.User, 0, n)
	for i := range n {
		at := now.Add(time.Duration(i) * time.Minute)
		u := newUser(t, fmt.Sprintf("user%02d@example.com", i), fmt.Sprintf("User Number%02d", i), at)
		if status != domain.StatusPending {
			require.NoError(t, u.Activate(at))
		}
		if status == domain.StatusSuspended {
			require.NoError(t, u.Suspend("test", at))
		}
		f.save(t, u)
		out = append(out, u)
	}
	return out
}

// ------------------------------------------------------------------- detail

func TestReadStore_GetByIDAggregatesRoleNames(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	adminID := uuidMust(t, containers.SeededRoleID(t, f.db, "admin"))
	supportID := uuidMust(t, containers.SeededRoleID(t, f.db, "support"))

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, u.VerifyEmail(now))
	require.NoError(t, u.AssignRoles([]kernel.ID{adminID, supportID}, now))
	f.save(t, u)

	got, err := f.store.GetByID(ctx, u.ID())
	require.NoError(t, err)

	assert.Equal(t, u.ID(), got.ID)
	assert.Equal(t, "an.nguyen@example.com", got.Email)
	assert.Equal(t, "An Nguyen", got.FullName)
	assert.Equal(t, string(domain.StatusActive), got.Status)
	assert.True(t, got.EmailVerified)
	require.NotNil(t, got.EmailVerifiedAt)

	// The string_agg + split round trip. This is exactly the join the
	// roles_name_shape_check constraint protects: a role name containing a
	// comma would silently split into two bogus roles here.
	assert.Equal(t, []string{"admin", "support"}, got.Roles)
}

func TestReadStore_GetByIDWithNoRolesReturnsEmptySlice(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	f.save(t, u)

	got, err := f.store.GetByID(ctx, u.ID())
	require.NoError(t, err)

	// The FILTER clause earns its keep here: without it the LEFT JOIN yields
	// one row of NULLs and the user appears to have a single empty role.
	assert.NotNil(t, got.Roles)
	assert.Empty(t, got.Roles)
}

func TestReadStore_GetByIDExcludesDeletedAndMissing(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	f.save(t, u)
	require.NoError(t, u.SoftDelete(now.Add(time.Hour)))
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.users.SoftDelete(ctx, u)
	}))

	_, err := f.store.GetByID(ctx, u.ID())
	assert.ErrorIs(t, err, port.ErrNotFound)

	// A missing row must be an error, not a zero-valued DTO with a 200.
	// Scan() does not report ErrRecordNotFound, so this is detected from
	// RowsAffected — easy to get wrong, and silent when you do.
	_, err = f.store.GetByID(ctx, kernel.NewID())
	assert.ErrorIs(t, err, port.ErrNotFound)
}

// --------------------------------------------------------------------- list

func TestReadStore_ListIsNewestFirst(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.seedUsers(t, 5, domain.StatusActive)

	rows, err := f.store.List(ctx, port.ListUsersFilter{
		Page: kernel.PageRequest{Limit: 10, Sort: kernel.Sort{Direction: kernel.SortDesc}},
	})
	require.NoError(t, err)
	require.Len(t, rows, 5)

	for i := 1; i < len(rows); i++ {
		assert.Falsef(t, rows[i].CreatedAt.After(rows[i-1].CreatedAt),
			"row %d is out of order", i)
	}
	assert.Equal(t, "user04@example.com", rows[0].Email)
}

func TestReadStore_KeysetPaginationVisitsEveryRowExactlyOnce(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	const total = 25
	f.seedUsers(t, total, domain.StatusActive)

	seen := map[kernel.ID]int{}
	var cursor *kernel.Cursor

	for page := 0; page < 10; page++ {
		rows, err := f.store.List(ctx, port.ListUsersFilter{
			Page: kernel.PageRequest{
				Limit:  7,
				Cursor: cursor,
				Sort:   kernel.Sort{Direction: kernel.SortDesc},
			},
		})
		require.NoError(t, err)
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			seen[r.ID]++
		}
		c := rows[len(rows)-1].Cursor()
		cursor = &c
	}

	// The property that matters, and the one OFFSET cannot give you: every
	// row appears exactly once across the pages. A missing tiebreaker on id
	// would show up here as a duplicate or a gap.
	assert.Len(t, seen, total)
	for id, count := range seen {
		assert.Equalf(t, 1, count, "row %s appeared %d times", id, count)
	}
}

func TestReadStore_KeysetIsStableWhenRowsAreInsertedMidScan(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	original := f.seedUsers(t, 10, domain.StatusActive)

	first, err := f.store.List(ctx, port.ListUsersFilter{
		Page: kernel.PageRequest{Limit: 5, Sort: kernel.Sort{Direction: kernel.SortDesc}},
	})
	require.NoError(t, err)
	require.Len(t, first, 5)

	// Someone registers while the client is paging. With OFFSET this shifts
	// every subsequent page by one and the client silently re-reads a row it
	// has already seen. With keyset it cannot, because the cursor names a
	// position rather than a count.
	newcomer := newUser(t, "newcomer@example.com", "New Comer", now.Add(time.Hour))
	f.save(t, newcomer)

	cursor := first[len(first)-1].Cursor()
	second, err := f.store.List(ctx, port.ListUsersFilter{
		Page: kernel.PageRequest{Limit: 5, Cursor: &cursor, Sort: kernel.Sort{Direction: kernel.SortDesc}},
	})
	require.NoError(t, err)

	firstIDs := idsOf(first)
	for _, r := range second {
		assert.NotContains(t, firstIDs, r.ID, "page 2 must not repeat a row from page 1")
		assert.NotEqual(t, newcomer.ID(), r.ID, "a row inserted after the cursor must not appear behind it")
	}
	assert.Len(t, second, 5)
	_ = original
}

func TestReadStore_ListFiltersByStatus(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	f.seedUsers(t, 3, domain.StatusActive)
	// A separate batch left pending.
	for i := range 2 {
		f.save(t, newUser(t, fmt.Sprintf("pending%d@example.com", i), "Pending Person", now))
	}

	rows, err := f.store.List(ctx, port.ListUsersFilter{
		Status: string(domain.StatusActive),
		Page:   kernel.PageRequest{Limit: 50, Sort: kernel.Sort{Direction: kernel.SortDesc}},
	})
	require.NoError(t, err)
	assert.Len(t, rows, 3)
	for _, r := range rows {
		assert.Equal(t, string(domain.StatusActive), r.Status)
	}
}

func TestReadStore_ListExcludesDeleted(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	users := f.seedUsers(t, 3, domain.StatusActive)

	victim := users[0]
	require.NoError(t, victim.SoftDelete(now.Add(time.Hour)))
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		return f.users.SoftDelete(ctx, victim)
	}))

	rows, err := f.store.List(ctx, port.ListUsersFilter{
		Page: kernel.PageRequest{Limit: 50, Sort: kernel.Sort{Direction: kernel.SortDesc}},
	})
	require.NoError(t, err)
	assert.Len(t, rows, 2)
	assert.NotContains(t, idsOf(rows), victim.ID())
}

func TestReadStore_ListEscapesLikeMetacharacters(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.seedUsers(t, 3, domain.StatusActive)

	rows, err := f.store.List(ctx, port.ListUsersFilter{
		// A bare '%' would match every row. The pattern is already a bound
		// parameter so this is not an injection; it is a correctness bug that
		// also makes the query scan the whole table.
		Query: "%",
		Page:  kernel.PageRequest{Limit: 50, Sort: kernel.Sort{Direction: kernel.SortDesc}},
	})
	require.NoError(t, err)
	assert.Empty(t, rows, "a literal percent must match nothing here")
}

func TestReadStore_ListFiltersByCreationWindow(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.seedUsers(t, 5, domain.StatusActive) // one per minute from `now`

	from := now.Add(2 * time.Minute)
	rows, err := f.store.List(ctx, port.ListUsersFilter{
		CreatedAfter: &from,
		Page:         kernel.PageRequest{Limit: 50, Sort: kernel.Sort{Direction: kernel.SortDesc}},
	})
	require.NoError(t, err)
	assert.Len(t, rows, 3)
}

// ------------------------------------------------------------------- search

func TestReadStore_SearchRanksByRelevance(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	f.save(t, newUser(t, "an.nguyen@example.com", "An Nguyen", now))
	f.save(t, newUser(t, "bao.tran@example.com", "Bao Tran", now.Add(time.Minute)))
	f.save(t, newUser(t, "chi.nguyenn@example.com", "Chi Nguyenn", now.Add(2*time.Minute)))

	results, err := f.store.Search(ctx, "nguyen", 10, 0)
	require.NoError(t, err)
	require.NotEmpty(t, results, "pg_trgm must be enabled and the GIN indexes present")

	// Scores are descending and the unrelated row does not appear.
	for i := 1; i < len(results); i++ {
		assert.LessOrEqual(t, results[i].Score, results[i-1].Score)
	}
	for _, r := range results {
		assert.NotEqual(t, "bao.tran@example.com", r.Email)
		assert.Greater(t, r.Score, 0.0)
	}
}

func TestReadStore_SearchNoMatches(t *testing.T) {
	f := setup(t)
	f.seedUsers(t, 3, domain.StatusActive)

	results, err := f.store.Search(context.Background(), "zzzqqqxxx", 10, 0)
	require.NoError(t, err)
	assert.Empty(t, results)
}

func TestReadStore_CountByStatus(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	f.seedUsers(t, 3, domain.StatusActive)
	f.save(t, newUser(t, "pending@example.com", "Pending Person", now))

	counts, err := f.store.CountByStatus(ctx)
	require.NoError(t, err)

	assert.EqualValues(t, 3, counts[string(domain.StatusActive)])
	assert.EqualValues(t, 1, counts[string(domain.StatusPending)])
}

func idsOf(rows []dto.UserListItem) []kernel.ID {
	out := make([]kernel.ID, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}
