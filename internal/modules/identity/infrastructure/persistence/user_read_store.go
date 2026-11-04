package persistence

import (
	"context"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/dto"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// UserReadStore serves the query side with hand-written SQL.
//
// Everything here is a projection: the SELECT list names the columns the DTO
// needs and no others. That is not fastidiousness — it is the difference
// between a query the composite index can satisfy and one that must visit the
// heap for every row to fetch a password hash nobody asked for.
type UserReadStore struct {
	db *gorm.DB
}

var _ port.UserReadStore = (*UserReadStore)(nil)

func NewUserReadStore(db *gorm.DB) *UserReadStore {
	return &UserReadStore{db: db}
}

func (s *UserReadStore) conn(ctx context.Context) *gorm.DB {
	// Reads normally run outside a transaction. Honouring an ambient one
	// anyway means a query issued inside a command handler sees that
	// handler's uncommitted writes, which is what an integration test needs
	// in order to assert on what it just wrote.
	return database.FromContext(ctx, s.db)
}

// userDetailSQL aggregates role names in the same statement rather than
// issuing a second query.
//
// string_agg with a FILTER, not array_agg: scanning a PostgreSQL text[] into
// Go requires a driver-specific array type, whereas a delimited string needs
// nothing. The roles_name_shape_check constraint in migration 2 restricts role
// names to [a-z0-9_-], so a comma cannot appear inside a name and the split is
// safe. That constraint and this query have to stay in step.
//
// The FILTER clause is what keeps a user with no roles from producing one row
// of NULLs; without it the LEFT JOIN would yield a single empty role name.
const userDetailSQL = `
SELECT
    u.id,
    u.email,
    u.full_name,
    u.status,
    u.email_verified_at,
    u.last_login_at,
    u.created_at,
    u.updated_at,
    COALESCE(string_agg(r.name, ',' ORDER BY r.name) FILTER (WHERE r.id IS NOT NULL), '') AS role_names
FROM users u
LEFT JOIN user_roles ur ON ur.user_id = u.id
LEFT JOIN roles r       ON r.id = ur.role_id
WHERE u.id = ? AND u.deleted_at IS NULL
GROUP BY u.id`

type userDetailRow struct {
	ID              kernel.ID  `gorm:"column:id"`
	Email           string     `gorm:"column:email"`
	FullName        string     `gorm:"column:full_name"`
	Status          string     `gorm:"column:status"`
	EmailVerifiedAt *time.Time `gorm:"column:email_verified_at"`
	LastLoginAt     *time.Time `gorm:"column:last_login_at"`
	CreatedAt       time.Time  `gorm:"column:created_at"`
	UpdatedAt       time.Time  `gorm:"column:updated_at"`
	RoleNames       string     `gorm:"column:role_names"`
}

func (s *UserReadStore) GetByID(ctx context.Context, id kernel.ID) (dto.UserDetail, error) {
	var row userDetailRow
	res := s.conn(ctx).Raw(userDetailSQL, id).Scan(&row)
	if res.Error != nil {
		return dto.UserDetail{}, fmt.Errorf("read user detail: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		// Scan does not return ErrRecordNotFound, so absence has to be
		// detected from RowsAffected. Getting this wrong returns a zero-valued
		// DTO with a 200, which is a far worse bug than a 500.
		return dto.UserDetail{}, port.ErrNotFound
	}

	return dto.UserDetail{
		ID:              row.ID,
		Email:           row.Email,
		FullName:        row.FullName,
		Status:          row.Status,
		EmailVerified:   row.EmailVerifiedAt != nil,
		EmailVerifiedAt: row.EmailVerifiedAt,
		LastLoginAt:     row.LastLoginAt,
		Roles:           splitRoleNames(row.RoleNames),
		CreatedAt:       row.CreatedAt,
		UpdatedAt:       row.UpdatedAt,
	}, nil
}

// List implements keyset pagination.
//
// The row-wise comparison `(u.created_at, u.id) < (?, ?)` is the heart of it.
// PostgreSQL evaluates it against the composite index
// users_status_created_idx (status, created_at DESC, id DESC) as a single
// range scan, so page 500 costs exactly what page 1 costs. The equivalent with
// OFFSET 10000 reads and discards ten thousand rows first.
//
// Including id as the tiebreaker is not optional: with `created_at < ?` alone,
// two users created in the same microsecond would be skipped or repeated
// depending on which side of the boundary they landed.
func (s *UserReadStore) List(ctx context.Context, f port.ListUsersFilter) ([]dto.UserListItem, error) {
	var (
		where = []string{"u.deleted_at IS NULL"}
		args  []any
	)

	if f.Status != "" {
		where = append(where, "u.status = ?")
		args = append(args, f.Status)
	}
	if f.Query != "" {
		// ILIKE with a leading wildcard is served by the GIN trigram index.
		// The pattern is a bound parameter, so the wildcards are data and
		// cannot alter the statement.
		where = append(where, "(u.full_name ILIKE ? OR u.email ILIKE ?)")
		pattern := "%" + escapeLike(f.Query) + "%"
		args = append(args, pattern, pattern)
	}
	if f.CreatedAfter != nil {
		where = append(where, "u.created_at >= ?")
		args = append(args, *f.CreatedAfter)
	}
	if f.CreatedBefore != nil {
		where = append(where, "u.created_at <= ?")
		args = append(args, *f.CreatedBefore)
	}

	descending := f.Page.Sort.Direction != kernel.SortAsc
	if f.Page.Cursor != nil {
		op := "<"
		if !descending {
			op = ">"
		}
		where = append(where, fmt.Sprintf("(u.created_at, u.id) %s (?, ?)", op))
		args = append(args, f.Page.Cursor.CreatedAt, f.Page.Cursor.ID)
	}

	direction := "DESC"
	if !descending {
		direction = "ASC"
	}

	limit := f.Page.Limit
	if limit <= 0 {
		limit = kernel.DefaultLimit
	}
	args = append(args, limit)

	// Only `direction` is interpolated, and it is one of two constants chosen
	// by a boolean — never a value derived from the request. The sort column
	// itself is fixed, because the cursor can only resume a scan on
	// (created_at, id); see query.SortableFields for why that is a deliberate
	// limit rather than an omission.
	q := fmt.Sprintf(`
SELECT u.id, u.email, u.full_name, u.status, u.created_at
FROM users u
WHERE %s
ORDER BY u.created_at %s, u.id %s
LIMIT ?`, strings.Join(where, " AND "), direction, direction)

	var rows []dto.UserListItem
	if err := s.conn(ctx).Raw(q, args...).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	return rows, nil
}

// searchSQL ranks by trigram similarity.
//
// The `%` operator (pg_trgm's "is similar to") is what makes this indexable:
// it is the operator the GIN trigram indexes answer, so it narrows the
// candidate set before anything is scored. Ordering by similarity() alone,
// with no `%` predicate, would compute a score for every row in the table and
// then sort them — correct, and unusable past a few thousand users.
//
// GREATEST over both columns means a match on either the name or the email
// ranks the row, and both columns have a trigram index for exactly that
// reason.
const searchSQL = `
SELECT
    u.id, u.email, u.full_name, u.status, u.created_at,
    GREATEST(similarity(u.full_name, @term), similarity(u.email, @term)) AS score
FROM users u
WHERE u.deleted_at IS NULL
  AND (u.full_name % @term OR u.email % @term)
ORDER BY score DESC, u.created_at DESC, u.id DESC
LIMIT @limit OFFSET @offset`

func (s *UserReadStore) Search(ctx context.Context, term string, limit, offset int) ([]dto.SearchResult, error) {
	var rows []dto.SearchResult
	err := s.conn(ctx).Raw(searchSQL,
		map[string]any{"term": term, "limit": limit, "offset": offset},
	).Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("search users: %w", err)
	}
	return rows, nil
}

// CountByStatus is a separate method so that an expensive aggregate can never
// run as a side effect of an ordinary list request. On a large table this is
// a full index scan; it belongs on a dashboard with its own cache, not on the
// hot path.
func (s *UserReadStore) CountByStatus(ctx context.Context) (map[string]int64, error) {
	const q = `
		SELECT status, COUNT(*) AS total
		FROM users
		WHERE deleted_at IS NULL
		GROUP BY status`

	var rows []struct {
		Status string `gorm:"column:status"`
		Total  int64  `gorm:"column:total"`
	}
	if err := s.conn(ctx).Raw(q).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("count users by status: %w", err)
	}

	out := make(map[string]int64, len(rows))
	for _, r := range rows {
		out[r.Status] = r.Total
	}
	return out, nil
}

func splitRoleNames(agg string) []string {
	if agg == "" {
		// An empty slice, never nil: the API must render [] rather than null.
		return []string{}
	}
	return strings.Split(agg, ",")
}

// escapeLike neutralises the LIKE metacharacters so that a user searching for
// "100%" does not match everything.
//
// This is a correctness fix, not an injection fix — the pattern is already a
// bound parameter — but an unescaped '%' in a search box is a reliable way to
// make a query scan the whole table.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}
