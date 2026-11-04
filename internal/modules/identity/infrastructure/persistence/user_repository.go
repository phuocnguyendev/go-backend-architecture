package persistence

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// Constraint names, matched when translating a driver error into a domain
// error. They are referenced by name rather than by SQLSTATE alone so that
// adding a second unique index later cannot silently change which domain error
// a violation produces.
const (
	constraintUserEmailUnique = "users_email_active_uniq"
	constraintUserRoleFK      = "user_roles_role_fkey"
)

type UserRepository struct {
	db *gorm.DB
}

var _ domain.UserRepository = (*UserRepository)(nil)

func NewUserRepository(db *gorm.DB) *UserRepository {
	return &UserRepository{db: db}
}

// conn returns the ambient transaction if the caller opened one, otherwise the
// pool. This single line is what lets every method below work identically
// inside a command handler's transaction and standalone in a test, with no
// flag and no duplicated code path.
func (r *UserRepository) conn(ctx context.Context) *gorm.DB {
	return database.FromContext(ctx, r.db)
}

func (r *UserRepository) FindByID(ctx context.Context, id kernel.ID) (*domain.User, error) {
	var m userRow
	// The soft-delete filter is written out rather than inherited from
	// gorm.DeletedAt: a reviewer can see it, and a reader does not have to
	// know that a struct tag is modifying this query.
	err := r.conn(ctx).
		Where("id = ? AND deleted_at IS NULL", id).
		Take(&m).Error
	if err != nil {
		if database.IsNotFound(err) {
			return nil, domain.ErrUserNotFound
		}
		return nil, fmt.Errorf("find user by id: %w", err)
	}

	roleIDs, err := r.roleIDs(ctx, id)
	if err != nil {
		return nil, err
	}
	return toDomain(m, roleIDs), nil
}

func (r *UserRepository) FindByEmail(ctx context.Context, email domain.Email) (*domain.User, error) {
	var m userRow
	// Equality on the already-lowercased column, so this uses
	// users_email_active_uniq directly. Note what is NOT here: lower(email) =
	// lower(?), which would defeat the index and force a sequential scan on
	// the login path.
	err := r.conn(ctx).
		Where("email = ? AND deleted_at IS NULL", email.String()).
		Take(&m).Error
	if err != nil {
		if database.IsNotFound(err) {
			return nil, domain.ErrUserNotFound
		}
		return nil, fmt.Errorf("find user by email: %w", err)
	}

	roleIDs, err := r.roleIDs(ctx, m.ID)
	if err != nil {
		return nil, err
	}
	return toDomain(m, roleIDs), nil
}

func (r *UserRepository) ExistsByEmail(ctx context.Context, email domain.Email, excludeID *kernel.ID) (bool, error) {
	q := r.conn(ctx).
		Model(&userRow{}).
		Where("email = ? AND deleted_at IS NULL", email.String())
	if excludeID != nil {
		q = q.Where("id <> ?", *excludeID)
	}

	// SELECT 1 ... LIMIT 1 rather than COUNT(*): we only need existence, and
	// an index-only probe stops at the first match.
	var found int
	err := q.Select("1").Limit(1).Scan(&found).Error
	if err != nil {
		return false, fmt.Errorf("check email existence: %w", err)
	}
	return found == 1, nil
}

// Save inserts a new aggregate or updates an existing one with optimistic
// locking.
func (r *UserRepository) Save(ctx context.Context, user *domain.User) error {
	// Writing the aggregate and replacing its role assignments must be atomic.
	// Requiring the caller to have opened a transaction is better than opening
	// one here: the handler's transaction also covers the outbox append, and a
	// repository that opens its own would quietly break that guarantee.
	if err := database.RequireTransaction(ctx, "UserRepository.Save"); err != nil {
		return err
	}

	if user.IsNew() {
		return r.insert(ctx, user)
	}
	return r.update(ctx, user)
}

func (r *UserRepository) insert(ctx context.Context, user *domain.User) error {
	m := toModel(user)
	if err := r.conn(ctx).Create(&m).Error; err != nil {
		// The pre-check in UniqueEmailPolicy can lose a race; this is the
		// authoritative guard. Translating the index violation means the
		// caller handles one error whether it lost the race or not.
		if database.IsUniqueViolation(err, constraintUserEmailUnique) {
			return domain.ErrEmailInUse
		}
		return fmt.Errorf("insert user: %w", err)
	}

	// Unconditional on insert: the row is new, so the DELETE matches nothing
	// and the INSERT is the first grant.
	if err := r.replaceRoles(ctx, user); err != nil {
		return err
	}
	user.MarkPersisted(m.Version)
	return nil
}

func (r *UserRepository) update(ctx context.Context, user *domain.User) error {
	m := toModel(user)
	next := m.Version + 1

	// The optimistic lock. The WHERE clause asserts the version that was read
	// at the start of this transaction; if another writer committed in the
	// meantime, zero rows match.
	//
	// An explicit column map rather than Updates(&struct): GORM skips zero
	// values when updating from a struct, so `failed_logins = 0` after a
	// successful login would be silently dropped. That class of bug is
	// invisible in review and obvious only in production.
	res := r.conn(ctx).
		Model(&userRow{}).
		Where("id = ? AND version = ?", m.ID, m.Version).
		Updates(map[string]any{
			"email":             m.Email,
			"email_verified_at": m.EmailVerifiedAt,
			"password_hash":     m.PasswordHash,
			"full_name":         m.FullName,
			"status":            m.Status,
			"failed_logins":     m.FailedLogins,
			"last_login_at":     m.LastLoginAt,
			"version":           next,
			"updated_at":        m.UpdatedAt,
			"deleted_at":        m.DeletedAt,
		})
	if res.Error != nil {
		if database.IsUniqueViolation(res.Error, constraintUserEmailUnique) {
			return domain.ErrEmailInUse
		}
		return fmt.Errorf("update user: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		// Zero rows means either the version moved or the row is gone. Both
		// are "someone else changed this underneath you", and both must be an
		// error: returning nil here would be the classic silent lost update,
		// where the caller is told the save succeeded and it did not.
		return domain.ErrVersionConflict
	}

	// Only when the aggregate says roles actually changed.
	//
	// replaceRoles deletes and re-inserts, stamping a new granted_at. Running
	// it on every update would mean each login rewrites the user's role rows,
	// so the column that should answer "when was this privilege granted"
	// would instead answer "when did this user last sign in" — and the
	// original grant time would be unrecoverable. It is also a pointless
	// write to the join table on the hottest write path in the system.
	if user.RolesChanged() {
		if err := r.replaceRoles(ctx, user); err != nil {
			return err
		}
	}
	user.MarkPersisted(next)
	return nil
}

// SoftDelete persists a deletion the aggregate has already applied. It is a
// normal UPDATE under the same optimistic lock, which is exactly why soft
// delete needs no special path.
func (r *UserRepository) SoftDelete(ctx context.Context, user *domain.User) error {
	if err := database.RequireTransaction(ctx, "UserRepository.SoftDelete"); err != nil {
		return err
	}
	return r.update(ctx, user)
}

// replaceRoles makes the join table match the aggregate.
//
// Delete-then-insert rather than a diff: the sets involved are tiny (bounded
// by MaxRolesPerUser), both run inside the caller's transaction, and computing
// a minimal diff would be more code that can be wrong for no measurable gain.
func (r *UserRepository) replaceRoles(ctx context.Context, user *domain.User) error {
	conn := r.conn(ctx)

	if err := conn.Where("user_id = ?", user.ID()).
		Delete(&userRoleRow{}).Error; err != nil {
		return fmt.Errorf("clear user roles: %w", err)
	}

	rows := toUserRoleRows(user, user.UpdatedAt())
	if len(rows) == 0 {
		return nil
	}

	// DO NOTHING on conflict guards against a duplicate slipping through; the
	// aggregate already de-duplicates, so this is belt and braces rather than
	// load-bearing.
	if err := conn.Clauses(clause.OnConflict{DoNothing: true}).
		Create(&rows).Error; err != nil {
		if database.IsForeignKeyViolation(err, constraintUserRoleFK) {
			// A role id that does not exist. The command handler normally
			// catches this with FindByIDs; this covers the race where a role
			// is deleted between that check and this insert.
			return domain.ErrRoleNotFound
		}
		return fmt.Errorf("assign user roles: %w", err)
	}
	return nil
}

func (r *UserRepository) roleIDs(ctx context.Context, userID kernel.ID) ([]kernel.ID, error) {
	var ids []kernel.ID
	err := r.conn(ctx).
		Model(&userRoleRow{}).
		Where("user_id = ?", userID).
		Order("role_id").
		Pluck("role_id", &ids).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("load user roles: %w", err)
	}
	return ids, nil
}
