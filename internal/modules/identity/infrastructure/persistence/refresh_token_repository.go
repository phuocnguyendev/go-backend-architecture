package persistence

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// constraintRefreshTokenHashUnique is the unique index on token_hash. A
// violation means two rows would share a hash, which — given 256 bits of
// CSPRNG per token — means a bug, not a collision.
const constraintRefreshTokenHashUnique = "refresh_tokens_hash_uniq"

type RefreshTokenRepository struct {
	db *gorm.DB
}

var _ domain.RefreshTokenRepository = (*RefreshTokenRepository)(nil)

func NewRefreshTokenRepository(db *gorm.DB) *RefreshTokenRepository {
	return &RefreshTokenRepository{db: db}
}

func (r *RefreshTokenRepository) conn(ctx context.Context) *gorm.DB {
	return database.FromContext(ctx, r.db)
}

// FindByHash looks a token up by its stored SHA-256.
//
// It returns revoked and expired rows as well as live ones. That is
// deliberate and load-bearing: the handler has to be able to see a revoked row
// in order to recognise a replay. A repository that filtered them out — the
// obvious "WHERE revoked_at IS NULL" that looks like a sensible default —
// would turn every reuse attempt into an ordinary "token not found" and make
// the attack invisible.
func (r *RefreshTokenRepository) FindByHash(ctx context.Context, hash domain.RefreshTokenHash) (*domain.RefreshToken, error) {
	var m refreshTokenRow
	err := r.conn(ctx).
		Where("token_hash = ?", hash.Bytes()).
		Take(&m).Error
	if err != nil {
		if database.IsNotFound(err) {
			return nil, domain.ErrRefreshTokenNotFound
		}
		return nil, fmt.Errorf("find refresh token: %w", err)
	}
	return refreshTokenToDomain(m)
}

// insertSQL is written out rather than built by GORM for one reason: the
// explicit ?::inet cast. Everything else about this statement is ordinary.
const insertRefreshTokenSQL = `
INSERT INTO refresh_tokens
    (id, user_id, family_id, token_hash, expires_at, revoked_at,
     replaced_by, user_agent, ip_address, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?::inet, ?)`

// Create persists a newly issued token.
//
// It must run inside the caller's transaction. On login that transaction also
// carries the last_login_at update and the outbox events, so either the user
// is recorded as having signed in and has a session, or neither happened.
func (r *RefreshTokenRepository) Create(ctx context.Context, token *domain.RefreshToken) error {
	if err := database.RequireTransaction(ctx, "create refresh token"); err != nil {
		return err
	}
	return r.insert(ctx, token)
}

func (r *RefreshTokenRepository) insert(ctx context.Context, token *domain.RefreshToken) error {
	meta := token.Meta()
	err := r.conn(ctx).Exec(insertRefreshTokenSQL,
		token.ID(),
		token.UserID(),
		token.FamilyID(),
		token.Hash().Bytes(),
		token.ExpiresAt(),
		token.RevokedAt(),
		nullableID(token.ReplacedBy()),
		nullableString(meta.UserAgent),
		nullableString(meta.IPAddress),
		token.CreatedAt(),
	).Error
	if err != nil {
		if database.IsUniqueViolation(err, constraintRefreshTokenHashUnique) {
			// 256 bits of CSPRNG do not collide. This is a bug — the same
			// token being inserted twice — and must be loud.
			return fmt.Errorf("duplicate refresh token hash: %w", err)
		}
		return fmt.Errorf("insert refresh token: %w", err)
	}
	return nil
}

// consumeSQL is the conditional update that makes reuse detection work.
//
// `AND revoked_at IS NULL` is the entire mechanism. Two refreshes presenting
// the same token both pass the in-memory check in the handler — they read the
// row before either wrote — and both arrive here. PostgreSQL serialises the
// two UPDATEs on the row lock, the first one matches, and the second sees
// revoked_at already set and matches nothing. Zero rows affected is therefore
// not an error condition to log and ignore; it is the signal that someone is
// replaying a token.
const consumeRefreshTokenSQL = `
UPDATE refresh_tokens
   SET revoked_at = ?, replaced_by = ?
 WHERE id = ? AND revoked_at IS NULL`

// Rotate consumes a token and inserts its successor atomically.
//
// Both writes are in the caller's transaction. Splitting them would leave two
// failure modes that only appear under load: a revoked token with no
// successor logs the user out at random, and two live tokens in one family
// make the next legitimate refresh look like an attack and destroy the
// session.
func (r *RefreshTokenRepository) Rotate(ctx context.Context, consumed, successor *domain.RefreshToken) error {
	if err := database.RequireTransaction(ctx, "rotate refresh token"); err != nil {
		return err
	}

	res := r.conn(ctx).Exec(consumeRefreshTokenSQL,
		consumed.RevokedAt(), successor.ID(), consumed.ID())
	if res.Error != nil {
		return fmt.Errorf("consume refresh token: %w", res.Error)
	}
	if res.RowsAffected == 0 {
		// Someone else consumed this token between our read and our write.
		return domain.ErrRefreshTokenReuse
	}

	return r.insert(ctx, successor)
}

// RevokeFamily ends a whole session in one statement.
//
// Partial by design: `AND revoked_at IS NULL` means an already-revoked family
// costs nothing and keeps each row's original revocation timestamp, which is
// what an incident reconstruction needs. It also matches the partial index
// refresh_tokens_family_live_idx, so the statement stays an index scan however
// long the user's session history grows.
func (r *RefreshTokenRepository) RevokeFamily(ctx context.Context, familyID kernel.ID, now time.Time) error {
	if err := database.RequireTransaction(ctx, "revoke refresh token family"); err != nil {
		return err
	}
	err := r.conn(ctx).Exec(
		`UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`,
		now, familyID,
	).Error
	if err != nil {
		return fmt.Errorf("revoke refresh token family: %w", err)
	}
	return nil
}

func refreshTokenToDomain(m refreshTokenRow) (*domain.RefreshToken, error) {
	token, err := domain.RehydrateRefreshToken(domain.RehydrateRefreshTokenParams{
		ID:         m.ID,
		UserID:     m.UserID,
		FamilyID:   m.FamilyID,
		TokenHash:  m.TokenHash,
		ExpiresAt:  m.ExpiresAt,
		RevokedAt:  m.RevokedAt,
		ReplacedBy: m.ReplacedBy,
		UserAgent:  deref(m.UserAgent),
		IPAddress:  deref(m.IPAddress),
		CreatedAt:  m.CreatedAt,
	})
	if err != nil {
		// A row whose hash is not 32 bytes cannot have been written by this
		// code, and the table's CHECK should have made it impossible. Refusing
		// to authenticate against it is the only safe reading.
		if errors.Is(err, domain.ErrRefreshTokenInvalid) {
			return nil, fmt.Errorf("corrupt refresh token row %s: %w", m.ID, err)
		}
		return nil, err
	}
	return token, nil
}

func nullableID(id *kernel.ID) any {
	if id == nil {
		return nil
	}
	return *id
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
