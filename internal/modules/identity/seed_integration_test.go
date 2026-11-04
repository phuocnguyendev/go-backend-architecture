package identity_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/infrastructure/security"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/test/containers"
)

const seedPassword = "CorrectHorse7Battery"

func authConfig() config.Auth {
	return config.Auth{
		JWTSecret:       config.NewSecret("test-signing-key-at-least-32-bytes-long"),
		Issuer:          "backend-test",
		Audience:        "backend-api-test",
		AccessTokenTTL:  15 * time.Minute,
		RefreshTokenTTL: 720 * time.Hour,
		// Weak on purpose: Argon2's correctness is tested in the security
		// package, and 64MB per seeded account is pure overhead here.
		Argon2Memory:      8192,
		Argon2Iterations:  1,
		Argon2Parallelism: 1,
		Argon2SaltLength:  16,
		Argon2KeyLength:   32,
		MinPasswordLength: 12,
		MaxPasswordLength: 128,
	}
}

func seedModule(t *testing.T) (*identity.Module, *gorm.DB) {
	t.Helper()
	db := containers.Postgres(t)
	containers.Reset(t, db)

	return identity.New(identity.Deps{
		DB:   db,
		Tx:   database.NewTxManager(db),
		Auth: authConfig(),
	}), db
}

func adminSeed() identity.AdminSeed {
	return identity.AdminSeed{
		Email:    "admin@example.com",
		FullName: "Platform Administrator",
		Password: seedPassword,
		RoleName: "admin",
	}
}

func TestSeedAdmin_CreatesAnActiveAdministrator(t *testing.T) {
	m, db := seedModule(t)

	result, err := m.SeedAdmin(context.Background(), adminSeed())
	require.NoError(t, err)
	assert.True(t, result.Created)

	var row struct {
		Email  string `gorm:"column:email"`
		Status string `gorm:"column:status"`
		Roles  string `gorm:"column:roles"`
	}
	require.NoError(t, db.Raw(`
		SELECT u.email, u.status,
		       COALESCE(string_agg(r.name, ','), '') AS roles
		  FROM users u
		  LEFT JOIN user_roles ur ON ur.user_id = u.id
		  LEFT JOIN roles r ON r.id = ur.role_id
		 WHERE u.id = ?
		 GROUP BY u.id`, result.UserID).Scan(&row).Error)

	assert.Equal(t, "admin@example.com", row.Email)
	// Activated directly — the one thing this path does that no HTTP request
	// can. A pending account cannot sign in and there is nobody to verify its
	// address, so a pending first administrator would be useless.
	assert.Equal(t, string(domain.StatusActive), row.Status)
	assert.Equal(t, "admin", row.Roles)
}

func TestSeedAdmin_ProducesAHashLoginCanVerify(t *testing.T) {
	m, db := seedModule(t)

	result, err := m.SeedAdmin(context.Background(), adminSeed())
	require.NoError(t, err)

	var encoded string
	require.NoError(t, db.Raw(
		`SELECT password_hash FROM users WHERE id = ?`, result.UserID).Scan(&encoded).Error)

	stored, err := domain.NewPasswordHash(encoded)
	require.NoError(t, err)

	hasher := security.NewArgon2Hasher(security.Argon2ParamsFromConfig(authConfig()))
	ok, _, err := hasher.Verify(stored, seedPassword)
	require.NoError(t, err)

	// This is the assertion that justifies routing the seed through the same
	// repositories and the same hasher as a real signup. A seeding path with
	// its own INSERT is how a deployment ends up with exactly one account
	// whose hash format the login code does not accept — discovered at the
	// worst possible moment, by the person trying to log in for the first
	// time.
	assert.True(t, ok)
}

func TestSeedAdmin_IsIdempotent(t *testing.T) {
	m, _ := seedModule(t)
	ctx := context.Background()

	first, err := m.SeedAdmin(ctx, adminSeed())
	require.NoError(t, err)
	require.True(t, first.Created)

	second, err := m.SeedAdmin(ctx, adminSeed())
	require.NoError(t, err)

	// A pipeline step that fails on a re-run is a step people disable.
	assert.False(t, second.Created)
	assert.Equal(t, first.UserID, second.UserID)
}

func TestSeedAdmin_HoldsTheAdminToTheSamePasswordPolicy(t *testing.T) {
	m, db := seedModule(t)

	seed := adminSeed()
	seed.Password = "short"

	_, err := m.SeedAdmin(context.Background(), seed)
	// An administrator exempted from the password rules is the account an
	// attacker goes for first.
	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrWeakPassword)

	var count int64
	require.NoError(t, db.Raw(`SELECT count(*) FROM users`).Scan(&count).Error)
	assert.Zero(t, count)
}

func TestSeedAdmin_UnknownRoleWritesNothing(t *testing.T) {
	m, db := seedModule(t)

	seed := adminSeed()
	seed.RoleName = "does-not-exist"

	_, err := m.SeedAdmin(context.Background(), seed)
	require.Error(t, err)
	assert.ErrorIs(t, err, domain.ErrRoleNotFound)

	// All-or-nothing: an administrator created without their role would be an
	// account that exists, can sign in, and can do nothing — which looks
	// exactly like a permissions bug.
	var count int64
	require.NoError(t, db.Raw(`SELECT count(*) FROM users`).Scan(&count).Error)
	assert.Zero(t, count)
}

func TestSeedAdmin_EmitsItsEventsThroughTheOutbox(t *testing.T) {
	m, db := seedModule(t)

	_, err := m.SeedAdmin(context.Background(), adminSeed())
	require.NoError(t, err)

	var events []string
	require.NoError(t, db.Raw(
		`SELECT event_type FROM outbox_messages ORDER BY event_type`).Scan(&events).Error)

	// The seed goes through the outbox like any other write, so a consumer
	// that provisions resources per user sees the first administrator too
	// rather than silently skipping the one account that was created
	// differently.
	assert.Contains(t, events, domain.EventUserCreated)
}
