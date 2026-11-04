// Package containers starts real dependencies for integration tests.
//
// Testcontainers rather than a docker-compose service or a shared CI database:
//
//   - The same test command works on a laptop and in CI, with no setup step
//     and no "did you remember to start postgres?".
//   - Every run starts from a known schema, so tests cannot pass because of
//     rows a previous run left behind.
//   - Parallel branches cannot collide on one shared database.
//
// And the thing it replaces: mocking the database. A mocked repository proves
// the handler calls Save. It cannot prove the partial unique index rejects a
// duplicate, that keyset pagination is stable, or that the optimistic lock
// actually locks — which are precisely the things that break in production.
package containers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	migratepg "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	// Registers the "pgx" driver with database/sql, which the migrate driver
	// needs. GORM uses pgx directly and does not go through database/sql's
	// registry, so this import is easy to forget and fails only at runtime.
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

const postgresImage = "postgres:17-alpine"

var (
	once    sync.Once
	shared  *gorm.DB
	initErr error
)

// Postgres returns a *gorm.DB connected to a container with every migration
// applied.
//
// The container is started once per test binary (one package = one process)
// and reused. Starting a container per test would add seconds to every case
// and turn a fast suite into one nobody runs; Reset below gives each test a
// clean slate far more cheaply.
//
// It skips under -short, which is what keeps `make test` fast enough to run on
// every save while `make test-integration` runs the real thing.
func Postgres(t *testing.T) *gorm.DB {
	t.Helper()

	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	once.Do(func() {
		shared, initErr = start()
	})
	if initErr != nil {
		// Fail rather than skip. A skip here would turn "Docker is not
		// available in CI" into a green build with no integration coverage,
		// which is the worst possible outcome: silent and reassuring.
		t.Fatalf("start postgres container: %v", initErr)
	}
	return shared
}

func start() (*gorm.DB, error) {
	// A generous timeout: the first run on a cold machine has to pull the
	// image, which can take a minute on a slow link.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	container, err := tcpostgres.Run(ctx, postgresImage,
		tcpostgres.WithDatabase("backend_test"),
		tcpostgres.WithUsername("postgres"),
		tcpostgres.WithPassword("postgres"),
		tcpostgres.BasicWaitStrategies(),
		// Reusing the container across packages would make tests
		// order-dependent; let each binary own its own.
		testcontainers.WithEnv(map[string]string{"TZ": "UTC", "PGTZ": "UTC"}),
	)
	if err != nil {
		return nil, fmt.Errorf("run container: %w", err)
	}

	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return nil, fmt.Errorf("connection string: %w", err)
	}

	if err := applyMigrations(dsn); err != nil {
		return nil, err
	}

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		// Silent: a failing test prints its own diagnostics, and GORM's
		// default output buries them in a wall of SQL.
		Logger:                 gormlogger.Default.LogMode(gormlogger.Silent),
		SkipDefaultTransaction: true,
		TranslateError:         true,
	})
	if err != nil {
		return nil, fmt.Errorf("open gorm: %w", err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(10)

	return db, nil
}

// applyMigrations runs the real migration files — not an AutoMigrate, and not
// a hand-maintained test schema.
//
// This is deliberate and it is half the value of these tests: the schema under
// test is byte-for-byte the schema that will be deployed, so a missing index,
// a typo in a CHECK constraint or a migration that does not apply cleanly
// fails here rather than in production.
func applyMigrations(dsn string) error {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("open sql: %w", err)
	}
	defer sqlDB.Close()

	driver, err := migratepg.WithInstance(sqlDB, &migratepg.Config{})
	if err != nil {
		return fmt.Errorf("migrate driver: %w", err)
	}

	m, err := migrate.NewWithDatabaseInstance("file://"+migrationsDir(), "postgres", driver)
	if err != nil {
		return fmt.Errorf("migrate init: %w", err)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("migrate up: %w", err)
	}
	return nil
}

// migrationsDir locates migrations/ relative to THIS source file rather than
// the working directory, because `go test` sets the working directory to the
// package under test and that differs per package.
func migrationsDir() string {
	_, thisFile, _, _ := runtime.Caller(0)
	// <root>/test/containers/postgres.go -> <root>/migrations
	root := filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))
	return filepath.ToSlash(filepath.Join(root, "migrations"))
}

// Reset empties the mutable tables between tests.
//
// TRUNCATE, not DELETE: it is a single catalogue operation rather than a
// per-row scan, and it does not leave dead tuples for autovacuum.
//
// Note what is NOT truncated: roles and permissions are seeded by migration
// 000002 and are reference data. Wiping them would make every test that
// assigns a role set up the entire RBAC catalogue first.
func Reset(t *testing.T, db *gorm.DB) {
	t.Helper()
	const q = `TRUNCATE TABLE user_roles, refresh_tokens, outbox_messages, users CASCADE`
	if err := db.Exec(q).Error; err != nil {
		t.Fatalf("reset database: %v", err)
	}
}

// SeededRoleID returns the fixed id of a role seeded by migration 000002.
//
// The ids are constants in the migration precisely so tests, configuration and
// support scripts can name "the admin role" without a lookup.
func SeededRoleID(t *testing.T, db *gorm.DB, name string) string {
	t.Helper()
	var id string
	if err := db.Raw(`SELECT id FROM roles WHERE name = ?`, name).Scan(&id).Error; err != nil {
		t.Fatalf("look up role %q: %v", name, err)
	}
	if id == "" {
		t.Fatalf("role %q is not seeded", name)
	}
	return id
}
