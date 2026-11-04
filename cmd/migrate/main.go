// Command migrate applies database migrations.
//
// It is a separate binary on purpose. Migrations run as a pre-deploy job, once,
// while the API runs as N replicas. If the API migrated on boot:
//
//   - every replica would race for the advisory lock on every rollout;
//   - a bad migration would crash-loop the entire service instead of failing
//     one job and leaving the previous version serving traffic;
//   - rollback would mean rolling back code and schema together, which is
//     exactly what the expand/contract pattern is designed to avoid.
//
// Usage:
//
//	migrate up                 apply all pending migrations
//	migrate down 1             roll back one (development only)
//	migrate version            print current version and dirty state
//	migrate force <version>    clear a dirty state after manual repair
package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "migrate: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: migrate <up|down|version|force> [arg]")
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	// A dedicated connection string with sslmode carried over from config; the
	// migrate driver takes a URL rather than a DSN.
	url := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=%s&x-migrations-table=schema_migrations",
		cfg.Database.User,
		cfg.Database.Password.Reveal(),
		cfg.Database.Host,
		cfg.Database.Port,
		cfg.Database.Name,
		cfg.Database.SSLMode,
	)

	path := os.Getenv("MIGRATIONS_PATH")
	if path == "" {
		path = "migrations"
	}

	m, err := migrate.New("file://"+path, url)
	if err != nil {
		return fmt.Errorf("open migrator: %w", err)
	}
	defer func() {
		srcErr, dbErr := m.Close()
		if srcErr != nil {
			fmt.Fprintf(os.Stderr, "close source: %v\n", srcErr)
		}
		if dbErr != nil {
			fmt.Fprintf(os.Stderr, "close database: %v\n", dbErr)
		}
	}()

	switch cmd := os.Args[1]; cmd {
	case "up":
		if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
			return err
		}
		return printVersion(m)

	case "down":
		// Guard rail: down migrations are a development tool. In production
		// you roll forward, because a down migration that drops a column
		// destroys data that the previous release cannot restore.
		if cfg.App.Environment.IsProduction() {
			return errors.New("refusing to run down migrations in production; roll forward instead")
		}
		steps := 1
		if len(os.Args) > 2 {
			n, err := strconv.Atoi(os.Args[2])
			if err != nil {
				return fmt.Errorf("invalid step count %q", os.Args[2])
			}
			steps = n
		}
		if err := m.Steps(-steps); err != nil && !errors.Is(err, migrate.ErrNoChange) {
			return err
		}
		return printVersion(m)

	case "version":
		return printVersion(m)

	case "force":
		// Only for clearing a dirty flag after a human has verified the actual
		// schema state. Never scripted.
		if len(os.Args) < 3 {
			return errors.New("usage: migrate force <version>")
		}
		v, err := strconv.Atoi(os.Args[2])
		if err != nil {
			return fmt.Errorf("invalid version %q", os.Args[2])
		}
		if err := m.Force(v); err != nil {
			return err
		}
		return printVersion(m)

	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func printVersion(m *migrate.Migrate) error {
	v, dirty, err := m.Version()
	if errors.Is(err, migrate.ErrNilVersion) {
		fmt.Println("version: none (no migrations applied)")
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Printf("version: %d dirty: %t\n", v, dirty)
	if dirty {
		// A dirty state means a migration failed partway. Automation must stop
		// here: continuing would apply later migrations on top of an unknown
		// schema.
		return errors.New("schema is dirty; inspect the database and run 'migrate force <version>' once repaired")
	}
	return nil
}
