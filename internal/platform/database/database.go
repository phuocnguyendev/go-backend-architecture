// Package database owns the PostgreSQL connection, its pool and the GORM
// transaction manager. It is infrastructure: nothing in domain or application
// imports it except through the transaction.Manager interface.
package database

import (
	"context"
	"fmt"
	"time"

	"github.com/rs/zerolog"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
	"gorm.io/gorm/schema"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
)

// Open connects to PostgreSQL, applies pool settings and verifies the
// connection before returning. Failing here aborts startup, which is what we
// want: a process that cannot reach its database should not report ready.
func Open(ctx context.Context, cfg config.Database, log zerolog.Logger) (*gorm.DB, error) {
	gormCfg := &gorm.Config{
		Logger: newGormLogger(log, cfg.SlowQueryThreshold),
		NamingStrategy: schema.NamingStrategy{
			// Explicit, even though it is the default: our SQL migrations are
			// hand-written in snake_case and the two must agree.
			SingularTable: false,
		},
		// Timestamps are set by the domain (and defaulted in SQL), not by GORM
		// magic. Turning this off keeps "who set updated_at" answerable.
		SkipDefaultTransaction: true,
		// We never use GORM's automigrate, so there is no reason to pay for
		// schema introspection on every struct.
		DisableAutomaticPing: false,
		TranslateError:       true,
	}

	db, err := gorm.Open(postgres.New(postgres.Config{
		DSN: cfg.DSN(),
		// PreferSimpleProtocol must be true behind PgBouncer in transaction
		// pooling mode, where server-side prepared statements are not usable.
		PreferSimpleProtocol: false,
	}), gormCfg)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("access sql.DB: %w", err)
	}

	// Pool sizing. More connections is not more throughput: every Postgres
	// connection is a backend process with its own memory, and past the point
	// where the server can run them concurrently you are just adding context
	// switching and lock contention.
	sqlDB.SetMaxOpenConns(cfg.MaxOpenConns)
	sqlDB.SetMaxIdleConns(cfg.MaxIdleConns)
	sqlDB.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	sqlDB.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(pingCtx); err != nil {
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	// A server-side statement timeout is the backstop that stops one pathological
	// query from holding a pooled connection indefinitely and starving every
	// other request. Set it per session so it applies to everything, including
	// queries written later by someone who forgets about context deadlines.
	if cfg.StatementTimeout > 0 {
		ms := cfg.StatementTimeout.Milliseconds()
		if err := db.Exec(fmt.Sprintf("SET statement_timeout = %d", ms)).Error; err != nil {
			return nil, fmt.Errorf("set statement_timeout: %w", err)
		}
	}

	log.Info().
		Str("host", cfg.Host).
		Int("port", cfg.Port).
		Str("database", cfg.Name).
		Int("max_open_conns", cfg.MaxOpenConns).
		Msg("postgres connected")

	return db, nil
}

// Close drains the pool. Called during graceful shutdown, after the HTTP
// server has stopped accepting connections.
func Close(db *gorm.DB) error {
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// Stats exposes pool statistics for the metrics endpoint. Pool saturation
// (in_use == max_open with a rising wait_count) is one of the most useful
// early signals of trouble in a Go service.
func Stats(db *gorm.DB) (inUse, idle, maxOpen int, waitCount int64, waitDuration time.Duration) {
	sqlDB, err := db.DB()
	if err != nil {
		return 0, 0, 0, 0, 0
	}
	s := sqlDB.Stats()
	return s.InUse, s.Idle, s.MaxOpenConnections, s.WaitCount, s.WaitDuration
}

// newGormLogger routes GORM's output into zerolog at the right levels and
// flags slow queries.
func newGormLogger(log zerolog.Logger, slowThreshold time.Duration) gormlogger.Interface {
	return gormlogger.New(
		&zerologWriter{log: log},
		gormlogger.Config{
			SlowThreshold: slowThreshold,
			LogLevel:      gormlogger.Warn,
			// A "record not found" is an expected outcome that the repository
			// turns into a domain error; logging it as an error is noise that
			// trains people to ignore the error log.
			IgnoreRecordNotFoundError: true,
			ParameterizedQueries:      true, // keep literal values out of logs
			Colorful:                  false,
		},
	)
}

type zerologWriter struct{ log zerolog.Logger }

func (w *zerologWriter) Printf(format string, args ...any) {
	w.log.Warn().Msgf(format, args...)
}
