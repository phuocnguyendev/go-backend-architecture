// Package bootstrap is the composition root.
//
// This is the ONLY package allowed to know every concrete type in the system.
// Everywhere else, a dependency arrives through an interface parameter on a
// constructor. That is the whole dependency-injection strategy: no container
// library, no reflection, no code generation — just constructors called in
// order, checked by the compiler.
//
// The payoff is that one file answers "what is this process actually made of",
// and a missing or mis-wired dependency is a build failure rather than a
// runtime panic on the first request that needs it.
package bootstrap

import (
	"context"
	"errors"
	"fmt"

	"github.com/rs/zerolog"
	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/cache"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/logger"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/telemetry"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
)

// Container holds the long-lived infrastructure shared by every module.
//
// Note what is NOT here: repositories, handlers, services. Those belong to
// their module and are built by that module's constructor. The container
// carries only what is genuinely shared, which keeps it from degenerating into
// a global service locator.
type Container struct {
	Config  *config.Config
	Logger  zerolog.Logger
	DB      *gorm.DB
	Cache   *cache.Client
	Tx      transaction.Manager
	Metrics *telemetry.Metrics
	Tracing *telemetry.Provider
}

// NewContainer builds infrastructure in dependency order and fails fast.
//
// Every step returns an error rather than logging and continuing. A process
// that boots without its database and starts answering readiness probes is
// worse than one that crash-loops visibly.
func NewContainer(ctx context.Context, cfg *config.Config) (*Container, error) {
	log := logger.New(
		cfg.App.Name,
		cfg.App.Version,
		string(cfg.App.Environment),
		cfg.App.Debug,
		cfg.App.Environment.IsLocal(),
	)

	tracing, err := telemetry.Init(ctx, *cfg)
	if err != nil {
		return nil, fmt.Errorf("init telemetry: %w", err)
	}

	db, err := database.Open(ctx, cfg.Database, log)
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}

	redisClient, err := cache.Open(ctx, cfg.Redis, log)
	if err != nil {
		// Redis being unreachable at startup IS fatal, even though a runtime
		// failure is not. Booting without it would silently disable rate
		// limiting, which is a security control.
		return nil, fmt.Errorf("connect redis: %w", err)
	}

	return &Container{
		Config:  cfg,
		Logger:  log,
		DB:      db,
		Cache:   redisClient,
		Tx:      database.NewTxManager(db),
		Metrics: telemetry.NewMetrics(cfg.App.Name),
		Tracing: tracing,
	}, nil
}

// Close releases infrastructure in reverse order of construction. It is called
// after the HTTP server has drained, so nothing is still using these handles.
//
// errors.Join rather than early return: a failure closing Redis must not stop
// us from flushing traces.
func (c *Container) Close(ctx context.Context) error {
	var errs []error
	if c.Cache != nil {
		errs = append(errs, c.Cache.Close())
	}
	if c.DB != nil {
		errs = append(errs, database.Close(c.DB))
	}
	if c.Tracing != nil {
		errs = append(errs, c.Tracing.Shutdown(ctx))
	}
	return errors.Join(errs...)
}
