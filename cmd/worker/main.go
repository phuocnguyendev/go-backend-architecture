// Command worker runs the background processes: the outbox relay, and
// whatever else later needs to run off the request path.
//
// It is a separate binary from the API, built from the same packages and the
// same configuration. Separate because the two have different failure modes
// and different scaling pressures — the API scales with requests, the relay
// with events, and a broker outage must not be able to stop someone logging
// in. Same packages because a worker with its own config loader and its own
// adapters is how the two drift apart until a release only works if you
// remember to change both.
//
// main stays thin for the same reason as cmd/api: everything interesting
// belongs in internal/bootstrap, where it can be tested.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/phuocnguyendev/go-backend-architecture/internal/bootstrap"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
)

// Injected at build time via -ldflags, so "which build is actually running"
// is answerable from the logs during an incident rather than guessed from
// deploy timestamps.
var (
	version = "dev"
	commit  = "none"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if version != "dev" {
		cfg.App.Version = version
	}

	container, err := bootstrap.NewContainer(ctx, cfg)
	if err != nil {
		return fmt.Errorf("build container: %w", err)
	}

	container.Logger.Info().
		Str("commit", commit).
		Str("env", string(cfg.App.Environment)).
		Bool("broker_enabled", cfg.RabbitMQ.Enabled).
		Msg("starting worker")

	// The worker does not run migrations either. Schema changes are a
	// pipeline step; a worker that migrated on boot would race the API's
	// replicas for the lock and make rollout order load-bearing.
	return bootstrap.RunWorker(ctx, container)
}
