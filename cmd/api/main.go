// Command api runs the HTTP server.
//
// main stays deliberately thin: load config, build the container, build the
// router, run. Anything more complex belongs in internal/bootstrap, where it
// can be tested.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/phuocnguyendev/go-backend-architecture/internal/bootstrap"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
)

// Injected at build time via -ldflags. Having the version and commit in the
// logs and in /healthz is what lets you answer "which build is actually
// running" during an incident without guessing from deploy timestamps.
var (
	version = "dev"
	commit  = "none"
)

// The general API information for OpenAPI generation. `make swagger` reads
// these and the per-handler annotations in the presentation packages and
// writes api/openapi.
//
// The specification is generated from the handlers rather than hand-written
// on purpose: a hand-maintained document describes the API as it was when
// someone last remembered to update it, which is worse than no document
// because people trust it.
//
//	@title						Backend API
//	@version					1.0
//	@description				Identity and access management. All responses use a single envelope: `{"data": ...}` on success, `{"error": {"code", "message", "details"}}` on failure. Branch on `error.code`, never on `error.message` — the code is stable, the message is for humans and will change.
//	@BasePath					/api/v1
//	@schemes					https http
//
//	@securityDefinitions.apikey	BearerAuth
//	@in							header
//	@name						Authorization
//	@description				An access token from POST /auth/login, sent as `Bearer <token>`. Tokens last 15 minutes; use POST /auth/refresh before they expire. A refresh token works exactly once — presenting it twice ends the whole session.
func main() {
	if err := run(); err != nil {
		// Write to stderr and exit non-zero: at this point the logger may not
		// exist yet, and the orchestrator needs the exit code.
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()

	cfg, err := config.Load()
	if err != nil {
		// Configuration errors are reported in full and abort startup. This is
		// the fail-fast boundary: every setting is validated once, here.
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
		Msg("starting api")

	// NOTE: migrations are NOT run here. They run as a separate step in the
	// deployment pipeline (see cmd/migrate). Running them from the API means
	// every replica races for the migration lock on every rollout, and a
	// failed migration takes down the whole service instead of one job.

	router, err := bootstrap.NewRouter(container, bootstrap.Modules(container)...)
	if err != nil {
		return fmt.Errorf("build router: %w", err)
	}

	health := bootstrap.NewHealthChecker(container)

	return bootstrap.Run(ctx, container, router, health)
}
