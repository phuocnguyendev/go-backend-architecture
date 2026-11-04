package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/rs/zerolog"
)

// Run starts the public and admin servers and blocks until the process is
// asked to stop, then shuts everything down in the correct order.
//
// Shutdown order is the part people get wrong, and the cost is 502s on every
// deploy. The sequence here is:
//
//  1. SIGTERM arrives.
//  2. Readiness starts failing. The load balancer notices and stops sending
//     new requests, but we keep serving the ones already in flight.
//  3. Wait a beat for the load balancer to actually react — removal is not
//     instantaneous, and closing the listener before it happens is exactly
//     what produces the 502s.
//  4. Stop accepting connections and drain in-flight requests.
//  5. Close infrastructure and flush traces.
func Run(ctx context.Context, c *Container, handler http.Handler, health *HealthChecker) error {
	cfg := c.Config
	log := c.Logger

	public := &http.Server{
		Addr:    net.JoinHostPort(cfg.HTTP.Host, strconv.Itoa(cfg.HTTP.Port)),
		Handler: handler,
		// These three timeouts are the difference between a server that
		// survives a hostile client and one that does not. Without
		// ReadHeaderTimeout, a slow-loris client holds a goroutine and a file
		// descriptor indefinitely.
		ReadTimeout:       cfg.HTTP.ReadTimeout,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      cfg.HTTP.WriteTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
		MaxHeaderBytes:    1 << 20,
	}

	admin := &http.Server{
		Addr:              net.JoinHostPort(cfg.HTTP.Host, strconv.Itoa(cfg.HTTP.AdminPort)),
		Handler:           NewAdminRouter(c, health),
		ReadHeaderTimeout: 5 * time.Second,
	}

	// NotifyContext cancels on SIGINT/SIGTERM. SIGTERM is what orchestrators
	// send; SIGINT is Ctrl-C locally.
	runCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	StartPoolMetricsCollector(runCtx, c)

	errCh := make(chan error, 2)

	go func() {
		log.Info().Str("addr", public.Addr).Msg("http server listening")
		if err := public.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("public server: %w", err)
		}
	}()

	go func() {
		log.Info().Str("addr", admin.Addr).Msg("admin server listening")
		if err := admin.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	select {
	case err := <-errCh:
		// A listener failed to bind: nothing to drain, fail loudly.
		return err
	case <-runCtx.Done():
		log.Info().Msg("shutdown signal received; draining")
	}

	return shutdown(context.WithoutCancel(ctx), c, public, admin, health, log)
}

func shutdown(
	ctx context.Context,
	c *Container,
	public, admin *http.Server,
	health *HealthChecker,
	log zerolog.Logger,
) error {
	// Step 2: fail readiness while still serving.
	health.BeginDraining()

	// Step 3: give the load balancer time to take this instance out of
	// rotation. Two seconds covers the usual 1s probe period plus jitter.
	// Skipping this is the single most common cause of deploy-time 502s.
	time.Sleep(2 * time.Second)

	shutdownCtx, cancel := context.WithTimeout(ctx, c.Config.HTTP.ShutdownTimeout)
	defer cancel()

	// Step 4: stop accepting, drain in-flight.
	var errs []error
	if err := public.Shutdown(shutdownCtx); err != nil {
		// Timed out with requests still running. Force the close so the
		// process can exit rather than being SIGKILLed.
		log.Error().Err(err).Msg("graceful shutdown timed out; forcing close")
		errs = append(errs, public.Close())
	}
	if err := admin.Shutdown(shutdownCtx); err != nil {
		errs = append(errs, admin.Close())
	}

	// Step 5: close infrastructure last, so nothing in flight loses its
	// database connection mid-transaction.
	if err := c.Close(shutdownCtx); err != nil {
		errs = append(errs, err)
	}

	log.Info().Msg("shutdown complete")
	return errors.Join(errs...)
}
