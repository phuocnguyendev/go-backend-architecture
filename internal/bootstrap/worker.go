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

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/messaging"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/outbox"
)

// RunWorker runs the background process: the outbox relay, plus an admin
// server for probes and metrics.
//
// A separate process from the API, not a goroutine inside it, and the reason
// is operational rather than architectural. They have different failure modes
// and different scaling pressures: the API scales with request volume, the
// relay with event volume, and a broker outage should degrade background
// publishing without touching the ability to serve a login. Co-locating them
// means every API replica also opens a broker connection and competes for the
// same outbox rows — which works, and then stops working at exactly the moment
// you least want to be refactoring.
//
// It is the SAME binary set and the same Container as the API. One
// configuration struct, one set of adapters, one composition root. A worker
// with its own config loader is how the two drift until a deploy only works
// if you remember to change both.
func RunWorker(ctx context.Context, c *Container) error {
	log := c.Logger.With().Str("process", "worker").Logger()

	publisher, err := newPublisher(c, log)
	if err != nil {
		return err
	}
	defer func() {
		if err := publisher.Close(); err != nil {
			log.Error().Err(err).Msg("closing publisher")
		}
	}()

	relay := outbox.New(c.DB, c.Tx, publisher, outbox.Config{
		Exchange:     c.Config.RabbitMQ.Exchange,
		PollInterval: c.Config.RabbitMQ.OutboxPollInterval,
		BatchSize:    c.Config.RabbitMQ.OutboxBatchSize,
	}, log, c.Metrics)

	health := NewHealthChecker(c)

	admin := &http.Server{
		// The worker serves no public traffic, so it binds only the admin
		// port. Probes and metrics still matter: a relay that has silently
		// stopped is invisible without them, and "the outbox stopped moving
		// three days ago" is a conversation nobody wants to have.
		Addr:              net.JoinHostPort(c.Config.HTTP.Host, strconv.Itoa(c.Config.HTTP.AdminPort)),
		Handler:           NewAdminRouter(c, health),
		ReadHeaderTimeout: 5 * time.Second,
	}

	runCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	StartPoolMetricsCollector(runCtx, c)

	errCh := make(chan error, 2)

	go func() {
		log.Info().Str("addr", admin.Addr).Msg("worker admin server listening")
		if err := admin.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		if err := relay.Run(runCtx); err != nil {
			errCh <- fmt.Errorf("outbox relay: %w", err)
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-runCtx.Done():
		log.Info().Msg("shutdown signal received")
	}

	return shutdownWorker(context.WithoutCancel(ctx), c, admin, health, relayDone, log)
}

// shutdownWorker drains in the order that loses the least work.
//
// The relay first: it is mid-batch, and that batch is inside a transaction
// holding row locks. Killing the database connection out from under it would
// roll the batch back — not a correctness problem, since the rows simply stay
// unpublished, but it does mean re-publishing messages the broker already
// has, and every one of those is a duplicate a consumer has to absorb.
// Letting the batch finish costs a few hundred milliseconds and avoids that.
func shutdownWorker(
	ctx context.Context,
	c *Container,
	admin *http.Server,
	health *HealthChecker,
	relayDone <-chan struct{},
	log zerolog.Logger,
) error {
	health.BeginDraining()

	shutdownCtx, cancel := context.WithTimeout(ctx, c.Config.HTTP.ShutdownTimeout)
	defer cancel()

	var errs []error

	select {
	case <-relayDone:
		log.Info().Msg("outbox relay stopped cleanly")
	case <-shutdownCtx.Done():
		// The relay is stuck — almost always on a broker that accepted the
		// connection and stopped acknowledging. Say so explicitly; the
		// alternative is a process that appears to hang on shutdown with no
		// explanation, and someone eventually reaching for SIGKILL.
		log.Warn().Msg("outbox relay did not stop within the shutdown timeout")
		errs = append(errs, errors.New("outbox relay did not stop in time"))
	}

	if err := admin.Shutdown(shutdownCtx); err != nil {
		errs = append(errs, admin.Close())
	}

	// Infrastructure last, so the relay's final transaction still had a
	// connection to commit on.
	if err := c.Close(shutdownCtx); err != nil {
		errs = append(errs, err)
	}

	log.Info().Msg("worker shutdown complete")
	return errors.Join(errs...)
}

// newPublisher returns the real publisher, or a logging no-op when the broker
// is switched off.
//
// RABBITMQ_ENABLED defaults to false, because there is no consumer yet. The
// outbox is still written and the relay still runs in that mode — so the
// machinery is exercised from day one, and when the broker is switched on
// there is no new code path to discover in production.
func newPublisher(c *Container, log zerolog.Logger) (messaging.Publisher, error) {
	if !c.Config.RabbitMQ.Enabled {
		return messaging.NewNopPublisher(log), nil
	}

	publisher, err := messaging.NewRabbitPublisher(c.Config.RabbitMQ, log)
	if err != nil {
		// Fail to start rather than retrying in the background. A worker that
		// reports itself healthy while unable to reach its broker is a worker
		// quietly accumulating a backlog; crash-looping is visible.
		return nil, fmt.Errorf("connect to broker: %w", err)
	}
	return publisher, nil
}
