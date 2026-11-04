// Package outbox moves committed domain events to the broker.
//
// It is the second half of the transactional outbox. The first half lives in
// each module's persistence layer: a command inserts its events in the same
// transaction as the state change, so the row and the announcement commit
// together. This package does the rest — read the unpublished rows, publish
// them, mark them published.
//
// It is in platform rather than in a module because the table is generic.
// Nothing here knows what a user is; it moves opaque JSON with a routing key
// attached. That is also what lets a second bounded context start emitting
// events without a line of code changing in here.
//
// # The guarantee, stated precisely
//
// At-least-once. The relay publishes and then marks the row published, in that
// order, and a crash between the two re-sends the message on the next poll.
// Consumers MUST deduplicate on the message id.
//
// The opposite order would be at-most-once: mark first, and a crash loses the
// event with nothing anywhere to say so. Between "a consumer occasionally sees
// a duplicate it can detect" and "an event silently vanishes", only one of
// those is survivable. Exactly-once across two systems does not exist, and
// building as though it does is how people lose messages.
//
// # What it does NOT guarantee
//
// Global ordering. With SKIP LOCKED and more than one relay instance, two
// workers can publish concurrently and the broker can see them out of
// occurred_at order. Even per-aggregate ordering is not guaranteed, because
// two events for the same aggregate can land in two different batches.
//
// If a consumer needs ordering, there are two honest answers: run a single
// relay instance (fine to tens of thousands of events a minute, which is far
// beyond where this system is), or partition the claim query by
// hashtext(aggregate_id::text) % N so each instance owns a slice. Do not
// reach for the second until the first is actually the bottleneck.
package outbox

import (
	"context"
	"errors"
	"fmt"
	"time"

	"strings"

	"github.com/rs/zerolog"
	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/messaging"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/telemetry"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/transaction"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// DefaultMaxAttempts is how many times a row is retried before it is parked.
//
// Parking matters because without it one undeliverable message is retried
// every poll forever: it burns a broker round trip per second, it fills the
// log with the same error, and it hides the healthy backlog behind noise. A
// parked row is NOT lost — it is still in the table, and the relay exposes a
// gauge so that any value above zero is an alert and a human decides what to
// do with it.
const DefaultMaxAttempts = 10

// claimSQL is the publisher's only read, and every clause in it earns its
// place.
//
//	published_at IS NULL     matches the partial index, so the scan cost is the
//	                         size of the BACKLOG, not of the history
//	attempts < ?             parks poison messages instead of retrying them
//	                         every second for the rest of the deployment
//	ORDER BY occurred_at, id deterministic, and the index is already in that
//	                         order
//	FOR UPDATE SKIP LOCKED   lets N instances run without duplicating work and
//	                         without blocking on each other
//
// SKIP LOCKED is the whole reason more than one worker is safe. Plain FOR
// UPDATE would make the second instance wait on the first's locks, turning
// horizontal scaling into a queue; no locking at all would publish every
// message once per instance.
const claimSQL = `
SELECT id, aggregate_type, aggregate_id, event_type,
       payload::text AS payload, trace_id, occurred_at, attempts
  FROM outbox_messages
 WHERE published_at IS NULL
   AND attempts < ?
 ORDER BY occurred_at, id
 LIMIT ?
 FOR UPDATE SKIP LOCKED`

// claimedRow mirrors the claim query.
//
// ID and AggregateID are kernel.ID (a uuid.UUID), not string. That matters for
// the UPDATE below: binding Go strings against a uuid column leaves the
// comparison as uuid = text, which PostgreSQL refuses. Scanning into the real
// type means the driver sends a uuid parameter and the statement planner gets
// what it expects.
type claimedRow struct {
	ID            kernel.ID `gorm:"column:id"`
	AggregateType string    `gorm:"column:aggregate_type"`
	AggregateID   kernel.ID `gorm:"column:aggregate_id"`
	EventType     string    `gorm:"column:event_type"`
	Payload       string    `gorm:"column:payload"`
	TraceID       *string   `gorm:"column:trace_id"`
	OccurredAt    time.Time `gorm:"column:occurred_at"`
	Attempts      int       `gorm:"column:attempts"`
}

// Config is what the relay needs to run.
type Config struct {
	Exchange     string
	PollInterval time.Duration
	BatchSize    int
	MaxAttempts  int
}

func (c Config) withDefaults() Config {
	if c.PollInterval <= 0 {
		c.PollInterval = time.Second
	}
	if c.BatchSize <= 0 {
		// Batch size bounds how long row locks are held, because publishing
		// happens INSIDE the claiming transaction. At one broker round trip
		// per message, a batch of 100 holds locks for roughly 100ms — short
		// enough not to matter, large enough that the per-transaction
		// overhead disappears.
		c.BatchSize = 100
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = DefaultMaxAttempts
	}
	return c
}

// Relay polls the outbox and publishes.
type Relay struct {
	db        *gorm.DB
	tx        transaction.Manager
	publisher messaging.Publisher
	cfg       Config
	log       zerolog.Logger
	metrics   *telemetry.Metrics
}

func New(
	db *gorm.DB,
	tx transaction.Manager,
	publisher messaging.Publisher,
	cfg Config,
	log zerolog.Logger,
	metrics *telemetry.Metrics,
) *Relay {
	return &Relay{
		db:        db,
		tx:        tx,
		publisher: publisher,
		cfg:       cfg.withDefaults(),
		log:       log.With().Str("component", "outbox-relay").Logger(),
		metrics:   metrics,
	}
}

// Run polls until the context is cancelled.
//
// Polling rather than LISTEN/NOTIFY, and that is a considered choice. NOTIFY
// would cut latency from "up to one poll interval" to "milliseconds", at the
// cost of a dedicated connection per instance, a payload size limit, and —
// the part that bites — no delivery at all for events committed while the
// listener was disconnected. A NOTIFY-driven relay still needs this polling
// loop as a backstop, so the honest version is to build the backstop first and
// add NOTIFY only when someone can name the latency requirement it is for.
func (r *Relay) Run(ctx context.Context) error {
	ticker := time.NewTicker(r.cfg.PollInterval)
	defer ticker.Stop()

	r.log.Info().
		Dur("interval", r.cfg.PollInterval).
		Int("batch_size", r.cfg.BatchSize).
		Msg("outbox relay started")

	for {
		// Drain immediately on entry and after each tick: a backlog larger
		// than one batch should not take one poll interval per batch to
		// clear.
		for {
			res, err := r.drain(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				// A failed batch is not fatal. The rows are still unpublished
				// and come back on the next poll; crashing the worker would
				// only mean the backlog grows while it restarts.
				r.log.Error().Err(err).Msg("outbox drain failed; retrying next tick")
				break
			}

			// Continue only while the batch was full AND something actually
			// reached the broker.
			//
			// Gating on rows CLAIMED instead is a trap that looks identical
			// and is catastrophic. When the broker is unreachable every
			// publish fails instantly, the rows stay pending, and the
			// transaction still commits the incremented attempt counters — so
			// a full batch is claimed again immediately. The loop would then
			// burn the entire retry budget in milliseconds and park the whole
			// backlog, turning a ten-second broker restart into permanent
			// non-delivery. The retry budget is meant to be spread across
			// poll intervals, and `res.Published > 0` is what spreads it.
			if res.Published == 0 || res.Claimed < r.cfg.BatchSize {
				break
			}
		}

		r.observeBacklog(ctx)

		select {
		case <-ctx.Done():
			r.log.Info().Msg("outbox relay stopping")
			return nil
		case <-ticker.C:
		}
	}
}

// drain publishes one batch and reports how many rows it claimed.
//
// Publishing happens INSIDE the claiming transaction. That is deliberate: the
// row lock is what stops a second instance from publishing the same message,
// and releasing it before the publish would reopen exactly the race that
// SKIP LOCKED exists to close. The cost is that the transaction stays open for
// the duration of the broker round trips, which is why BatchSize is the knob
// that bounds it.
//
// The alternative — a claimed_at column, claim in one transaction, publish
// outside it — removes the long transaction but adds a reaper for rows whose
// claimer died. That is a worthwhile trade at a volume this system is nowhere
// near; the comment is here so the next person knows which door to open.
// drainResult separates the two counts, because the run loop needs them to
// mean different things: Claimed answers "was the batch full", Published
// answers "are we making progress". Collapsing them into one number is what
// makes a broker outage park the whole backlog.
type drainResult struct {
	Claimed   int
	Published int
}

func (r *Relay) drain(ctx context.Context) (drainResult, error) {
	var res drainResult

	err := r.tx.Do(ctx, func(ctx context.Context) error {
		conn := database.FromContext(ctx, r.db)

		var rows []claimedRow
		if err := conn.Raw(claimSQL, r.cfg.MaxAttempts, r.cfg.BatchSize).Scan(&rows).Error; err != nil {
			return fmt.Errorf("claim outbox rows: %w", err)
		}
		res.Claimed = len(rows)
		if res.Claimed == 0 {
			return nil
		}

		var (
			published []kernel.ID
			failed    = map[kernel.ID]string{}
		)

		for _, row := range rows {
			msg := messaging.Message{
				ID:            row.ID.String(),
				AggregateType: row.AggregateType,
				AggregateID:   row.AggregateID.String(),
				EventType:     row.EventType,
				// Passed through verbatim. Re-encoding would mean the bytes a
				// consumer receives are not the bytes that were committed.
				Payload:    []byte(row.Payload),
				TraceID:    deref(row.TraceID),
				OccurredAt: row.OccurredAt,
			}

			if err := r.publisher.Publish(ctx, r.cfg.Exchange, msg); err != nil {
				// One bad message must not stop the batch. Record it and
				// carry on; its attempt counter advances and the rest of the
				// backlog still moves.
				failed[row.ID] = truncate(err.Error(), 500)
				r.log.Warn().
					Err(err).
					Stringer("message_id", row.ID).
					Str("event_type", row.EventType).
					Int("attempt", row.Attempts+1).
					Msg("publish failed")
				continue
			}
			published = append(published, row.ID)
		}

		if err := r.markPublished(ctx, published); err != nil {
			return err
		}
		if err := r.recordFailures(ctx, failed); err != nil {
			return err
		}

		// Set only once the transaction body has succeeded. Counting a
		// publish as progress before the commit would let a failing
		// markPublished look like forward motion.
		res.Published = len(published)
		return nil
	})
	if err != nil {
		return drainResult{}, err
	}

	return res, nil
}

// markPublished stamps the successful rows in one statement.
//
// One UPDATE ... WHERE id IN ? rather than a loop: the rows are already locked
// by this transaction, and a round trip each would hold those locks for as
// long again as the publishing did. `IN ?` is GORM's slice expansion; ANY(?)
// would NOT work here, because GORM renders a slice as a parenthesised list
// rather than as an array literal.
func (r *Relay) markPublished(ctx context.Context, ids []kernel.ID) error {
	if len(ids) == 0 {
		return nil
	}
	err := database.FromContext(ctx, r.db).Exec(
		`UPDATE outbox_messages
		    SET published_at = now(), last_error = NULL
		  WHERE id IN ?`,
		ids,
	).Error
	if err != nil {
		// The messages are already on the broker at this point. Returning the
		// error rolls the transaction back, so they will be published again
		// on the next poll — which is precisely the at-least-once case
		// consumers deduplicate for.
		return fmt.Errorf("mark %d outbox rows published: %w", len(ids), err)
	}
	if r.metrics != nil {
		r.metrics.OutboxPublished.WithLabelValues("published").Add(float64(len(ids)))
	}
	return nil
}

// recordFailures advances the attempt counter and stores the error.
//
// last_error is kept because the first question about a stuck outbox is
// always "stuck on what", and the answer should be a column rather than a
// search through a week of logs.
func (r *Relay) recordFailures(ctx context.Context, failures map[kernel.ID]string) error {
	if len(failures) == 0 {
		return nil
	}
	conn := database.FromContext(ctx, r.db)
	for id, msg := range failures {
		err := conn.Exec(
			`UPDATE outbox_messages
			    SET attempts = attempts + 1, last_error = ?
			  WHERE id = ?`,
			msg, id,
		).Error
		if err != nil {
			return fmt.Errorf("record outbox failure for %s: %w", id, err)
		}
	}
	if r.metrics != nil {
		r.metrics.OutboxPublished.WithLabelValues("failed").Add(float64(len(failures)))
	}
	return nil
}

// observeBacklog publishes the two numbers an operator actually needs.
//
// Pending answers "is the relay keeping up"; parked answers "is anything
// never going to be delivered". Sustained growth in the first is a paging
// alert; any value at all in the second is a ticket.
func (r *Relay) observeBacklog(ctx context.Context) {
	if r.metrics == nil {
		return
	}

	var counts struct {
		Pending int64 `gorm:"column:pending"`
		Parked  int64 `gorm:"column:parked"`
	}
	err := r.db.WithContext(ctx).Raw(`
		SELECT count(*) FILTER (WHERE attempts < ?)  AS pending,
		       count(*) FILTER (WHERE attempts >= ?) AS parked
		  FROM outbox_messages
		 WHERE published_at IS NULL`,
		r.cfg.MaxAttempts, r.cfg.MaxAttempts,
	).Scan(&counts).Error
	if err != nil {
		// Losing a gauge reading is not worth a log line at error level every
		// second during a database blip.
		r.log.Debug().Err(err).Msg("backlog gauge query failed")
		return
	}

	r.metrics.OutboxPending.Set(float64(counts.Pending))
	r.metrics.OutboxParked.Set(float64(counts.Parked))
}

// ErrNothingToDo is returned by DrainOnce when the backlog is empty. It exists
// for the one-shot command path, not for the loop.
var ErrNothingToDo = errors.New("outbox is empty")

// DrainOnce publishes a single batch and returns.
//
// It is what a test and an operational "flush the outbox now" command use. The
// loop is not involved, so neither is the ticker.
// It reports rows CLAIMED, not rows published, so that a caller can tell
// "there was nothing to do" from "there was work and none of it got through".
func (r *Relay) DrainOnce(ctx context.Context) (int, error) {
	res, err := r.drain(ctx)
	if err != nil {
		return 0, err
	}
	if res.Claimed == 0 {
		return 0, ErrNothingToDo
	}
	return res.Claimed, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// truncate cuts to a byte budget without producing invalid UTF-8.
//
// Slicing a string at an arbitrary byte offset can land inside a multi-byte
// rune. PostgreSQL rejects the result with 22021 "invalid byte sequence for
// encoding UTF8", which fails recordFailures, rolls back the whole drain
// transaction — including the markPublished for every message that DID reach
// the broker — and republishes them on the next poll. A cosmetic logging
// detail becomes repeated duplicate delivery, so the trailing partial rune is
// dropped rather than stored.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "")
}
