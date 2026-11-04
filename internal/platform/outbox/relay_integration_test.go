package outbox_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/messaging"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/outbox"
	"github.com/phuocnguyendev/go-backend-architecture/test/containers"
)

// The relay is almost entirely a statement about what PostgreSQL does:
// FOR UPDATE SKIP LOCKED, a partial index, and the ordering of publish
// against mark-published. None of that can be tested against a fake database,
// and the parts that could be — batching, failure counting — are not where the
// bugs are.

var now = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

// fakePublisher records what it was asked to publish and can be told to fail.
type fakePublisher struct {
	mu        sync.Mutex
	published []messaging.Message
	failWith  error
	// failFor makes exactly one event type fail, so a batch can be made to
	// partially succeed.
	failFor string
	delay   time.Duration
}

func (p *fakePublisher) Publish(_ context.Context, _ string, msg messaging.Message) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.delay > 0 {
		time.Sleep(p.delay)
	}
	if p.failWith != nil && (p.failFor == "" || p.failFor == msg.EventType) {
		return p.failWith
	}
	p.published = append(p.published, msg)
	return nil
}

func (p *fakePublisher) Close() error { return nil }

func (p *fakePublisher) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.published)
}

func (p *fakePublisher) messages() []messaging.Message {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]messaging.Message, len(p.published))
	copy(out, p.published)
	return out
}

type fixture struct {
	db  *gorm.DB
	pub *fakePublisher
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db := containers.Postgres(t)
	containers.Reset(t, db)
	// Reset leaves seeded reference data alone and truncates outbox_messages,
	// so each test starts with an empty backlog.
	return &fixture{db: db, pub: &fakePublisher{}}
}

func (f *fixture) relay(t *testing.T, cfg outbox.Config) *outbox.Relay {
	t.Helper()
	return outbox.New(f.db, database.NewTxManager(f.db), f.pub, cfg, zerolog.Nop(), nil)
}

// enqueue inserts a pending outbox row the way the module's writer does.
func (f *fixture) enqueue(t *testing.T, eventType string, payload string, at time.Time) uuid.UUID {
	t.Helper()
	id := uuid.New()
	err := f.db.Exec(`
		INSERT INTO outbox_messages
		    (id, aggregate_type, aggregate_id, event_type, payload, trace_id, occurred_at)
		VALUES (?, 'user', ?, ?, ?::jsonb, ?, ?)`,
		id, uuid.New(), eventType, payload, "4bf92f3577b34da6a3ce929d0e0e4736", at,
	).Error
	require.NoError(t, err)
	return id
}

type rowState struct {
	Published *time.Time `gorm:"column:published_at"`
	Attempts  int        `gorm:"column:attempts"`
	LastError *string    `gorm:"column:last_error"`
}

func (f *fixture) state(t *testing.T, id uuid.UUID) rowState {
	t.Helper()
	var s rowState
	require.NoError(t, f.db.Raw(
		`SELECT published_at, attempts, last_error FROM outbox_messages WHERE id = ?`, id).
		Scan(&s).Error)
	return s
}

// ---------------------------------------------------------------- happy path

func TestRelay_PublishesAndMarks(t *testing.T) {
	f := setup(t)
	id := f.enqueue(t, "identity.user.created", `{"email":"an.nguyen@example.com"}`, now)

	n, err := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 10}).DrainOnce(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	require.Equal(t, 1, f.pub.count())
	msg := f.pub.messages()[0]

	assert.Equal(t, id.String(), msg.ID, "the message id is the dedup key consumers rely on")
	assert.Equal(t, "identity.user.created", msg.EventType)
	assert.Equal(t, "user", msg.AggregateType)
	// Passed through verbatim: re-encoding would mean the bytes a consumer
	// receives are not the bytes that were committed.
	assert.JSONEq(t, `{"email":"an.nguyen@example.com"}`, string(msg.Payload))
	// The trace id is what stitches the consumer's work back onto the trace of
	// the request that caused it.
	assert.Equal(t, "4bf92f3577b34da6a3ce929d0e0e4736", msg.TraceID)
	assert.WithinDuration(t, now, msg.OccurredAt, time.Second)

	st := f.state(t, id)
	require.NotNil(t, st.Published)
	assert.Zero(t, st.Attempts)
	assert.Nil(t, st.LastError)
}

func TestRelay_PublishesOldestFirst(t *testing.T) {
	f := setup(t)
	f.enqueue(t, "third", `{}`, now.Add(2*time.Minute))
	f.enqueue(t, "first", `{}`, now)
	f.enqueue(t, "second", `{}`, now.Add(time.Minute))

	_, err := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 10}).DrainOnce(context.Background())
	require.NoError(t, err)

	got := []string{}
	for _, m := range f.pub.messages() {
		got = append(got, m.EventType)
	}
	// Within a single relay instance, occurred_at order holds. Across
	// instances it does not, which the package comment states plainly rather
	// than leaving someone to discover it.
	assert.Equal(t, []string{"first", "second", "third"}, got)
}

func TestRelay_SkipsRowsAlreadyPublished(t *testing.T) {
	f := setup(t)
	id := f.enqueue(t, "identity.user.created", `{}`, now)

	r := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 10})
	_, err := r.DrainOnce(context.Background())
	require.NoError(t, err)

	_, err = r.DrainOnce(context.Background())
	// The partial index is on published_at IS NULL, so a published row is not
	// merely filtered out — it is not in the index the claim query reads.
	assert.ErrorIs(t, err, outbox.ErrNothingToDo)
	assert.Equal(t, 1, f.pub.count())

	st := f.state(t, id)
	require.NotNil(t, st.Published)
}

func TestRelay_RespectsTheBatchSize(t *testing.T) {
	f := setup(t)
	for i := 0; i < 5; i++ {
		f.enqueue(t, "identity.user.created", `{}`, now.Add(time.Duration(i)*time.Second))
	}

	// Batch size bounds how long row locks are held, because publishing
	// happens inside the claiming transaction.
	n, err := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 2}).DrainOnce(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, 2, f.pub.count())
}

// ------------------------------------------------------------------ failures

func TestRelay_FailedPublishLeavesTheRowPending(t *testing.T) {
	f := setup(t)
	id := f.enqueue(t, "identity.user.created", `{}`, now)
	f.pub.failWith = errors.New("broker refused")

	_, err := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 10}).DrainOnce(context.Background())
	require.NoError(t, err, "a failed message must not fail the batch")

	st := f.state(t, id)
	// Unpublished, so it comes back on the next poll. This ordering — publish
	// first, mark second — is what makes the guarantee at-least-once rather
	// than at-most-once.
	assert.Nil(t, st.Published)
	assert.Equal(t, 1, st.Attempts)
	require.NotNil(t, st.LastError)
	// The first question about a stuck outbox is always "stuck on what", and
	// the answer should be a column rather than a search through a week of
	// logs.
	assert.Contains(t, *st.LastError, "broker refused")
}

func TestRelay_OneBadMessageDoesNotStopTheBatch(t *testing.T) {
	f := setup(t)
	bad := f.enqueue(t, "poison", `{}`, now)
	good := f.enqueue(t, "identity.user.created", `{}`, now.Add(time.Second))

	f.pub.failWith = errors.New("cannot encode")
	f.pub.failFor = "poison"

	_, err := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 10}).DrainOnce(context.Background())
	require.NoError(t, err)

	assert.Nil(t, f.state(t, bad).Published)
	assert.NotNil(t, f.state(t, good).Published,
		"the rest of the backlog must still move")
	assert.Equal(t, 1, f.pub.count())
}

func TestRelay_ParksAPoisonMessage(t *testing.T) {
	f := setup(t)
	id := f.enqueue(t, "poison", `{}`, now)
	f.pub.failWith = errors.New("always fails")

	r := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 10, MaxAttempts: 3})
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		_, err := r.DrainOnce(ctx)
		require.NoError(t, err)
	}
	assert.Equal(t, 3, f.state(t, id).Attempts)

	// On the fourth pass the attempts filter excludes it. Without parking,
	// one undeliverable message is retried every second forever: a broker
	// round trip per poll, the same error filling the log, and the healthy
	// backlog hidden behind the noise.
	_, err := r.DrainOnce(ctx)
	assert.ErrorIs(t, err, outbox.ErrNothingToDo)

	// It is parked, NOT lost. The row is still there for a human to decide
	// about, and the relay exposes a gauge so any value above zero is a
	// ticket.
	assert.Nil(t, f.state(t, id).Published)
	assert.Equal(t, 3, f.state(t, id).Attempts)
}

// ---------------------------------------------------------------- concurrency

func TestRelay_ConcurrentRelaysDoNotDoubleSend(t *testing.T) {
	f := setup(t)
	const total = 20
	for i := 0; i < total; i++ {
		f.enqueue(t, "identity.user.created", `{}`, now.Add(time.Duration(i)*time.Second))
	}

	// A delay inside Publish widens the window in which both transactions
	// hold their claims, which is precisely when a missing SKIP LOCKED would
	// show up.
	f.pub.delay = 5 * time.Millisecond

	a := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 7})
	b := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 7})

	var wg sync.WaitGroup
	for _, r := range []*outbox.Relay{a, b} {
		wg.Add(1)
		go func(r *outbox.Relay) {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if _, err := r.DrainOnce(context.Background()); err != nil &&
					!errors.Is(err, outbox.ErrNothingToDo) {
					t.Error(err)
					return
				}
			}
		}(r)
	}
	wg.Wait()

	// The property SKIP LOCKED buys: every row published exactly once, with
	// neither instance blocking on the other. Plain FOR UPDATE would make the
	// second wait on the first's locks and turn scaling out into a queue; no
	// locking at all would publish every message once per instance.
	seen := map[string]int{}
	for _, m := range f.pub.messages() {
		seen[m.ID]++
	}
	assert.Len(t, seen, total)
	for id, n := range seen {
		assert.Equalf(t, 1, n, "message %s published %d times", id, n)
	}

	var pending int64
	require.NoError(t, f.db.Raw(
		`SELECT count(*) FROM outbox_messages WHERE published_at IS NULL`).Scan(&pending).Error)
	assert.Zero(t, pending)
}

// ---------------------------------------------------------------------- loop

func TestRelay_RunDrainsAndStopsOnCancel(t *testing.T) {
	f := setup(t)
	for i := 0; i < 3; i++ {
		f.enqueue(t, "identity.user.created", `{}`, now.Add(time.Duration(i)*time.Second))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	r := f.relay(t, outbox.Config{
		Exchange:     "test",
		BatchSize:    10,
		PollInterval: 50 * time.Millisecond,
	})

	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	require.Eventually(t, func() bool { return f.pub.count() == 3 },
		time.Second, 20*time.Millisecond, "the loop must drain on entry, not after the first tick")

	cancel()
	select {
	case err := <-done:
		// Cancellation is a clean stop, not an error. A worker that logged a
		// failure on every graceful shutdown teaches people to ignore its
		// errors.
		assert.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not stop on context cancellation")
	}
}

func TestRelay_DoesNotBurnTheRetryBudgetInOneTick(t *testing.T) {
	f := setup(t)
	const total = 6
	for i := 0; i < total; i++ {
		f.enqueue(t, "identity.user.created", `{}`, now.Add(time.Duration(i)*time.Second))
	}

	// The broker is unreachable. Every publish fails instantly — which is
	// what connection-refused looks like, and is the case that matters.
	f.pub.failWith = errors.New("connection refused")

	// A long poll interval so the test observes exactly one tick's worth of
	// work. Anything the relay does here, it does inside that one tick.
	r := f.relay(t, outbox.Config{
		Exchange:     "test",
		BatchSize:    3,
		MaxAttempts:  10,
		PollInterval: time.Hour,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = r.Run(ctx)
	}()

	// Give the entry drain time to do whatever it is going to do, then stop.
	require.Eventually(t, func() bool {
		var touched int64
		require.NoError(t, f.db.Raw(
			`SELECT count(*) FROM outbox_messages WHERE attempts > 0`).Scan(&touched).Error)
		return touched > 0
	}, 2*time.Second, 20*time.Millisecond)

	cancel()
	<-done

	var stats struct {
		Total int64 `gorm:"column:total"`
		Max   int64 `gorm:"column:max"`
	}
	require.NoError(t, f.db.Raw(
		`SELECT COALESCE(sum(attempts), 0) AS total, COALESCE(max(attempts), 0) AS max
		   FROM outbox_messages`).Scan(&stats).Error)

	// One batch of three, one attempt each. The run loop must stop as soon as
	// a batch produces no publishes.
	//
	// Gating the loop on rows CLAIMED instead — which is what it used to do —
	// spins here: the failed rows are still pending and still under
	// MaxAttempts, so the next iteration claims the same three immediately.
	// Within milliseconds all three reach attempts=10 and are parked, then
	// the next three follow, and a ten-second broker restart becomes
	// permanent non-delivery of the entire backlog. That version produces
	// sum(attempts) == 60 here, not 3.
	assert.EqualValues(t, 3, stats.Total,
		"one unproductive batch must cost one attempt per row, not the whole budget")
	assert.EqualValues(t, 1, stats.Max)

	// And nothing is parked, so the backlog still drains when the broker
	// returns.
	var parked int64
	require.NoError(t, f.db.Raw(
		`SELECT count(*) FROM outbox_messages WHERE published_at IS NULL AND attempts >= 10`).
		Scan(&parked).Error)
	assert.Zero(t, parked)
}

func TestRelay_RecordsANonASCIIErrorWithoutBreakingTheBatch(t *testing.T) {
	f := setup(t)
	bad := f.enqueue(t, "poison", `{}`, now)
	good := f.enqueue(t, "identity.user.created", `{}`, now.Add(time.Second))

	// A long error whose 500-byte cut lands inside a multi-byte rune. Slicing
	// by bytes would store invalid UTF-8, PostgreSQL would reject it with
	// 22021, and the whole drain transaction would roll back — including the
	// markPublished for the message that DID reach the broker, which would
	// then be delivered twice.
	f.pub.failWith = errors.New(strings.Repeat("é", 400))
	f.pub.failFor = "poison"

	_, err := f.relay(t, outbox.Config{Exchange: "test", BatchSize: 10}).DrainOnce(context.Background())
	require.NoError(t, err)

	assert.NotNil(t, f.state(t, good).Published, "the healthy message must still commit")

	st := f.state(t, bad)
	assert.Nil(t, st.Published)
	assert.Equal(t, 1, st.Attempts)
	require.NotNil(t, st.LastError)
	assert.True(t, utf8.ValidString(*st.LastError))
}
