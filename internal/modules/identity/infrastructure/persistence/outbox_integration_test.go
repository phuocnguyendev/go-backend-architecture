package persistence_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/domain"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

type outboxRow struct {
	ID            kernel.ID  `gorm:"column:id"`
	AggregateType string     `gorm:"column:aggregate_type"`
	AggregateID   kernel.ID  `gorm:"column:aggregate_id"`
	EventType     string     `gorm:"column:event_type"`
	Payload       string     `gorm:"column:payload"`
	OccurredAt    time.Time  `gorm:"column:occurred_at"`
	PublishedAt   *time.Time `gorm:"column:published_at"`
	Attempts      int        `gorm:"column:attempts"`
}

func (f *fixture) outboxRows(t *testing.T) []outboxRow {
	t.Helper()
	var rows []outboxRow
	require.NoError(t, f.db.Raw(
		`SELECT id, aggregate_type, aggregate_id, event_type, payload::text AS payload,
		        occurred_at, published_at, attempts
		 FROM outbox_messages ORDER BY occurred_at, event_type`).Scan(&rows).Error)
	return rows
}

func TestOutbox_WritesEventsAsJSONB(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		if err := f.users.Save(ctx, u); err != nil {
			return err
		}
		return f.out.Append(ctx, u.PullEvents())
	}))

	rows := f.outboxRows(t)
	require.Len(t, rows, 1)

	row := rows[0]
	assert.Equal(t, domain.AggregateTypeUser, row.AggregateType)
	assert.Equal(t, u.ID(), row.AggregateID)
	assert.Equal(t, domain.EventUserCreated, row.EventType)
	assert.Nil(t, row.PublishedAt, "a freshly appended row is pending")
	assert.Zero(t, row.Attempts)

	// The explicit ::jsonb cast is what this asserts. Relying on the driver to
	// infer the column type from a Go string is the kind of thing that works
	// in one driver version and silently stores a quoted blob in the next.
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(row.Payload), &payload))
	assert.Equal(t, "an.nguyen@example.com", payload["email"])
	assert.Equal(t, "An Nguyen", payload["full_name"])
}

func TestOutbox_NeverCarriesSecrets(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	require.NoError(t, u.Activate(now))
	newHash, err := domain.NewPasswordHash("$argon2id$v=19$m=65536,t=3,p=2$bmV3c2FsdA$bmV3aGFzaA")
	require.NoError(t, err)
	require.NoError(t, u.SetPasswordHash(newHash, now))

	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		if err := f.users.Save(ctx, u); err != nil {
			return err
		}
		return f.out.Append(ctx, u.PullEvents())
	}))

	// The payload lands in a durable table and then in a broker, both with
	// weaker access control than the users table. A password hash reaching
	// either is a reportable incident, so it is worth one cheap assertion.
	for _, row := range f.outboxRows(t) {
		assert.NotContains(t, row.Payload, "argon2id")
		assert.NotContains(t, row.Payload, "bmV3aGFzaA")
	}
}

func TestOutbox_RollsBackWithTheStateChange(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)

	// Append succeeds, then the transaction fails for an unrelated reason.
	errBoom := assert.AnError
	err := f.tx.Do(ctx, func(ctx context.Context) error {
		if err := f.users.Save(ctx, u); err != nil {
			return err
		}
		if err := f.out.Append(ctx, u.PullEvents()); err != nil {
			return err
		}
		return errBoom
	})
	require.ErrorIs(t, err, errBoom)

	// The whole point of the outbox: the row and the event share a fate. If
	// the user does not exist, the "user created" event must not either —
	// otherwise consumers act on something that never happened.
	assert.Empty(t, f.outboxRows(t))

	_, findErr := f.users.FindByID(ctx, u.ID())
	assert.ErrorIs(t, findErr, domain.ErrUserNotFound)
}

func TestOutbox_RefusesToRunOutsideATransaction(t *testing.T) {
	f := setup(t)

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)

	// An Append on the pool would reintroduce the dual write it exists to
	// prevent, so it refuses rather than quietly doing the wrong thing.
	err := f.out.Append(context.Background(), u.PullEvents())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must run inside a transaction")
	assert.Empty(t, f.outboxRows(t))
}

func TestOutbox_AppendsSeveralEventsInOneStatement(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u := newUser(t, "an.nguyen@example.com", "An Nguyen", now)
	adminID := uuidMust(t, seededAdmin(t, f))
	require.NoError(t, u.AssignRoles([]kernel.ID{adminID}, now))

	require.NoError(t, f.tx.Do(ctx, func(ctx context.Context) error {
		if err := f.users.Save(ctx, u); err != nil {
			return err
		}
		return f.out.Append(ctx, u.PullEvents())
	}))

	rows := f.outboxRows(t)
	require.Len(t, rows, 2)

	types := []string{rows[0].EventType, rows[1].EventType}
	assert.ElementsMatch(t,
		[]string{domain.EventUserCreated, domain.EventUserRolesChanged}, types)

	// Distinct message ids: consumers deduplicate on them, which is what makes
	// at-least-once delivery safe.
	assert.NotEqual(t, rows[0].ID, rows[1].ID)
}

func TestOutbox_EmptyAppendIsANoop(t *testing.T) {
	f := setup(t)

	require.NoError(t, f.tx.Do(context.Background(), func(ctx context.Context) error {
		return f.out.Append(ctx, nil)
	}))
	assert.Empty(t, f.outboxRows(t))
}

func seededAdmin(t *testing.T, f *fixture) string {
	t.Helper()
	var id string
	require.NoError(t, f.db.Raw(`SELECT id FROM roles WHERE name = 'admin'`).Scan(&id).Error)
	require.NotEmpty(t, id)
	return id
}
