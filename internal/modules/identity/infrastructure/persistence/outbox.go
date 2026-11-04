package persistence

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go.opentelemetry.io/otel/trace"
	"gorm.io/gorm"

	"github.com/phuocnguyendev/go-backend-architecture/internal/modules/identity/application/port"
	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/database"
	"github.com/phuocnguyendev/go-backend-architecture/internal/shared/kernel"
)

// Outbox writes domain events into outbox_messages.
//
// The contract it must honour, and the reason it exists:
//
// Changing state and publishing the news are two writes to two systems. Doing
// them separately is a dual write — if the process dies between them, the user
// is created and nobody is told, permanently and silently. Here the event row
// is inserted in the SAME transaction as the state change, so they commit or
// roll back together. A separate publisher then moves rows to the broker.
//
// The guarantee is at-least-once: a crash after publishing but before marking
// published re-sends the message. Consumers must be idempotent on the message
// id. Exactly-once across two systems does not exist; pretending otherwise is
// how people build systems that lose messages.
type Outbox struct {
	db *gorm.DB
}

var _ port.Outbox = (*Outbox)(nil)

func NewOutbox(db *gorm.DB) *Outbox {
	return &Outbox{db: db}
}

// Append inserts one row per event.
//
// Raw SQL with an explicit ::jsonb cast rather than a GORM struct: the payload
// column is jsonb, and relying on the driver to infer that from a Go []byte or
// string is exactly the kind of thing that works in one driver version and
// silently writes a bytea-encoded blob in another. Being explicit costs one
// line and removes the question.
func (o *Outbox) Append(ctx context.Context, events []kernel.DomainEvent) error {
	if len(events) == 0 {
		return nil
	}

	// This is the whole point of the pattern. An Append that opened its own
	// transaction, or ran on the pool, would reintroduce the dual write it
	// exists to prevent — so refuse rather than quietly do the wrong thing.
	if err := database.RequireTransaction(ctx, "Outbox.Append"); err != nil {
		return err
	}

	// Propagating the trace id through the broker is what keeps a distributed
	// trace intact across the async boundary. Without it the consumer's work
	// shows up as an unrelated trace and the causal link to the request that
	// caused it is lost — precisely when you need it, during an incident.
	var traceID string
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		traceID = sc.TraceID().String()
	}

	var (
		placeholders = make([]string, 0, len(events))
		args         = make([]any, 0, len(events)*7)
	)

	for _, e := range events {
		payload, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("marshal event %s: %w", e.EventName(), err)
		}
		placeholders = append(placeholders, "(?, ?, ?, ?, ?::jsonb, ?, ?)")
		args = append(args,
			kernel.NewID(), // message id; consumers deduplicate on it
			e.AggregateType(),
			e.AggregateID(),
			e.EventName(),
			string(payload),
			nullableString(traceID),
			e.OccurredAt(),
		)
	}

	// One multi-row INSERT rather than a loop. A command typically emits one
	// or two events, but a batch job can emit hundreds, and a round trip per
	// row inside a transaction holds locks for no reason.
	q := `INSERT INTO outbox_messages
	          (id, aggregate_type, aggregate_id, event_type, payload, trace_id, occurred_at)
	      VALUES ` + strings.Join(placeholders, ", ")

	if err := database.FromContext(ctx, o.db).Exec(q, args...).Error; err != nil {
		return fmt.Errorf("append outbox events: %w", err)
	}
	return nil
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
