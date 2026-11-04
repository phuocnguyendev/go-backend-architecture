// Package messaging publishes domain events to a broker.
//
// It is deliberately thin. There is no framework here, no handler registry and
// no retry middleware — those belong to whatever consumes the messages, which
// in this system is not yet written. What this package owns is the one thing
// that is genuinely hard to get right and expensive to get wrong: making sure
// a message the publisher reported as sent actually reached the broker.
//
// Note what is NOT here either: the outbox. Reading rows and deciding what to
// publish is the relay's job (internal/relay); this package only knows how to
// put a message on the wire. Keeping them apart means the relay can be tested
// against a fake publisher with no broker at all.
package messaging

import (
	"context"
	"time"
)

// Message is one event on its way to the broker.
//
// It is a transport struct, not a domain concept: the relay builds it from an
// outbox row and nothing above this package ever sees it.
type Message struct {
	// ID is the outbox message id, carried as the AMQP message-id.
	//
	// This is the deduplication key, and it is the reason at-least-once
	// delivery is workable. A consumer that records the ids it has processed
	// can discard a redelivery; one that does not WILL eventually act on the
	// same event twice, because a crash between publishing and marking the
	// row published is not a rare event, it is a Tuesday.
	ID string

	// AggregateType and AggregateID let a consumer route or filter without
	// parsing the payload.
	AggregateType string
	AggregateID   string

	// EventType is both the AMQP type and the routing key, e.g.
	// "identity.user.created".
	EventType string

	// Payload is the JSON body exactly as it was written to the outbox. It is
	// passed through verbatim — re-encoding it here would mean the bytes a
	// consumer receives are not the bytes that were committed.
	Payload []byte

	// TraceID stitches the consumer's work back onto the trace of the request
	// that caused it. Without it, async work shows up as an unrelated trace
	// and the causal link is lost exactly when an incident needs it.
	TraceID string

	// OccurredAt is when the domain event happened, which is not when it was
	// published. A consumer that cares about ordering or lateness needs the
	// former.
	OccurredAt time.Time
}

// Publisher puts a message on the broker.
//
// The interface is declared here and consumed by the relay, which is what lets
// the relay's tests — the ones that matter, about batching, failure counting
// and the publish/mark ordering — run with no broker.
//
// Publish MUST NOT return nil until the broker has acknowledged the message.
// An implementation that returns as soon as the bytes are written to a socket
// turns the outbox from an at-least-once guarantee into an at-most-once hope,
// because the relay will mark a row published that the broker never received.
type Publisher interface {
	Publish(ctx context.Context, exchange string, msg Message) error
	Close() error
}
