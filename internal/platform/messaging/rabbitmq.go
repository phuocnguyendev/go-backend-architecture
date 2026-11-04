package messaging

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/rs/zerolog"

	"github.com/phuocnguyendev/go-backend-architecture/internal/platform/config"
)

// publishTimeout bounds how long we wait for a broker acknowledgement.
//
// Without it, a broker that has accepted the TCP connection but stopped
// acknowledging — which is what a RabbitMQ node under memory pressure does,
// rather than failing outright — would block the relay forever, and the
// backlog would grow silently behind it.
const publishTimeout = 5 * time.Second

// RabbitPublisher publishes with confirms.
//
// Publisher confirms are not optional here and the reason is specific to the
// outbox: the relay marks a row published on the strength of Publish returning
// nil. Without confirms, Publish returns as soon as the bytes reach the
// socket, so a broker that drops the message on the floor still leaves the row
// marked published — and the event is gone for good, with nothing in any log
// to say so. Confirms turn "I wrote it to a socket" into "the broker owns it
// now", which is the only version of that claim worth making.
type RabbitPublisher struct {
	cfg config.RabbitMQ
	log zerolog.Logger

	// mu serialises publishes. The AMQP spec forbids concurrent use of one
	// channel, and the usual symptom of ignoring that is not an error but
	// silent frame interleaving. The relay publishes in a single goroutine
	// anyway, so the lock costs nothing and removes a whole class of
	// bug-report-that-cannot-be-reproduced.
	mu      sync.Mutex
	conn    *amqp.Connection
	channel *amqp.Channel
	returns chan amqp.Return
	closed  bool
}

var _ Publisher = (*RabbitPublisher)(nil)

// NewRabbitPublisher dials the broker and declares the exchange.
//
// It fails rather than retrying in the background. A worker that starts
// without its broker and reports itself healthy is a worker that silently
// accumulates an outbox backlog; crash-looping visibly is better.
func NewRabbitPublisher(cfg config.RabbitMQ, log zerolog.Logger) (*RabbitPublisher, error) {
	p := &RabbitPublisher{cfg: cfg, log: log}
	if err := p.connect(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *RabbitPublisher) connect() error {
	// Discard whatever is already here before dialling.
	//
	// A channel can die on its own — a channel-level exception such as
	// publishing to a deleted exchange closes the channel and leaves the
	// connection open. Publish only checks `channel.IsClosed()`, so without
	// this the assignment at the end of connect() would overwrite a live
	// p.conn and leak the socket. Once per retry, that exhausts the process's
	// file descriptors and the broker's connection limit.
	p.dropConnection()

	conn, err := amqp.DialConfig(p.cfg.URL.Reveal(), amqp.Config{
		// Heartbeats are what let both ends notice a connection that has died
		// without a FIN — a severed network path, a hypervisor pause, a
		// firewall dropping idle flows. Without them a publisher can block
		// for the TCP timeout, which is measured in minutes.
		Heartbeat: 10 * time.Second,
		Dial:      amqp.DefaultDial(5 * time.Second),
	})
	if err != nil {
		return fmt.Errorf("dial rabbitmq: %w", err)
	}

	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("open channel: %w", err)
	}

	if err := ch.Confirm(false); err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return fmt.Errorf("enable publisher confirms: %w", err)
	}

	// A topic exchange, durable, declared by the publisher.
	//
	// Topic rather than direct because routing keys are dotted event names
	// ("identity.user.created"), and a consumer that wants everything identity
	// emits binds "identity.#" once instead of enumerating event types and
	// then forgetting to add the next one.
	//
	// Declared here rather than left to infrastructure-as-code because
	// declaration is idempotent and a publisher that assumes someone else
	// created its exchange fails at 3am on a freshly rebuilt broker.
	err = ch.ExchangeDeclare(
		p.cfg.Exchange,
		amqp.ExchangeTopic,
		true,  // durable: survives a broker restart
		false, // not auto-deleted when the last consumer goes away
		false, // not internal
		false, // wait for the declare-ok
		nil,
	)
	if err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return fmt.Errorf("declare exchange %q: %w", p.cfg.Exchange, err)
	}

	p.conn, p.channel = conn, ch

	// Returns must be consumed, and the reason is not obvious.
	//
	// With `mandatory` set, an unroutable message produces a basic.return AND
	// THEN a basic.ack. So confirms alone report success for a message the
	// broker threw away — exactly the silent discard mandatory was set to
	// prevent. Publish drains this channel after each ack to catch it.
	//
	// The buffer also matters: an unconsumed NotifyReturn channel blocks the
	// library's internal reader goroutine, which stalls the whole connection.
	p.returns = ch.NotifyReturn(make(chan amqp.Return, 16))

	p.log.Info().Str("exchange", p.cfg.Exchange).Msg("rabbitmq connected")
	return nil
}

// ErrPublisherClosed is returned once Close has run.
var ErrPublisherClosed = errors.New("publisher is closed")

// Publish sends one message and waits for the broker to acknowledge it.
//
// The reconnect-on-failure path is deliberately simple: drop the connection
// and return the error. The relay already retries — the row stays unpublished
// and comes back on the next poll — so adding a second retry loop here would
// only make the failure harder to reason about and the backlog harder to
// measure. The next Publish re-dials.
func (p *RabbitPublisher) Publish(ctx context.Context, exchange string, msg Message) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return ErrPublisherClosed
	}
	if p.channel == nil || p.channel.IsClosed() {
		if err := p.connect(); err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(ctx, publishTimeout)
	defer cancel()

	headers := amqp.Table{
		"aggregate_type": msg.AggregateType,
		"aggregate_id":   msg.AggregateID,
		"occurred_at":    msg.OccurredAt.UTC().Format(time.RFC3339Nano),
	}
	if msg.TraceID != "" {
		headers["trace_id"] = msg.TraceID
	}

	confirm, err := p.channel.PublishWithDeferredConfirmWithContext(
		ctx,
		exchange,
		// The routing key is the event type, so a consumer binds by pattern.
		msg.EventType,
		// mandatory: fail rather than silently discard a message that matches
		// no queue. A message routed nowhere is almost always a missing
		// binding, and finding that out months later from a support ticket is
		// the expensive way.
		true,
		false, // immediate is deprecated and unsupported by RabbitMQ
		amqp.Publishing{
			MessageId:   msg.ID,
			Type:        msg.EventType,
			ContentType: "application/json",
			Body:        msg.Payload,
			Timestamp:   msg.OccurredAt.UTC(),
			Headers:     headers,
			// Persistent, so a broker restart does not lose the message.
			// Combined with a durable exchange and durable queues on the
			// consumer side, this is what makes the delivery guarantee real
			// rather than aspirational.
			DeliveryMode: amqp.Persistent,
		},
	)
	if err != nil {
		p.dropConnection()
		return fmt.Errorf("publish %s: %w", msg.EventType, err)
	}

	ok, err := confirm.WaitContext(ctx)
	if err != nil {
		p.dropConnection()
		return fmt.Errorf("await confirm for %s: %w", msg.EventType, err)
	}
	if !ok {
		// A nack means the broker explicitly refused the message — typically
		// a full disk or a memory alarm. Returning an error leaves the row
		// unpublished, which is exactly right: the message is not lost, it is
		// waiting.
		return fmt.Errorf("broker nacked message %s (%s)", msg.ID, msg.EventType)
	}

	// An ack is not yet proof of delivery. AMQP sends basic.return before
	// basic.ack for a mandatory message that matched no queue, so a message
	// the broker discarded arrives here looking exactly like a success.
	// Checking now — after the ack, which is when the return has definitely
	// been delivered — is what makes `mandatory` mean anything.
	if ret, returned := p.takeReturn(); returned {
		// Almost always a missing binding. Returning an error keeps the row
		// unpublished, so the backlog grows visibly instead of the events
		// disappearing and somebody noticing months later from a support
		// ticket.
		return fmt.Errorf("message %s (%s) was unroutable: %d %s",
			msg.ID, msg.EventType, ret.ReplyCode, ret.ReplyText)
	}

	return nil
}

// takeReturn drains one pending return without blocking.
//
// Publishes are serialised by the mutex, so any return sitting here belongs to
// the publish that just completed.
func (p *RabbitPublisher) takeReturn() (amqp.Return, bool) {
	select {
	case ret, open := <-p.returns:
		if !open {
			return amqp.Return{}, false
		}
		return ret, true
	default:
		return amqp.Return{}, false
	}
}

// dropConnection discards a connection that has already failed, so the next
// Publish re-dials rather than retrying on a socket that is not coming back.
func (p *RabbitPublisher) dropConnection() {
	if p.channel != nil {
		_ = p.channel.Close()
		p.channel = nil
		// Closing the channel closes the returns channel too; dropping the
		// reference stops takeReturn reading from a dead one.
		p.returns = nil
	}
	if p.conn != nil {
		_ = p.conn.Close()
		p.conn = nil
	}
}

func (p *RabbitPublisher) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil
	}
	p.closed = true

	var errs []error
	if p.channel != nil && !p.channel.IsClosed() {
		errs = append(errs, p.channel.Close())
	}
	if p.conn != nil && !p.conn.IsClosed() {
		errs = append(errs, p.conn.Close())
	}
	return errors.Join(errs...)
}

// NopPublisher discards every message.
//
// It is what the worker uses when RABBITMQ_ENABLED is false, which is the
// default until there is an actual consumer. The outbox is still written in
// that mode and the relay still runs — so when the broker is switched on, the
// backlog is there and nothing was lost in the meantime.
//
// It is NOT a silent no-op: it logs, because a production deployment that
// accidentally ships with the broker disabled should be noticeable in the
// first minute rather than in the first postmortem.
type NopPublisher struct {
	log zerolog.Logger
}

func NewNopPublisher(log zerolog.Logger) *NopPublisher {
	log.Warn().Msg("rabbitmq disabled; outbox messages will be marked published without being delivered")
	return &NopPublisher{log: log}
}

var _ Publisher = (*NopPublisher)(nil)

func (p *NopPublisher) Publish(_ context.Context, _ string, msg Message) error {
	p.log.Debug().
		Str("event_type", msg.EventType).
		Str("message_id", msg.ID).
		Msg("discarding outbox message; broker disabled")
	return nil
}

func (p *NopPublisher) Close() error { return nil }
