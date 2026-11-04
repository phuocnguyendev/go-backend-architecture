# ADR-0005: Transactional outbox for domain events

**Status:** Accepted · **Date:** 2026-11-04

## Context

A command must do two things: change state, and tell the rest of the system.
Those are writes to two different systems, and there is no transaction that
spans both.

Writing to PostgreSQL and then publishing to RabbitMQ is a dual write. If the
process dies between them, the user is created and nobody is told —
permanently, silently, with nothing in any log to indicate it happened.
Publishing first is worse: consumers act on something that never happened and
cannot be undone.

## Decision

Events are inserted into `outbox_messages` **in the same transaction** as the
state change. A separate process (`cmd/worker`) polls the table, publishes to
the broker, and marks rows published.

The relay publishes first and marks second. It claims rows with
`FOR UPDATE SKIP LOCKED`, which lets several instances run without duplicating
work or blocking each other.

The guarantee is **at-least-once**. Consumers must deduplicate on the message
id, which is carried as the AMQP `message-id`.

## Alternatives considered

**Dual write with a retry.** The failure mode is not transient, so retrying
does not address it: the process that would do the retrying is the one that
died.

**Two-phase commit across PostgreSQL and RabbitMQ.** Technically available via
XA. In practice it means a transaction coordinator, in-doubt transactions that
need manual resolution, and a hard availability coupling between the database
and the broker. Nobody runs this by choice.

**Mark published first, then publish.** At-most-once. Converts a duplicate
that consumers can detect into a loss that nobody can. The ordering here is
the single most important line in the relay.

**Change data capture (Debezium on the WAL).** Genuinely good, and removes the
polling entirely. Costs a Kafka Connect cluster, a schema registry and
operational expertise that this system does not have. The outbox table is also
a deliberate, reviewable list of what the system publishes; CDC on domain
tables publishes whatever the schema happens to contain.

**`LISTEN`/`NOTIFY` instead of polling.** Cuts latency from one poll interval
to milliseconds. Costs a dedicated connection per instance, a payload size
limit, and — the part that bites — no delivery at all for events committed
while the listener was disconnected. A NOTIFY-driven relay still needs the
polling loop as a backstop, so the backstop was built first.

## Consequences

**Good.** No event is ever lost once its transaction commits. The pending
backlog is a number you can graph and alert on. Events can be replayed from
the table after a consumer bug. The system works with the broker switched off
entirely — rows accumulate and drain when it comes back.

**Bad.** Publishing latency is up to one poll interval (1s by default).
Consumers must be idempotent, which is a real constraint on everything
downstream. The table grows and needs a retention job.

**No ordering guarantee.** With `SKIP LOCKED` and more than one relay, two
workers publish concurrently and the broker can see events out of
`occurred_at` order — even for the same aggregate. If a consumer needs
ordering, run a single relay instance, or partition the claim query by
`hashtext(aggregate_id::text) % N`.

**Accepted risk.** A poison message is parked after 10 attempts rather than
retried forever. It is not lost, but it will not be delivered without a human,
which is why `outbox_parked_messages` above zero is an alert.

## When to revisit

Add `LISTEN`/`NOTIFY` on top of the polling loop when somebody can state the
latency requirement it is for — not before.

Move to CDC if the outbox write itself becomes a measurable cost on the
command path, which would mean event volume far beyond what polling can keep
up with.

Partition the claim query when one relay instance cannot drain the backlog
within the poll interval.
