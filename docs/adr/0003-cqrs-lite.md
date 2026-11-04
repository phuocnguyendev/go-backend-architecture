# ADR-0003: CQRS Lite — two code paths, one database

**Status:** Accepted · **Date:** 2026-11-04

## Context

Reads and writes want different things. A write must load an aggregate so its
invariants run. A read wants five columns for twenty rows, shaped for a
screen.

Forcing both through the same model makes one of them bad. Running a list
endpoint through aggregates means hydrating twenty `User` objects — each with
its value objects and role assignments — to display five fields, and it
couples that endpoint to every future change in the write model.

Full CQRS with separate databases solves this, and brings eventual
consistency, a projection pipeline, and the question "why does the user I just
created not appear in the list" as a permanent feature.

## Decision

Two code paths, one PostgreSQL database.

**Writes** go through the aggregate: load via `domain.UserRepository`, call a
behaviour method, save. Invariants always run.

**Reads** go through `port.UserReadStore` to hand-written SQL that returns a
DTO. No aggregate is constructed. The read store is read-only — no method on
it may write, and none of them run inside the command transaction.

Both paths read the same tables, so a read immediately after a write sees the
write. There is no projection lag because there is no projection.

## Alternatives considered

**One model for both.** Simplest, and the list endpoint pays for it forever.
The coupling is the worse half: a change to the write model changes the shape
of every read.

**Full CQRS with a read database.** Correct at a read:write ratio where the
primary cannot serve both, which is a scale this system is nowhere near.
Brings replication lag into every "create then redirect to detail" flow.

**Event sourcing.** Would give a perfect audit log and arbitrary projections.
Costs: every query becomes a projection, schema evolution becomes event
versioning, and "what is this user's email" stops being a `SELECT`. The audit
requirement here is satisfied by domain events in an outbox.

## Consequences

**Good.** List endpoints are index-only scans returning exactly the needed
columns. The write model is free to change shape without touching read
performance. Read-your-own-writes holds, with no eventual-consistency caveat
in any client.

**Bad.** Two places describe a user: the aggregate and the DTO. A new field
exposed in the API is added in both. Read-store SQL is not type-checked by the
compiler, which is why the integration tests run it against a real PostgreSQL.

**Accepted risk.** Nothing structurally prevents someone adding a write to the
read store. The port's documentation forbids it and review enforces it; the
compiler does not.

## When to revisit

Move reads to a replica when the primary's CPU is dominated by reads **and**
replication lag is acceptable to the product — note the second half, since
"lag is fine" is a product decision, not an infrastructure one.

Consider a denormalised projection when a read needs joins across bounded
contexts, because that is the point at which a hand-written query stops being
expressible without reaching into another module's tables.
