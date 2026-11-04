# ADR-0007: Optimistic locking with a version column

**Status:** Accepted · **Date:** 2026-11-04

## Context

Two requests load the same user, each changes a different field, each saves.
The second write overwrites the first, and the first change disappears with no
error anywhere. This is the lost update problem, and it is invisible in
testing because it needs concurrency to appear.

## Decision

Every aggregate row carries a `version` column. Updates assert it:

```sql
UPDATE users SET ..., version = version + 1
 WHERE id = ? AND version = ?
```

Zero rows affected means someone else wrote first. The repository returns
`domain.ErrVersionConflict`, which the error translator maps to **409
Conflict** with the code `USER_VERSION_CONFLICT` and a message telling the
client to reload and retry.

Login bookkeeping is the one place that retries automatically
(`withVersionRetry`, three attempts, re-reading the aggregate each time),
because two concurrent sign-ins to the same account are routine and a 409 on a
correct password is indefensible.

## Alternatives considered

**Pessimistic locking (`SELECT ... FOR UPDATE`).** Correct, and it serialises
every writer on the row for the duration of the transaction. For a workload
where conflicts are rare — which this is — it pays the cost on every request
to avoid a problem that occurs on very few. It also introduces deadlock
potential as soon as a transaction touches two aggregates.

**Last write wins.** What you get by doing nothing. Silent data loss.

**`SERIALIZABLE` isolation.** PostgreSQL would detect the anomaly and abort
one transaction with a serialization failure. That is a correct answer, but it
pushes retry logic into every caller, it aborts on false positives from
predicate locks, and it is a database-wide setting to solve an
aggregate-specific problem.

**Field-level merge.** "Both changed different fields, so merge them." Needs a
per-field conflict policy, and it is wrong whenever two fields are related by
an invariant — which is precisely what an aggregate is for.

## Consequences

**Good.** Lost updates are impossible. No locks are held across a request, so
a slow client cannot block a fast one. The conflict is reported to the client,
which is the only actor that can decide what to do about it.

**Bad.** Clients must handle 409. Any write path that holds an aggregate
across an expensive operation — Argon2 at login, for example — has a wider
conflict window, which is why login re-reads inside the transaction and
retries.

**Accepted risk.** A caller that ignores 409 and retries blindly will
overwrite. The version is deliberately not exposed in the API, so a client
cannot construct a stale-but-plausible write; it must re-read.

## When to revisit

Switch a specific aggregate to pessimistic locking if its conflict rate
becomes high enough that retries dominate — the symptom is a 409 rate above a
few percent on one endpoint, not a general feeling that conflicts happen.

Consider a dedicated non-aggregate write for pure bookkeeping (last login,
counters) if the retry path starts showing up in latency. That means a
narrower repository method, which the current `UserRepository` deliberately
forbids — so it is a real trade, not a free optimisation.
