# ADR-0012: Testcontainers for SQL, hand-written fakes everywhere else

**Status:** Accepted · **Date:** 2026-11-04

## Context

A mocked repository proves that a handler calls `Save`. It cannot prove that
the partial unique index rejects a duplicate, that the optimistic lock
actually locks, that keyset pagination is stable, or that the SQL is even
valid SQL. Those are properties of the database and the migration, and they
are precisely the ones that break in production.

Equally, running every test against a database makes the suite slow enough
that people stop running it, and a suite nobody runs is worth nothing.

## Decision

**Two tiers, split by what a test can actually prove.**

Unit tests use hand-written fakes in `application/apptest` and run in
milliseconds with `go test -short`.

Integration tests use Testcontainers with `postgres:17-alpine`, run the **real
migration files**, and cover the repositories, the read store, the outbox
relay, the seed command and the full HTTP API.

**Fakes, not generated mocks.** `apptest.UserRepository` enforces uniqueness
and optimistic locking. `apptest.TxManager` snapshots the stores and restores
them on error. `apptest.RefreshTokenRepository` refuses to rotate an
already-consumed token.

**Integration tests fail rather than skip when Docker is absent.** A skip
would turn "Docker is not available in CI" into a green build with no
integration coverage — silent and reassuring, which is the worst combination.

## Alternatives considered

**Generated mocks (mockery, gomock).** Assert that calls happened. They cannot
model behaviour, so "the command failed, therefore nothing was written" passes
against a handler that never opened a transaction. A behaviour-modelling fake
costs more to write once and then catches real bugs.

**A shared CI database.** No container startup. Parallel branches collide,
state leaks between runs, and "did you remember to start postgres?" becomes a
step in every onboarding document.

**SQLite in memory.** Fast. Does not have partial indexes with the same
semantics, `FOR UPDATE SKIP LOCKED`, `pg_trgm`, `string_agg ... FILTER`,
`INET`, or `JSONB`. Every feature the integration tests exist to verify is a
PostgreSQL feature.

**`docker-compose up` before tests.** Works, and it is a separate manual step
that CI and laptops configure differently.

**Skipping integration tests when Docker is missing.** The dangerous
convenience. See above.

## Consequences

**Good.** `make test` runs the fast suite on every save. The schema under test
is byte-for-byte the schema that will be deployed, so a missing index or a
typo in a `CHECK` fails in CI rather than in production. The API suite catches
a route registered without its auth middleware — invisible to every unit test,
because the handler still works.

**Bad.** Integration tests need Docker and take seconds, not milliseconds.
Fakes are code that must be maintained alongside the interfaces they
implement. One container per test binary means per-package startup cost.

**Accepted risk.** A fake can drift from the real implementation — the fake
repository could enforce a rule the real one lost. Mitigated by having both
covered: the same scenarios appear in the fast suite and in the integration
suite.

## When to revisit

Add container reuse (`testcontainers.WithReuse`) if startup cost becomes the
dominant term. It makes tests order-dependent, so it is a trade, not a free
win.

Replace a fake with the real adapter in a test if the fake has ever been wrong
about behaviour that mattered. One drift is a bug; two is a signal that the
fake is not pulling its weight.
