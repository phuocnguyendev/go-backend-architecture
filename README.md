# backend

A modular monolith in Go: Clean Architecture layering inside each bounded
context, DDD where invariants exist, CQRS Lite over a single PostgreSQL
database.

Replace the module path `github.com/phuocnguyendev/go-backend-architecture` with your own before the
first commit (`go mod edit -module <path>` then a find-and-replace on imports).

## Status

| Phase | Contents | State |
|-------|----------|-------|
| 1 | Platform: config, logging, errors, HTTP envelope, database + transactions, telemetry, middleware, bootstrap, graceful shutdown, probes, Docker, CI | done |
| 2 | Identity domain model, value objects, aggregate, domain events, ports, SQL migrations | done |
| 3 | Application commands/queries, GORM repository, raw-SQL read store, Argon2 hasher, JWT issuer, outbox, repository integration tests | done |
| 4 | HTTP handlers, routes, auth + RBAC middleware, rate limiting, Swagger, API integration tests | done |
| 5 | Worker + outbox publisher, Redis cache decorator, ADR documents, seed data | done |

## Running locally

```bash
cp .env.example .env
make up           # postgres + redis
make migrate-up
make seed email=admin@example.com    # prints a generated password once
make run
```

In a second terminal, the background process:

```bash
make run-worker
```

The API listens on `:8080`; metrics and detailed health are on `:9090`, which
must never be exposed through a public load balancer.

```bash
make test               # unit tests only, fast
make test-integration   # includes Testcontainers suites
make check              # what CI runs on a pull request
```

`make test` passes `-short`, which skips the Testcontainers suites.
`make test-integration` runs them and **requires Docker**; without it they fail
rather than skip, so a CI runner with no Docker cannot produce a green build
with zero integration coverage.

The integration suites are split by what they can prove:

- `internal/.../persistence` — that the SQL is valid, that the partial unique
  index rejects duplicates, that the optimistic lock locks, that keyset paging
  is stable, and that `AND revoked_at IS NULL` actually serialises two
  concurrent refreshes. All properties of the database, not of the Go code.
- `test/api` — the real router, the real middleware chain and real
  repositories in one process. It catches what no unit test structurally can:
  a route registered without its auth middleware, a permission required on the
  wrong endpoint, and an error that maps to the wrong status after passing
  through three layers of translation.

## The API

Base path `/api/v1`. Every response is one of two shapes — `{"data": ...}` or
`{"error": {"code", "message", "details"}}` — so clients write one parser
rather than one per endpoint. **Branch on `error.code`, never on
`error.message`**: the code is stable, the message is for humans.

| Method | Path | Guard |
|--------|------|-------|
| POST | `/auth/login` | public, rate limited per IP |
| POST | `/auth/refresh` | public, rate limited per IP |
| POST | `/auth/logout` | public, rate limited per IP |
| POST | `/users` | `user:create` (+ `role:assign` if `role_ids` is present) |
| GET | `/users` | `user:read` |
| GET | `/users/search` | `user:read` |
| GET | `/users/me` | any valid token |
| GET | `/users/{id}` | own record, or `user:read` for anyone else's |
| PATCH | `/users/{id}` | `user:update` (+ `role:assign` if `role_ids` is present) |
| DELETE | `/users/{id}` | `user:delete`, and never your own account |

`make swagger` regenerates `api/openapi` from the handler annotations. The
specification is generated rather than hand-written because a hand-maintained
one describes the API as it was when somebody last remembered to update it —
which is worse than having none, since people trust it.

## Sessions

**Access tokens are short-lived JWTs and cannot be revoked.** Their 15-minute
lifetime *is* the window of damage from a stolen one, which is why the config
validator refuses anything above an hour. Permissions are embedded in the
token, so authorization costs no database round trip — and a permission
revoked a minute ago stays effective until the token expires. That is the
trade, stated plainly; a system that cannot accept it needs opaque access
tokens and a lookup per request.

**Refresh tokens are opaque, stored as a SHA-256, and rotate on every use.**
Rotation is what makes theft detectable: a stolen token works exactly once, and
the moment either party presents it again the replay lands on a revoked row and
the entire token family — the login session — is destroyed. The legitimate user
is signed out, which is correct: nothing in the request distinguishes the thief
from the victim.

Logging out ends the session but not the access token already issued. Making it
instant would mean a revocation check on every single request, which is the
round trip the stateless design exists to avoid.

## Processes

Four binaries, one image, one `Container`, one configuration struct.

| Binary | What it does |
|--------|--------------|
| `cmd/api` | Serves HTTP on `:8080`, admin on `:9090` |
| `cmd/worker` | Runs the outbox relay; admin on `:9091` |
| `cmd/migrate` | Applies migrations as a pre-deploy job |
| `cmd/seed` | Creates the first administrator; idempotent |

The API and the worker are split for operational reasons, not as a service
boundary: they have different failure modes and different scaling pressures,
and a broker outage must not be able to stop someone logging in. They share
every package, because a worker with its own config loader is how the two
drift until a release only works if you remember to change both.

## Domain events

A command inserts its events into `outbox_messages` **in the same transaction**
as the state change, so the row and the announcement commit together. The
worker polls that table, publishes to RabbitMQ, and marks the rows published —
in that order.

The guarantee is **at-least-once**. The relay publishes first and marks second,
so a crash between the two re-sends; **consumers must deduplicate on the AMQP
`message-id`.** The opposite order would lose events silently, which is the
one failure nobody can detect.

Rows are claimed with `FOR UPDATE SKIP LOCKED`, so several workers run without
duplicating work or blocking each other. The cost is that **ordering is not
guaranteed** — not even per aggregate. If a consumer needs it, run one relay
instance or partition the claim by `hashtext(aggregate_id::text) % N`.

`RABBITMQ_ENABLED` is false by default. The outbox is still written and the
relay still runs, so the machinery is exercised from day one and there is no
new code path to discover when the broker is switched on.

Two numbers to alert on: `outbox_pending_messages` growing steadily means the
relay is stuck; `outbox_parked_messages` above zero means a message exhausted
its retries and needs a human.

## Caching

Redis caches exactly two reads: `GetByID` (5 minutes, evicted on write) and
`CountByStatus` (30 seconds, TTL only). Lists and search are **not** cached —
the key would have to include the cursor, sort, filter, term and both date
bounds, which is unbounded cardinality against a near-zero hit rate, and the
query it would replace is already an index-only scan.

Writes evict **after** the transaction commits. Evicting inside it leaves a
window in which a concurrent read repopulates from the pre-commit snapshot, and
that stale value then outlives the transaction that caused it.

A cache failure never fails a request — every helper degrades to a miss.

## Authorization

Auth is applied **per route**, never globally with an exemption list. With a
global middleware, forgetting to exempt a new public endpoint makes it require
a token nobody expected, and forgetting to un-exempt a now-private one silently
exposes it. Here the worst mistake is omitting a guard, and `test/api` catches
it as a 401 that never arrives.

Resource-level rules — "you may read your own record" — live in the handler,
not in middleware, because middleware runs before the id has been parsed and
cannot see which record is being asked for.

## Layout

```
cmd/            entrypoints: api, worker, migrate, seed
internal/
  bootstrap/    composition root — the only package that knows every concrete type
  modules/      bounded contexts, each with:
                  domain/         entities, value objects, events, ports
                  application/    commands, queries, DTOs, error translation
                  infrastructure/ repositories, read store, hashing, tokens
                  presentation/   handlers, request DTOs, routes
                  contract/       the ONLY package another module may import
                  module.go       the module's own composition root
  platform/     shared technical infrastructure; no business logic
  shared/kernel/ pure domain primitives; no dependencies
docs/adr/       Architecture Decision Records — why, not what
migrations/     golang-migrate SQL, forward-only in production
test/           architecture rules, API suite, Testcontainers helpers
```

## Why things are the way they are

Fourteen decisions that would be expensive to reverse are recorded in
[docs/adr](docs/adr/README.md), each with the alternatives that were rejected
and — the section that matters most — the signal that should make someone
revisit it. Start with [ADR-0001](docs/adr/0001-modular-monolith.md) if you
are wondering why this is not a set of microservices, or
[ADR-0003](docs/adr/0003-cqrs-lite.md) if you are wondering why reads do not
go through the domain.

## The rules that matter

**Dependencies point inward.** `domain` imports the standard library and
`shared/kernel`, nothing else. `application` knows `domain` and its own ports.
Only `infrastructure` and `presentation` import frameworks.
`test/architecture_test.go` enforces this — a violating import fails CI with
the offending file named, because a layering rule that lives only in a README
is broken within a quarter.

**Modules integrate through contracts.** A module may import another module's
`contract` package and nothing deeper. Also enforced by that test.

**The transaction boundary belongs to the application layer.** Command handlers
call `TxManager.Do`; repositories pull the transaction from the context. No
handler passes a `*gorm.DB` around, and no repository opens its own
transaction.

**Commands go through the domain; queries do not.** Writes load an aggregate
and call a behaviour method, so invariants run. Reads go straight to a
hand-written SQL projection and return a DTO shaped for the response. Forcing
a list endpoint through aggregates is how a read path gets slow.

**The database enforces what must always be true.** Uniqueness is a partial
unique index, not an application check — the application's pre-check only makes
the error friendly; under concurrency the index is what actually holds.

## Migrations

Forward-only in production; `cmd/migrate` refuses `down` when
`APP_ENV=production`. Migrations run as a pre-deploy job, never from the API
process — N replicas racing for the migration lock on every rollout is an
outage waiting to happen.

Breaking schema changes use expand/contract: add nullable column → backfill →
start writing → make `NOT NULL` → drop the old one, across separate releases.
`CREATE INDEX CONCURRENTLY` goes in its own migration.
