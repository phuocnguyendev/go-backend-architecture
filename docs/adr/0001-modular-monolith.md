# ADR-0001: Modular monolith, not microservices

**Status:** Accepted · **Date:** 2026-11-04

## Context

The system has one bounded context today (identity) and will grow to several.
The default reflex is to start with microservices, on the grounds that
splitting later is hard.

That reflex has the cost model backwards. Splitting a well-separated monolith
is a week of work. Merging two services that should never have been separate,
or moving a boundary that was drawn in the wrong place, is a quarter — because
by then the boundary has a network protocol, a deployment pipeline, a
dashboard and a team attached to it.

And at the start, nobody knows where the boundaries are. Domain boundaries are
discovered by building the thing, not by drawing them in a planning session.

## Decision

One deployable, organised internally by bounded context. Each module owns its
domain, application, infrastructure and presentation layers, and exposes a
single `contract` package to the rest of the system.

Cross-module access is restricted to that contract package, enforced by
`TestModulesDoNotReachIntoEachOther` in `test/architecture_test.go`.

The API and the worker are separate binaries, but they are the same codebase
and the same `Container` — a process split for operational reasons, not a
service boundary.

## Alternatives considered

**Microservices from day one.** Buys independent deploys and independent
scaling. Costs: distributed transactions (or sagas) for operations that are
one `BEGIN` here, network failure as a routine case in every call path, N
pipelines, N dashboards, and a local development story that needs
docker-compose and 8GB of RAM. None of those costs buy anything until there
are teams that genuinely cannot coordinate a deploy.

**A monolith with no internal boundaries.** Cheapest to start. Becomes
impossible to split, because by the time anyone wants to, the handler imports
the repository of three other contexts and nobody can say where one domain
ends.

**A monolith with boundaries documented but not enforced.** This is the one
that looks sensible and fails quietly. A layering rule in a README is broken
within a quarter: someone imports across a boundary to ship a fix, review
misses it, and the erosion is invisible until the split is attempted.

## Consequences

**Good.** One transaction for operations that span modules. One deploy, one
log stream, one trace. A developer runs the whole system with `make up`.
Boundaries can be moved by moving a folder, because nothing outside a module
depends on its internals.

**Bad.** Everything scales together — a module with heavy traffic forces the
whole binary to scale. A panic in one module can take down the process (which
`middleware.Recovery` contains, but the process is still shared). One
database, so one module's runaway query affects everyone.

**Accepted risk.** The boundaries are enforced mechanically, so the main way
this goes wrong is that the boundaries themselves turn out to be wrong. That
is cheap to fix here and expensive to fix after a split, which is the whole
argument.

## When to revisit

Split a module out when **at least two** of these are true, not one:

- Two teams routinely block each other on deploys of the same binary.
- One module's resource profile is genuinely different — it needs GPUs, or
  10x the memory, or a different scaling curve.
- One module's availability requirements differ enough that shared fate is
  unacceptable.
- The module has had a stable contract for months, so the boundary is known
  to be in the right place.

Do **not** split because the repository feels large, because a conference talk
recommended it, or because one endpoint is slow. The first two are not
technical reasons; the third is a query plan.
