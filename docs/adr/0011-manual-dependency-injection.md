# ADR-0011: Manual constructor injection, no DI container

**Status:** Accepted · **Date:** 2026-11-04

## Context

Something has to decide which concrete types satisfy the interfaces. Go offers
three approaches: a reflection-based container (uber/dig, fx), compile-time
code generation (google/wire), or writing the constructor calls out.

## Decision

Constructors, called in order, in two composition roots:

- `internal/bootstrap` builds the shared infrastructure — config, logger,
  database, cache, transaction manager, metrics, tracing.
- each module's `module.go` builds its own adapters, use cases and handlers.

Every dependency arrives as an interface parameter on a constructor. No
reflection, no code generation, no struct tags.

## Alternatives considered

**uber/fx or dig.** Resolves the graph by reflection at startup. A missing
provider is a runtime panic on boot rather than a compile error, and the
message is a type name rather than a file and line. Lifecycle hooks add a
second mental model for shutdown alongside the one in `bootstrap.Run`. For a
graph this size, the container is more machinery than the thing it manages.

**google/wire.** Compile-time, so a missing provider is a build error —
genuinely good. Costs a code-generation step that must be re-run and committed
on every dependency change, a `wire_gen.go` nobody reads, and a provider-set
dialect to learn. The generated file is almost exactly what `module.go`
already says by hand.

**A global container passed everywhere.** What it looks like when a team skips
this decision. The module's real dependencies become invisible, and a unit
test has to construct a database connection to instantiate a handler that
never touches one.

## Consequences

**Good.** The wiring is ordinary Go: readable top to bottom, navigable by
"go to definition", debuggable with a breakpoint. A missing or mis-wired
dependency is a compile error with a file and a line. `module.go` is an honest
inventory of what the module is made of.

**Bad.** It is manual. Adding a dependency to a use case means editing its
constructor, its call site, and the tests that build it. At twenty modules
that is tedious.

**Accepted risk.** As the graph grows, `module.go` grows. The mitigation is
that a module whose composition root is unreadably long is a module that
should be split — the discomfort is a useful signal rather than a problem to
automate away.

## When to revisit

Adopt wire when the composition roots exceed a few hundred lines each, or when
constructor-signature churn becomes a routine source of merge conflicts. Wire
rather than fx, because a compile-time error keeps the main benefit of this
decision.

Do not adopt a container to avoid typing. The typing is not the cost; the
invisible graph is.
