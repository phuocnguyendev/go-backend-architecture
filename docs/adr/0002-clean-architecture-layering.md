# ADR-0002: Clean Architecture layering, enforced by a test

**Status:** Accepted · **Date:** 2026-11-04

## Context

Business rules outlive the frameworks they were first written against. Gin,
GORM and the current broker will all be replaced before the rule "a suspended
user may not sign in" changes. Code that mixes the two has to be rewritten
when either changes.

The usual failure is not that a team disagrees with layering. It is that
layering is documented rather than enforced, so it decays one convenient
import at a time.

## Decision

Dependencies point inward:

```
presentation ──┐
               ├──► application ──► domain ──► shared/kernel
infrastructure ┘
```

- `domain` imports the standard library and `shared/kernel`. Nothing else —
  no Gin, no GORM, no `platform`.
- `application` knows `domain` and its own ports. It does not know HTTP, SQL
  or Redis.
- `infrastructure` and `presentation` are the only layers that touch
  frameworks.
- `platform` is generic technical infrastructure and must not import a
  business module.

`test/architecture_test.go` parses every file's imports and fails the build on
a violation, naming the offending file and the rule.

## Alternatives considered

**Document the rule, trust review.** Free. Also ineffective: the violating
import always arrives inside a pull request that fixes something urgent, and
review is about the fix.

**A linter plugin (depguard, go-arch-lint).** Equivalent in effect and
slightly more configuration. A ~150-line test in the repository has no
external dependency, runs with `go test`, and can express a rule like "a
module may import another module only through `/contract`" without learning a
configuration dialect.

**Separate Go modules per layer.** The compiler would enforce it absolutely.
Costs a `go.mod` per layer, version bumps between them, and an unusable
editing experience. Enormous ceremony for a rule a test already covers.

## Consequences

**Good.** The domain is unit-testable with no infrastructure at all. Replacing
a framework means replacing one layer. A violation fails CI with a message
that names the file and explains the rule, so the fix is obvious to whoever
wrote it.

**Bad.** More indirection than a handler calling GORM directly. A new field
visible in the API passes through the DTO, the aggregate and the row type.
Newcomers need the map before the structure pays off.

**Accepted risk.** Over-applied, this becomes ceremony. The mitigation is that
only one abstraction per concern is allowed: there is exactly one
`UserRepository`, not a repository plus a service plus a manager.

## When to revisit

Loosen a rule when it is being worked around rather than followed — for
example, if `platform/httpx` types start being copied into the application
layer by hand, the rule forbidding that import is costing more than it saves,
and the right fix is a shared kernel type rather than a weaker rule.

Tighten when a new category of leak appears. The rule set is a list; adding to
it is one line.
