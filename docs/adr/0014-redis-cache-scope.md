# ADR-0014: Cache single-entity reads only, and evict on write

**Status:** Accepted · **Date:** 2026-11-04

## Context

Redis is already in the stack for rate limiting. The temptation is to cache
the read path broadly, because caching is easy to add and the benefit is
assumed.

The cost is not the memory. It is invalidation: every cached shape is a shape
that can go stale, and every write then has to know which keys it invalidates.
A cache whose invalidation nobody can state in a sentence becomes a source of
bugs rather than a source of speed.

## Decision

A decorator over `port.UserReadStore`, caching exactly two things:

**`GetByID`**, TTL 5 minutes. One key per user, hit repeatedly for the same
key, and an invalidation rule that fits in a sentence: when that user changes,
evict that key.

**`CountByStatus`**, TTL 30 seconds, no explicit invalidation. Genuinely
expensive (an aggregate over the whole table), one key, and nobody acts on
whether a dashboard number is thirty seconds old.

**`List` and `Search` are not cached.** The key would have to include the
cursor, the sort, the status filter, the search term and both date bounds —
unbounded cardinality against a near-zero hit rate, since every client is on a
different page. Invalidating it would mean evicting every list key on every
user write. The keyset query it would replace is already an index-only scan.

**Writes evict explicitly, after the transaction commits.** `UpdateUser` and
`DeleteUser` take a `port.UserCache` and call it once the commit has
returned. Evicting *inside* the transaction leaves a window in which a
concurrent read repopulates the entry from the pre-commit snapshot — and that
stale value then survives for the full TTL.

**A miss is never cached.** Negative caching would make a user created a
moment ago keep returning 404 for the rest of the TTL, which looks exactly
like the write having failed.

**Cache failure is never request failure.** Every platform cache helper
degrades to "no cached value" on error, and `InvalidateUser` returns nothing.

## Alternatives considered

**No cache at all.** Entirely defensible today — a primary-key lookup with a
join to roles is fast. The decorator exists because the profile read is the
one that scales with traffic rather than with data, and because it is
cheap to switch off by changing one line of wiring.

**TTL only, no explicit eviction.** Much simpler. Fails the most common
interaction in any admin UI: save a user, land back on their detail page, see
the old values for the next five minutes. Users report that as data loss, and
they are not wrong to.

**Cache everything with a short TTL.** Spreads staleness across every endpoint
to buy very little, because the uncached queries are already index scans.

**Invalidate by consuming domain events in the worker.** Elegant, and it makes
eviction asynchronous — so the stale window becomes "however long the relay
takes", which is worse than the synchronous version for the exact interaction
this is meant to fix.

**Write-through caching.** Would keep the entry warm instead of evicting it.
Means the write path constructs the read DTO, which couples the command side
to the query side — the one coupling CQRS exists to remove.

## Consequences

**Good.** The hottest read is served from memory. Invalidation is one rule.
Redis being down degrades latency, never correctness. The application layer
sees only `port.UserReadStore` and cannot tell which implementation it got,
so every query test still runs without Redis.

**Bad.** Two sources of truth for one user record, which is inherent. A failed
eviction serves a stale record until the TTL — which is the reason the TTL is
minutes rather than hours. The DTO shape is now part of a cache key space,
which is why the key carries a `v1` that must be bumped when the shape
changes.

**Accepted risk.** Someone will want to cache lists. The cardinality argument
is in the decorator's own doc comment, where they will see it.

## When to revisit

Cache a list only if a specific, bounded query proves hot — "the first page of
active users, default sort" is a single key and a reasonable thing to cache;
"lists" is not.

Drop the cache entirely if the hit rate is low. A cache below roughly 80% hit
rate is adding a round trip and an invalidation story in exchange for very
little, and removing it is one line in `module.go`.
