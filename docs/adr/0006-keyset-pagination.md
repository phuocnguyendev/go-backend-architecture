# ADR-0006: Keyset pagination, offset only for ranked search

**Status:** Accepted · **Date:** 2026-11-04

## Context

`LIMIT 20 OFFSET 10000` makes PostgreSQL compute and discard ten thousand
rows. Page one is instant; page five hundred times out. The cost grows with
depth, so the problem appears in production and never in development.

It is also incorrect under concurrent writes. A row inserted while a client is
paging shifts every subsequent page by one, so the client silently re-reads a
row it has already seen — or skips one it has not.

And `COUNT(*)` for a total is a second scan of the filtered set, executed on
every page request.

## Decision

**Lists use keyset pagination.** The client sends an opaque cursor; the server
resolves it to a row-wise comparison:

```sql
WHERE (u.created_at, u.id) < (?, ?)
ORDER BY u.created_at DESC, u.id DESC
```

The cursor is base64url JSON carrying `(created_at, id)`. It is documented as
opaque; its encoding is not part of the API contract.

`limit + 1` rows are fetched so `has_more` is answerable without `COUNT(*)`.
`total` is an optional field that nothing populates by default.

**Sorting is restricted to `created_at`.** That is a consequence, not an
omission: a cursor carrying `(created_at, id)` can only resume a scan ordered
by those columns.

**Ranked search uses offset**, capped at 1000, because relevance scores shift
as data changes and a score-bearing cursor would silently skip or repeat rows.

## Alternatives considered

**Offset everywhere.** Simple, universally understood, and both slow and
incorrect at depth. Acceptable only for sets small enough to never need a
second page.

**Offset with a depth cap.** What search does. Honest for ranked results,
pointless for an ordered list where keyset is strictly better.

**Keyset for search too.** Would need the score in the cursor. Scores are
recomputed per query and change as rows change, so resuming from a score
boundary skips or repeats rows in a way the client cannot detect — a silently
wrong answer, which is worse than a cap.

**Allow sorting on any column.** Would mean either a second cursor shape per
sort key, or a silent fall back to offset when the sort is not the cursor's.
A list endpoint whose pagination semantics change with a query parameter is a
trap: it works in testing and degrades in production, on the sort nobody
tried.

## Consequences

**Good.** Page 1000 costs the same as page 1 — an index seek. Pagination is
stable under concurrent inserts. No `COUNT(*)` on the hot path.

**Bad.** No "jump to page 57", which is genuinely impossible with keyset. No
total count unless an endpoint asks for one. Clients must follow
`next_cursor` rather than computing offsets, which is a one-time integration
cost.

**Accepted risk.** Restricting sort to one column will eventually be
questioned. The ADR exists so the answer is "here is why", rather than someone
adding `sort=email` and quietly breaking the cursor contract.

## When to revisit

Add a sort key by adding its column to the cursor and extending the row-wise
comparison — that is the supported path, and it is a schema change to the
cursor, which means old cursors must be rejected rather than misread.

Add `total` to a specific endpoint when a screen genuinely needs it, as an
opt-in query parameter, so every other caller does not pay for the scan.
