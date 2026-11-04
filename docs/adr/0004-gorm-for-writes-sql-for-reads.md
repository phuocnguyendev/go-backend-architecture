# ADR-0004: GORM for writes, hand-written SQL for reads

**Status:** Accepted · **Date:** 2026-11-04

## Context

Go has no obvious default for database access. The write path and the read
path want different things from a library, and picking one tool for both means
one of them is served badly.

Writes are repetitive: insert a row, update a row by primary key, replace a
child collection. The SQL is boring and there is a lot of it.

Reads are where the performance is. They need `string_agg` with `FILTER`,
row-wise keyset comparison, trigram similarity, `COUNT(*) FILTER (WHERE ...)`.
Expressing those through a query builder produces code that is longer than the
SQL, harder to read than the SQL, and impossible to paste into `EXPLAIN`.

## Decision

**Writes use GORM**, against unexported row structs in `persistence/rows.go`.
Updates use an explicit column map, never a struct — GORM skips zero values
when updating from a struct, so `failed_logins = 0` after a successful login
would be silently dropped.

**Reads use hand-written SQL** executed through GORM's `Raw(...).Scan(...)`,
which is being used as a driver rather than as an ORM.

GORM's conveniences are deliberately not used: no `AutoMigrate` (migrations
are versioned files), no `gorm.DeletedAt` (the soft-delete filter is written
out in each query where a reviewer can see it), no associations or preloading
(the aggregate decides what it loads).

## Alternatives considered

**GORM for everything.** The read queries would be unreadable or impossible.
`GREATEST(similarity(full_name, @term), similarity(email, @term))` has no
builder expression, and the keyset predicate `(created_at, id) < (?, ?)` would
become a raw fragment anyway.

**sqlc.** Generates type-safe Go from SQL, and is genuinely excellent for the
read side. Rejected because the write side would then be hand-written SQL too
— every insert, every update, every optimistic-lock assertion — which is a lot
of boilerplate for the boring half, plus a code-generation step in the build.
Worth reconsidering if the read surface grows much larger.

**sqlx.** Thinner than GORM and would serve reads well. Would leave the write
side writing `INSERT` statements by hand for the same reason as sqlc.

**Raw `database/sql` everywhere.** Maximum control, maximum boilerplate. Every
query becomes manual `rows.Scan` into the right fields in the right order,
which is a correctness hazard rather than a stylistic one.

## Consequences

**Good.** Read queries are SQL you can paste straight into `psql` and
`EXPLAIN`. The write side is short. One dependency, not two.

**Bad.** Read-store SQL is not checked by the compiler — a typo in a column
name is a runtime error, which is exactly why those queries are covered by
integration tests against a real PostgreSQL. Two styles in one package takes a
moment to get used to.

**Accepted risk.** GORM's zero-value behaviour on struct updates is a sharp
edge. It is mitigated by the explicit column map and pinned by a test that
asserts a zero value is written.

## When to revisit

Adopt sqlc when the number of read queries makes "the compiler does not check
this SQL" a recurring source of bugs rather than a theoretical one — say,
twenty or more distinct queries.

Reconsider GORM on the write side if its behaviour surprises the team a second
time. One documented sharp edge is a comment; two is a signal that the
abstraction is not paying for itself.
