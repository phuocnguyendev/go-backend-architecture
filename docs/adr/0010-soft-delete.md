# ADR-0010: Soft delete, with a partial unique index

**Status:** Accepted · **Date:** 2026-11-04

## Context

Deleting a user is irreversible and the request is often a mistake. Audit and
compliance obligations usually require knowing that an account existed.
Foreign keys from other tables — sessions, audit entries, anything a future
module adds — would cascade or block.

But a deleted user's email address must become available again, or the person
can never re-register. And a soft-deleted row must never appear in a query
that forgot to filter it.

## Decision

`deleted_at TIMESTAMPTZ NULL`. Deleting sets it and moves the status to
`deactivated`; the row stays.

Uniqueness is a **partial** index:

```sql
CREATE UNIQUE INDEX users_email_active_uniq
    ON users (email) WHERE deleted_at IS NULL;
```

So two deleted users may share an address, and a deleted address can be
registered again — while the invariant still holds for live users.

Every index that serves a query is partial on the same predicate, so the
filter is free rather than a scan-then-discard.

**`gorm.DeletedAt` is deliberately not used.** The filter is written out in
every query. The aggregate refuses mutation after deletion (`mutable()`), so
the rule is enforced in the domain as well as in SQL.

## Alternatives considered

**Hard delete.** Simplest. Irreversible, destroys the audit trail, and forces
`ON DELETE CASCADE` or `SET NULL` on every referencing table — which means a
mistaken delete silently removes related data too.

**`gorm.DeletedAt` with automatic filtering.** Convenient and invisible, which
is the problem. The filter is applied by the ORM, so it is absent from any raw
SQL path — and the read store is entirely raw SQL. A developer debugging "why
does this return nothing" has no filter to find in the query, and a reviewer
has no filter to check. Writing it out costs a line and makes the rule
visible.

**Move deleted rows to an archive table.** Keeps the live table small and the
queries unconditional. Costs a second schema that must be migrated in step,
and makes "restore this user" a cross-table operation.

**Status `deactivated` with no `deleted_at`.** Conflates two different things:
"this account may not sign in" and "this record is withdrawn". The first is
reversible and the second releases the email address.

## Consequences

**Good.** Deletes are reversible by an operator. The audit trail survives.
Foreign keys never cascade. The email address is released immediately.
Partial indexes mean the live-row queries never pay for deleted rows.

**Bad.** Every query must filter, and forgetting is a correctness bug that
returns too much rather than failing loudly. The table grows forever. "Delete
my account" under GDPR is **not** satisfied by this — that needs a genuine
erasure or anonymisation path, which does not exist yet and is the one real
gap here.

**Accepted risk.** A raw query that omits the filter leaks deleted users. The
integration tests cover the read store's queries specifically for this; a new
query is on its author.

## When to revisit

Add an anonymisation job — overwrite email and name, keep the id and
timestamps — when a GDPR erasure request arrives. That is a legal requirement,
not an optimisation, and it should be built before one arrives rather than
after.

Add a retention job moving rows deleted more than N months ago to an archive
table when the live table's size starts affecting query plans.
