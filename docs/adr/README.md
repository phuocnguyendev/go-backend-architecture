# Architecture Decision Records

Each file records one decision that was expensive to make and would be
expensive to reverse. The format is deliberately short — context, decision,
alternatives, consequences, and when to revisit.

**Why these exist.** Six months from now, somebody will look at the keyset
pagination, or the fact that reads bypass the aggregate, and conclude it is
accidental complexity. They will be wrong, but they will have no way to know
that, because the reasoning lived in a conversation that is gone. An ADR is
how a decision defends itself after everyone who made it has moved on.

**What belongs here.** A decision belongs in an ADR when reversing it would
mean changing many files, a migration, or a client contract. "We used
`errors.Join` here" does not. "Reads do not go through the domain" does.

**They are immutable.** An ADR is never edited to reflect a new decision.
Superseding one means writing a new record that says so and marking the old
one `Superseded by ADR-00XX`. The value is in the history: knowing that a
decision was reconsidered and why it changed is worth more than a document
that always agrees with the current code.

**The "when to revisit" section is the important one.** Most of these
decisions are correct for the system's current size and will stop being
correct at some point. Naming the signal in advance is what stops a team
either clinging to a choice past its usefulness or rewriting something that is
still fine.

| ADR | Decision | Status |
|-----|----------|--------|
| [0001](0001-modular-monolith.md) | Modular monolith, not microservices | Accepted |
| [0002](0002-clean-architecture-layering.md) | Clean Architecture, enforced by a test | Accepted |
| [0003](0003-cqrs-lite.md) | CQRS Lite: two code paths, one database | Accepted |
| [0004](0004-gorm-for-writes-sql-for-reads.md) | GORM for writes, hand-written SQL for reads | Accepted |
| [0005](0005-transactional-outbox.md) | Transactional outbox for domain events | Accepted |
| [0006](0006-keyset-pagination.md) | Keyset pagination, offset only for ranked search | Accepted |
| [0007](0007-optimistic-locking.md) | Optimistic locking with a version column | Accepted |
| [0008](0008-jwt-and-rotating-refresh-tokens.md) | Short JWTs plus rotating opaque refresh tokens | Accepted |
| [0009](0009-argon2id-password-hashing.md) | Argon2id with parameters in the hash | Accepted |
| [0010](0010-soft-delete.md) | Soft delete with a partial unique index | Accepted |
| [0011](0011-manual-dependency-injection.md) | Manual constructor DI, no container library | Accepted |
| [0012](0012-testcontainers-and-fakes.md) | Testcontainers for SQL, hand-written fakes elsewhere | Accepted |
| [0013](0013-error-envelope-and-codes.md) | One error envelope with stable codes | Accepted |
| [0014](0014-redis-cache-scope.md) | Cache single reads only, evict on write | Accepted |
