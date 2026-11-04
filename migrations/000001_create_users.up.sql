-- Conventions used by every migration in this project:
--
--   * snake_case for every identifier; plural table names.
--   * UUID primary keys, supplied by the application (UUIDv7), never a
--     database default. The aggregate owns its identity before it is persisted,
--     which is what lets a domain event reference the new id inside the same
--     transaction.
--   * timestamptz everywhere, never timestamp. `timestamp` has no zone and is
--     the root cause of an entire genre of twice-a-year bugs.
--   * Business rules that must hold regardless of which code writes are CHECK
--     constraints. The application is not the only thing that writes to a
--     database: there are migrations, support scripts and the occasional
--     emergency psql session.
--   * Explicit constraint names. An auto-generated name cannot be matched
--     reliably in Go when translating a violation into a domain error.

-- pg_trgm backs substring search on full_name. On a managed instance this may
-- need to be enabled by the platform team; it is listed first so the migration
-- fails immediately rather than halfway through.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE users (
    id                UUID        PRIMARY KEY,

    -- TEXT rather than VARCHAR(255): in PostgreSQL they are the same type
    -- internally, and a length CHECK is both clearer and alterable without a
    -- table rewrite. citext was considered and rejected — it changes operator
    -- behaviour invisibly, and the domain already normalises to lowercase.
    email             TEXT        NOT NULL,
    email_verified_at TIMESTAMPTZ,

    -- The Argon2id PHC string, e.g.
    -- $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>. Storing the parameters
    -- inside the hash is what allows the cost to be raised later and old
    -- hashes to be upgraded transparently on the user's next login.
    password_hash     TEXT        NOT NULL,

    full_name         TEXT        NOT NULL,
    status            TEXT        NOT NULL DEFAULT 'pending',

    failed_logins     INTEGER     NOT NULL DEFAULT 0,
    last_login_at     TIMESTAMPTZ,

    -- Optimistic locking. Every UPDATE asserts the version it read, so two
    -- concurrent writers cannot silently overwrite each other. Far cheaper
    -- than SELECT FOR UPDATE, which would hold a row lock across application
    -- think-time.
    version           INTEGER     NOT NULL DEFAULT 1,

    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- Soft delete, used here because the row is referenced by audit records
    -- and because "who performed this action" must stay answerable. Note that
    -- soft delete is NOT applied blanket-wide: join tables and tokens below
    -- are hard-deleted, because nothing needs to recover them.
    deleted_at        TIMESTAMPTZ,

    -- Status is a TEXT + CHECK rather than a native ENUM. Adding a value to an
    -- enum type is ALTER TYPE, which cannot run inside a transaction with
    -- other changes in older versions and is awkward to roll back; adding a
    -- value to a CHECK is a cheap constraint swap.
    CONSTRAINT users_status_check
        CHECK (status IN ('pending', 'active', 'suspended', 'deactivated')),

    -- The domain lowercases every address before writing. This asserts it at
    -- the storage layer, so the unique index below cannot be defeated by a
    -- path that skips the domain.
    CONSTRAINT users_email_lowercase_check CHECK (email = lower(email)),
    CONSTRAINT users_email_shape_check     CHECK (email LIKE '%_@_%._%'),
    CONSTRAINT users_email_length_check    CHECK (char_length(email) BETWEEN 3 AND 255),
    CONSTRAINT users_full_name_check       CHECK (char_length(btrim(full_name)) BETWEEN 1 AND 255),
    CONSTRAINT users_failed_logins_check   CHECK (failed_logins >= 0),
    CONSTRAINT users_version_check         CHECK (version >= 1)
);

-- Uniqueness that survives soft delete.
--
-- This is the single most important index in the schema, and the reason it is
-- PARTIAL. A plain unique index on email would mean a deleted user's address
-- could never be registered again. With `WHERE deleted_at IS NULL`, the
-- address is released on deletion while remaining unique among live users.
--
-- It is also the authoritative uniqueness guarantee. The application's
-- ExistsByEmail pre-check exists only to produce a friendly error in the
-- common case; under concurrency two requests can both pass it, and this index
-- is what actually stops the duplicate.
CREATE UNIQUE INDEX users_email_active_uniq
    ON users (email)
    WHERE deleted_at IS NULL;

-- Composite index for the default user list:
--   WHERE deleted_at IS NULL AND status = $1
--   ORDER BY created_at DESC, id DESC
--
-- Column order matches the query exactly: equality predicate first, then the
-- sort keys in sort order. Getting this order wrong produces an index the
-- planner will happily ignore. `id` is included as the tiebreaker so keyset
-- pagination is deterministic when two rows share a created_at.
CREATE INDEX users_status_created_idx
    ON users (status, created_at DESC, id DESC)
    WHERE deleted_at IS NULL;

-- The unfiltered list (no status predicate) needs its own leading column.
CREATE INDEX users_created_idx
    ON users (created_at DESC, id DESC)
    WHERE deleted_at IS NULL;

-- Trigram indexes back the search endpoint: both `ILIKE '%term%'` and the
-- pg_trgm `%` similarity operator. A GIN trigram index is what makes a
-- leading-wildcard or ranked search usable at all; a B-tree cannot serve
-- either.
--
-- These two are the most expensive indexes in the schema to maintain, and they
-- exist only because search over name AND email is a stated requirement. If
-- search is dropped, drop these with it — an unused GIN index is pure write
-- amplification.
CREATE INDEX users_full_name_trgm_idx
    ON users USING gin (full_name gin_trgm_ops);

CREATE INDEX users_email_trgm_idx
    ON users USING gin (email gin_trgm_ops);

-- Deliberately NOT created:
--   * an index on email alone (the partial unique index above already serves
--     equality lookups);
--   * an index on status alone (covered as the leading column of
--     users_status_created_idx);
--   * an index on deleted_at (low cardinality; the partial indexes encode it).
-- Every index slows down every write and consumes memory in the buffer cache.
-- Add one when an EXPLAIN shows it is needed, not when a column looks popular.

-- No updated_at trigger. The domain sets updated_at as part of the business
-- operation, and a trigger would silently overwrite it — making the column
-- mean "when a row was touched" instead of "when the business state changed".
-- Those are different facts and only the second one is useful.

COMMENT ON TABLE  users IS 'Authenticatable people. Soft-deleted rows are retained for audit and referential integrity.';
COMMENT ON COLUMN users.version IS 'Optimistic lock; asserted by every UPDATE and incremented on success.';
COMMENT ON COLUMN users.status IS 'Lifecycle: pending -> active -> (suspended <-> active) -> deactivated (terminal).';
