-- Transactional outbox.
--
-- The problem it solves: a command must both change state and publish an
-- event. Writing to PostgreSQL and then publishing to RabbitMQ is a dual
-- write — if the process dies between the two, the state changed and nobody
-- was told, permanently and silently. Publishing first is worse: consumers act
-- on something that never happened.
--
-- The outbox makes it one write. The event row is inserted in the SAME
-- transaction as the state change, so they commit or roll back together. A
-- separate publisher then moves rows to the broker and marks them published.
--
-- The guarantee is at-least-once delivery: a crash between publishing and
-- marking published re-sends the message. Consumers must therefore be
-- idempotent, keyed on the message id. This is a deliberate trade — the
-- alternative, exactly-once, does not exist across two systems.

CREATE TABLE outbox_messages (
    id             UUID        PRIMARY KEY,

    aggregate_type TEXT        NOT NULL,
    aggregate_id   UUID        NOT NULL,
    event_type     TEXT        NOT NULL,

    -- JSONB is the right choice here and the reason is worth stating, since
    -- JSONB is so often misused: this payload is written once and read whole.
    -- We never filter or join on its contents, so there is nothing to gain
    -- from columns, and the shape legitimately differs per event type.
    -- (Contrast with permissions in migration 2, which ARE filtered on and are
    -- therefore relational.)
    payload        JSONB       NOT NULL,

    -- Carrying the trace context through the broker is what keeps a
    -- distributed trace intact across the async boundary. Without it, the
    -- consumer's work appears as an unrelated trace and the causal link to the
    -- request that triggered it is lost.
    trace_id       TEXT,

    -- When the domain event happened, which is not when it was published.
    -- Consumers that care about ordering or lateness need the former.
    occurred_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at   TIMESTAMPTZ,

    attempts       INTEGER     NOT NULL DEFAULT 0,
    last_error     TEXT,

    CONSTRAINT outbox_attempts_check CHECK (attempts >= 0)
);

-- The publisher's only query:
--   SELECT ... WHERE published_at IS NULL ORDER BY occurred_at LIMIT $1
--   FOR UPDATE SKIP LOCKED
--
-- PARTIAL on `published_at IS NULL` is what keeps this cheap forever. The
-- table accumulates every event ever emitted, but the index contains only the
-- unpublished backlog — normally a handful of rows — so the publisher's scan
-- cost does not grow with history.
--
-- FOR UPDATE SKIP LOCKED is what allows more than one publisher instance to
-- run concurrently without either duplicating work or blocking on the other.
CREATE INDEX outbox_unpublished_idx
    ON outbox_messages (occurred_at)
    WHERE published_at IS NULL;

-- For replaying or auditing one aggregate's history during an incident.
CREATE INDEX outbox_aggregate_idx
    ON outbox_messages (aggregate_type, aggregate_id, occurred_at DESC);

-- Supports the retention job. Published rows are kept for a window (long
-- enough to replay after a consumer bug, short enough that the table does not
-- become the largest in the database) and then deleted.
CREATE INDEX outbox_published_idx
    ON outbox_messages (published_at)
    WHERE published_at IS NOT NULL;

COMMENT ON TABLE  outbox_messages IS 'Transactional outbox. Rows are inserted in the same transaction as the state change they describe.';
COMMENT ON COLUMN outbox_messages.published_at IS 'NULL means pending. Sustained growth of the pending set means the publisher is stuck.';
COMMENT ON COLUMN outbox_messages.payload IS 'Whole-document JSONB: written once, read once, never filtered on.';
