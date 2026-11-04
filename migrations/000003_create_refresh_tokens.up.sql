-- Refresh tokens with rotation and reuse detection.
--
-- Why opaque tokens in a table rather than a refresh JWT: a JWT cannot be
-- revoked. Ending a session, or cutting off a stolen token, would require a
-- blocklist — which is a database lookup on every refresh anyway, so the JWT
-- buys nothing and costs the ability to revoke.

CREATE TABLE refresh_tokens (
    id          UUID        PRIMARY KEY,
    user_id     UUID        NOT NULL,

    -- A token family is one login session. Every rotation creates a new row in
    -- the same family. If a token that has already been used is presented
    -- again, the whole family is revoked: either an attacker is replaying a
    -- stolen token, or the legitimate client is, and we cannot tell which — so
    -- the safe response is to end the session and force a fresh login.
    family_id   UUID        NOT NULL,

    -- SHA-256 of the opaque token, never the token itself. A database dump
    -- then yields no usable sessions. SHA-256 is correct here rather than
    -- Argon2: the token is 256 bits of CSPRNG output, so there is nothing to
    -- brute force, and refresh happens often enough that a slow hash would be
    -- a self-inflicted performance problem.
    token_hash  BYTEA       NOT NULL,

    expires_at  TIMESTAMPTZ NOT NULL,
    -- Set when the token is rotated away or the family is revoked. Presenting
    -- a token whose revoked_at is non-null is the reuse signal.
    revoked_at  TIMESTAMPTZ,
    -- The token that replaced this one, for tracing a session's history during
    -- an incident.
    replaced_by UUID,

    -- Captured for the "your account was accessed from a new device" email and
    -- for incident response. Note these are personal data: they are subject to
    -- the same retention policy as the rest of the account.
    user_agent  TEXT,
    ip_address  INET,

    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT refresh_tokens_user_fkey FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT refresh_tokens_replaced_by_fkey FOREIGN KEY (replaced_by)
        REFERENCES refresh_tokens (id) ON DELETE SET NULL,
    CONSTRAINT refresh_tokens_hash_length_check CHECK (octet_length(token_hash) = 32),
    CONSTRAINT refresh_tokens_expiry_check      CHECK (expires_at > created_at)
);

-- The lookup path for every refresh request: find the row by token hash.
-- UNIQUE as well as indexed, because a hash collision here would mean one
-- user's token authenticating as another.
CREATE UNIQUE INDEX refresh_tokens_hash_uniq ON refresh_tokens (token_hash);

-- Revoking a family on reuse detection must be a single fast UPDATE.
-- Partial: revoked rows are never the target of a revocation.
CREATE INDEX refresh_tokens_family_live_idx
    ON refresh_tokens (family_id)
    WHERE revoked_at IS NULL;

-- "Sign out everywhere", and the FK-delete path from users.
CREATE INDEX refresh_tokens_user_idx ON refresh_tokens (user_id);

-- Supports the cleanup job that deletes expired rows. Without a retention job
-- this table grows without bound — one row per refresh per user, forever.
CREATE INDEX refresh_tokens_expires_idx ON refresh_tokens (expires_at);

COMMENT ON TABLE  refresh_tokens IS 'One row per issued refresh token. Rotated on every use; reuse revokes the whole family.';
COMMENT ON COLUMN refresh_tokens.family_id IS 'A login session. Reuse of any consumed token in a family revokes the entire family.';
COMMENT ON COLUMN refresh_tokens.token_hash IS 'SHA-256 of the opaque token. The plaintext token is never stored.';
