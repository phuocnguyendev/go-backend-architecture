-- Down migrations exist for local development only. In production we roll
-- FORWARD: a down migration that drops a column destroys data the previous
-- release cannot restore, and cmd/migrate refuses to run these when
-- APP_ENV=production.

DROP TABLE IF EXISTS users;

-- pg_trgm is intentionally left installed: other objects may depend on it, and
-- dropping an extension is not a safe inverse of creating one.
