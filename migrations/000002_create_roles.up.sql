-- Roles and permissions.
--
-- Permissions are stored as rows rather than as a JSONB blob on the role.
-- The deciding question is always "will I filter or join on this?" — here the
-- answer is yes ("which roles grant user:delete?" is a real audit question),
-- so it is relational. JSONB is reserved for payloads we only ever read whole
-- (see the outbox in migration 4).

CREATE TABLE roles (
    id          UUID        PRIMARY KEY,
    name        TEXT        NOT NULL,
    description TEXT        NOT NULL DEFAULT '',

    -- System roles cannot have their permissions edited. Without this flag an
    -- administrator can strip rights from the admin role and lock the
    -- organisation out of its own account, with no way back in.
    is_system   BOOLEAN     NOT NULL DEFAULT FALSE,

    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT roles_name_check CHECK (char_length(name) BETWEEN 1 AND 64),
    -- The character set is restricted, not merely lowercased. Role names are
    -- aggregated with string_agg(name, ',') by the read store and are embedded
    -- in JWT claims, so a name containing a comma or a quote would corrupt one
    -- and complicate the other. Enforcing the shape here means neither of
    -- those code paths needs to defend itself.
    CONSTRAINT roles_name_shape_check CHECK (name ~ '^[a-z0-9_-]+$')
);

-- Roles are never soft-deleted, so a plain unique index is correct here. Using
-- a partial index "for consistency" would be cargo-culting: the predicate
-- would always be true and the index would just be harder to read.
CREATE UNIQUE INDEX roles_name_uniq ON roles (name);

CREATE TABLE permissions (
    id          UUID        PRIMARY KEY,
    -- "<resource>:<action>", e.g. user:create
    code        TEXT        NOT NULL,
    description TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT permissions_code_check CHECK (code ~ '^[a-z0-9_.*-]+:[a-z0-9_.*-]+$')
);

CREATE UNIQUE INDEX permissions_code_uniq ON permissions (code);

-- Join table. The composite primary key does three jobs at once: it enforces
-- that a permission is granted to a role at most once, it provides the index
-- for "permissions of this role", and it avoids a surrogate key nobody would
-- ever reference.
CREATE TABLE role_permissions (
    role_id       UUID NOT NULL,
    permission_id UUID NOT NULL,
    granted_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (role_id, permission_id),

    -- CASCADE is right for an owned child: deleting a role must remove its
    -- grants, and no other meaning exists for an orphaned grant row.
    CONSTRAINT role_permissions_role_fkey FOREIGN KEY (role_id)
        REFERENCES roles (id) ON DELETE CASCADE,
    CONSTRAINT role_permissions_permission_fkey FOREIGN KEY (permission_id)
        REFERENCES permissions (id) ON DELETE CASCADE
);

-- PostgreSQL does NOT create an index on the referencing side of a foreign
-- key. Without this one, deleting a permission forces a sequential scan of
-- role_permissions to check the constraint — and takes a lock while it does.
-- The composite PK already covers the (role_id, ...) direction.
CREATE INDEX role_permissions_permission_idx ON role_permissions (permission_id);

CREATE TABLE user_roles (
    user_id    UUID NOT NULL,
    role_id    UUID NOT NULL,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    granted_by UUID,

    PRIMARY KEY (user_id, role_id),

    CONSTRAINT user_roles_user_fkey FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    -- RESTRICT, not CASCADE: deleting a role that users still hold should fail
    -- loudly rather than silently stripping access from everyone who had it.
    CONSTRAINT user_roles_role_fkey FOREIGN KEY (role_id)
        REFERENCES roles (id) ON DELETE RESTRICT,
    -- SET NULL: we keep the fact that a grant happened even if the granting
    -- administrator's account is later removed.
    CONSTRAINT user_roles_granted_by_fkey FOREIGN KEY (granted_by)
        REFERENCES users (id) ON DELETE SET NULL
);

CREATE INDEX user_roles_role_idx ON user_roles (role_id);

-- Seed the system roles and the permission catalogue.
--
-- Fixed UUIDs, not gen_random_uuid(): seeded identifiers must be identical in
-- every environment so that configuration, tests and support scripts can refer
-- to "the admin role" by a known id.
INSERT INTO roles (id, name, description, is_system) VALUES
    ('01930000-0000-7000-8000-000000000001', 'admin',   'Full administrative access', TRUE),
    ('01930000-0000-7000-8000-000000000002', 'support', 'Read-only access to user records', TRUE),
    ('01930000-0000-7000-8000-000000000003', 'user',    'Default role for a registered user', TRUE);

INSERT INTO permissions (id, code, description) VALUES
    ('01930001-0000-7000-8000-000000000001', 'user:create', 'Create users'),
    ('01930001-0000-7000-8000-000000000002', 'user:read',   'Read user records'),
    ('01930001-0000-7000-8000-000000000003', 'user:update', 'Update user records'),
    ('01930001-0000-7000-8000-000000000004', 'user:delete', 'Delete user records'),
    ('01930001-0000-7000-8000-000000000005', 'role:read',   'Read roles'),
    ('01930001-0000-7000-8000-000000000006', 'role:assign', 'Assign roles to users');

-- admin holds everything, support reads only, and the default user role holds
-- nothing: ownership-based access ("you may read yourself") is a resource-level
-- check in the application, not a permission, because middleware cannot see
-- which record is being requested.
INSERT INTO role_permissions (role_id, permission_id)
SELECT '01930000-0000-7000-8000-000000000001', id FROM permissions;

INSERT INTO role_permissions (role_id, permission_id)
SELECT '01930000-0000-7000-8000-000000000002', id FROM permissions
WHERE code IN ('user:read', 'role:read');

COMMENT ON TABLE role_permissions IS 'Grants. Composite PK enforces uniqueness and serves the role -> permissions lookup.';
COMMENT ON COLUMN roles.is_system IS 'System roles are immutable; see the lockout rationale in the domain model.';
