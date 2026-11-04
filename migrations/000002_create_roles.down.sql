-- Reverse dependency order: children before parents, or the foreign keys
-- refuse the drop.
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS role_permissions;
DROP TABLE IF EXISTS permissions;
DROP TABLE IF EXISTS roles;
