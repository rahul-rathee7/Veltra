-- Veltro PostgreSQL 16 bootstrap script (executed once on fresh data volume)
-- Separates schema-owner role (migrations) from runtime app role (RLS enforced).

CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veltro_owner') THEN
    CREATE ROLE veltro_owner
      WITH LOGIN PASSWORD 'veltro_owner_dev'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veltro_app') THEN
    CREATE ROLE veltro_app
      WITH LOGIN PASSWORD 'veltro_app_dev'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

GRANT ALL PRIVILEGES ON DATABASE veltro TO veltro_owner;
GRANT CONNECT ON DATABASE veltro TO veltro_app;

-- Schema ownership & privileges
ALTER SCHEMA public OWNER TO veltro_owner;
GRANT USAGE, CREATE ON SCHEMA public TO veltro_owner;
GRANT USAGE ON SCHEMA public TO veltro_app;

-- Future objects created by veltro_owner are automatically usable by veltro_app
-- (Note: audit_logs will explicitly REVOKE UPDATE, DELETE from veltro_app in its migration.)
ALTER DEFAULT PRIVILEGES FOR ROLE veltro_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO veltro_app;

ALTER DEFAULT PRIVILEGES FOR ROLE veltro_owner IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO veltro_app;
