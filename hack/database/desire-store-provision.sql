-- Desire Store provisioning — single source of truth
-- Used by: docs/database-provisioning.md (human runbook via \prompt),
--         hack/local-kind/postgres-init.sql (Kind bootstrap),
--         test/e2e/database_fixture_test.go (E2E fixture)
-- Run with: psql -v ON_ERROR_STOP=1 -f thisfile -v api_role=... -v migrate_password=... -v app_password=...

-- Psql variables (override with -v or \set before \include)
\set api_role           'hyperfleet_api'
\set migrate_password   'desire_store_migrate'
\set app_password        'desire_store_app'

-- -----------------------------------------------------------------------
-- 1. hyperfleet DB: revoke PUBLIC, grant API role (atomic — CREATE DATABASE cannot be in txn)
-- -----------------------------------------------------------------------
\set ON_ERROR_STOP on
BEGIN;
GRANT  CONNECT, TEMPORARY ON DATABASE hyperfleet TO :"api_role";
REVOKE CONNECT, TEMPORARY ON DATABASE hyperfleet FROM PUBLIC;
COMMIT;

-- -----------------------------------------------------------------------
-- 2. Desire Store roles — least privilege, no superuser/bypass RLS
-- -----------------------------------------------------------------------
CREATE ROLE desire_store_migrate LOGIN PASSWORD :'migrate_password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

CREATE ROLE desire_store_app LOGIN PASSWORD :'app_password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

-- -----------------------------------------------------------------------
-- 3. desire_store database and grants
-- -----------------------------------------------------------------------
CREATE DATABASE desire_store CONNECTION LIMIT 13;

REVOKE CONNECT, TEMPORARY   ON DATABASE desire_store FROM PUBLIC;
GRANT  CONNECT               ON DATABASE desire_store TO desire_store_migrate, desire_store_app;
GRANT  TEMPORARY             ON DATABASE desire_store TO desire_store_migrate;

\connect desire_store

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- -----------------------------------------------------------------------
-- 4. Schema + default privileges (future tables)
-- -----------------------------------------------------------------------
CREATE SCHEMA desire_store AUTHORIZATION desire_store_migrate;
GRANT  USAGE ON SCHEMA desire_store TO desire_store_app;

ALTER ROLE desire_store_app IN DATABASE desire_store
  SET search_path TO desire_store;

ALTER DEFAULT PRIVILEGES FOR ROLE desire_store_migrate IN SCHEMA desire_store
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO desire_store_app;
