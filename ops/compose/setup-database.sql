-- The role and the four databases of the included PostgreSQL (FR-6.15, ADR 0049 section 8). ./fleet up runs it as the
-- superuser, in the database "postgres", each time: it makes what is missing, so an interrupted first start continues. It
-- never changes the password of a role that is there: with another copy of secrets/ the server is refused, not taken over.
-- The app's password arrives as the psql variable "password", on standard input before this file, never as an argument.
--
-- The role is not a superuser, or the audit log's guard could not hold (ADR 0027). CREATEDB is for the restore drill.
SET log_min_error_statement = panic; -- a statement that fails is not written to the log, since one holds the password
SET log_statement = 'none';
SET log_min_duration_statement = -1;

SELECT pg_catalog.format('CREATE ROLE cmdb LOGIN NOSUPERUSER NOCREATEROLE CREATEDB PASSWORD %L', :'password')
WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'cmdb') \gexec

SELECT pg_catalog.format('CREATE DATABASE %I OWNER cmdb', name)
FROM pg_catalog.unnest(ARRAY['cmdb_production', 'cmdb_production_cache', 'cmdb_production_queue', 'cmdb_production_cable']) AS name
WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname = name) \gexec
