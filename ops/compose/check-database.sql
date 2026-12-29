-- What ./fleet asks the database before the server starts (FR-6.15, ADR 0049 sections 6, 8 and 12), as the app's role cmdb,
-- in cmdb_production. It changes nothing. One line for each problem, "problem: ...", then "data: yes" or "data: no":
-- whether the server has set this database up before, so new keys must not be made for it.
SELECT 'problem: ' || problem FROM (
  SELECT 'the role cmdb is a superuser, or can become one through ' || pg_catalog.string_agg(rolname, ', ' ORDER BY rolname)
         || '. The audit log could then be changed. Give the server a role of its own (NOSUPERUSER)' AS problem
  FROM pg_catalog.pg_roles
  WHERE (rolsuper OR rolname IN ('pg_execute_server_program', 'pg_write_server_files', 'pg_create_subscription'))
    AND pg_catalog.pg_has_role(current_user, oid, 'MEMBER')
  HAVING pg_catalog.count(*) > 0
  UNION ALL
  SELECT 'the role cmdb has CREATEROLE, which before PostgreSQL 16 lets it become a superuser'
  FROM pg_catalog.pg_roles
  WHERE rolname = current_user AND rolcreaterole AND pg_catalog.current_setting('server_version_num')::int < 160000
  UNION ALL
  SELECT 'the database ' || name || ' does not exist'
  FROM pg_catalog.unnest(ARRAY['cmdb_production_cache', 'cmdb_production_queue', 'cmdb_production_cable']) AS name
  WHERE NOT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datname = name)
) AS problems;
SELECT 'data: ' || CASE WHEN pg_catalog.to_regclass('public.schema_migrations') IS NULL THEN 'no' ELSE 'yes' END;
