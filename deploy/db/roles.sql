-- Run once per PostgreSQL cluster by a database administrator, before the first `gatehouse migrate`.
-- psql -v migrate_password=... -v app_password=... -v retention_password=... -v db=gatehouse -f roles.sql
--
-- gatehouse_owner      owns every object and cannot sign in
-- gatehouse_migrate    may become the owner, for migrations only
-- gatehouse_app        what the gateway uses: it can add audit events but never change or delete one
-- gatehouse_retention  what the audit retention job uses: it can drop a day only after it was sealed and exported
--
-- The line about the schema public counts for the database that psql is connected to, and an administrator is often in another one.
\connect :"db"
BEGIN;
CREATE ROLE gatehouse_owner     NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE gatehouse_migrate   LOGIN PASSWORD :'migrate_password'   NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
CREATE ROLE gatehouse_app       LOGIN PASSWORD :'app_password'       NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE gatehouse_retention LOGIN PASSWORD :'retention_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT gatehouse_owner TO gatehouse_migrate WITH INHERIT FALSE, SET TRUE;
-- For ops.standbys: how far a standby is behind. Nothing else that belongs to the owner reads statistics.
GRANT pg_read_all_stats TO gatehouse_owner;
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO gatehouse_migrate, gatehouse_app, gatehouse_retention;
GRANT CREATE ON DATABASE :"db" TO gatehouse_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
COMMIT;
