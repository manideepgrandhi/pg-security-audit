-- tests/fixture_db.sql - objects and privileges for the per-database checks. Run by tests/run_tests.sh after tests/fixture.sql.
-- Fake names only. Each database gets its own part: connect with \c first.
\set ON_ERROR_STOP on
\c orders
-- an application schema owned by a service role, with a personal login that should not be there
CREATE SCHEMA app AUTHORIZATION app_inv;
CREATE TABLE app.orders (id int) ;           ALTER TABLE app.orders OWNER TO app_inv;
CREATE TABLE app.customers (id int);         ALTER TABLE app.customers OWNER TO app_inv;
GRANT INSERT, UPDATE, DELETE, TRUNCATE ON app.orders, app.customers TO dev_ramesh;   -- personal login with write
GRANT DELETE ON app.customers TO readonly_bi;                                         -- read-only role with DELETE
GRANT SELECT ON app.orders TO readonly_bi;                                            -- fine
GRANT CREATE ON SCHEMA app TO dev_ramesh;
CREATE TABLE app.scratch_orders (id int);    ALTER TABLE app.scratch_orders OWNER TO dev_ramesh;
CREATE TABLE app.tmp_fix_2025 (id int);      ALTER TABLE app.tmp_fix_2025 OWNER TO dev_ramesh;
-- more than max_objects_listed tables owned by a personal login
CREATE SCHEMA bulk AUTHORIZATION dev_ramesh;
DO $$ BEGIN FOR i IN 1..8 LOOP EXECUTE format('CREATE TABLE bulk.t%s (id int)', i); EXECUTE format('ALTER TABLE bulk.t%s OWNER TO dev_ramesh', i); END LOOP; END $$;
-- object owned by a hidden AWS-style role: never listed
CREATE TABLE app.aws_internal (id int);      ALTER TABLE app.aws_internal OWNER TO rds_helper;
GRANT CREATE ON SCHEMA public TO PUBLIC;
CREATE FUNCTION app.price_lookup() RETURNS int LANGUAGE sql AS 'SELECT 1';   -- PUBLIC can execute by default
ALTER FUNCTION app.price_lookup() OWNER TO app_inv;
ALTER DEFAULT PRIVILEGES FOR ROLE app_inv IN SCHEMA app GRANT ALL ON TABLES TO dev_ramesh;
ALTER DEFAULT PRIVILEGES FOR ROLE app_inv IN SCHEMA app GRANT INSERT, UPDATE, DELETE ON TABLES TO PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE app_inv IN SCHEMA app GRANT SELECT ON TABLES TO readonly_bi;
ALTER DEFAULT PRIVILEGES FOR ROLE app_inv GRANT SELECT ON TABLES TO rds_helper;     -- hidden grantee: never listed

\c payments
CREATE TABLE public.ledger (id int);         ALTER TABLE public.ledger OWNER TO etl_loader;
CREATE TABLE public.anita_backup (id int);   ALTER TABLE public.anita_backup OWNER TO contractor_anita;
GRANT INSERT, UPDATE ON public.ledger TO payments_rw;
GRANT payments_rw TO contractor_anita;        -- inherited write
GRANT SELECT ON public.ledger TO PUBLIC;
GRANT CREATE ON SCHEMA public TO contractor_anita;
GRANT payments_rw TO dev_noinherit;           -- NOINHERIT member: does not inherit, so not listed
ALTER DEFAULT PRIVILEGES FOR ROLE etl_loader GRANT SELECT ON TABLES TO readonly_bi;
CREATE TABLE public.not_visible (id int);     ALTER TABLE public.not_visible OWNER TO etl_loader;
\set ON_ERROR_STOP off
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;   -- its functions belong to an extension: never listed (skipped if the server has no contrib)
\set ON_ERROR_STOP on

\c inventory
CREATE SCHEMA inv AUTHORIZATION app_inv;
CREATE TABLE inv.stock (id serial);          ALTER TABLE inv.stock OWNER TO app_inv;
ALTER SEQUENCE inv.stock_id_seq OWNER TO app_inv;
GRANT DELETE ON inv.stock TO readonly_bi;      -- the only table in inv: "all tables in inv"
GRANT USAGE ON SEQUENCE inv.stock_id_seq TO PUBLIC;
CREATE FUNCTION inv.private_fn() RETURNS int LANGUAGE sql AS 'SELECT 1';
REVOKE ALL ON FUNCTION inv.private_fn() FROM PUBLIC;
ALTER FUNCTION inv.private_fn() OWNER TO app_inv;
CREATE FUNCTION inv.open_fn() RETURNS int LANGUAGE sql AS 'SELECT 1';
GRANT EXECUTE ON FUNCTION inv.open_fn() TO PUBLIC;
ALTER FUNCTION inv.open_fn() OWNER TO app_inv;
GRANT USAGE ON SCHEMA inv TO PUBLIC;
