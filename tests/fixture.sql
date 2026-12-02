-- tests/fixture.sql - simulated Aurora / RDS roles on a plain PostgreSQL server. Fake names only.
SET password_encryption = 'scram-sha-256';
-- AWS-style roles (hidden by default)
CREATE ROLE rdsadmin LOGIN SUPERUSER PASSWORD 'x';
CREATE ROLE rdsrepladmin NOLOGIN REPLICATION;
CREATE ROLE rds_superuser NOLOGIN CREATEROLE CREATEDB;
CREATE ROLE rds_iam NOLOGIN;
CREATE ROLE rds_password NOLOGIN;
CREATE ROLE rds_helper LOGIN CREATEDB PASSWORD 'x';            -- hidden by rds_*
CREATE ROLE rdsXhelper LOGIN CREATEDB PASSWORD 'x';            -- NOT hidden: "_" in rds_* is a real underscore
-- DBA logins (expected)
CREATE ROLE dba_manideep LOGIN CREATEROLE CREATEDB PASSWORD 'x' IN ROLE rds_superuser;
CREATE ROLE dba_oncall LOGIN PASSWORD 'x' IN ROLE rds_superuser;
-- application and service roles
CREATE ROLE app_orders LOGIN PASSWORD 'x' VALID UNTIL '2099-01-01' IN ROLE rds_superuser;   -- unexpected rds_superuser member
CREATE ROLE deploy_bot LOGIN CREATEDB PASSWORD 'x' VALID UNTIL 'infinity';
CREATE ROLE etl_loader LOGIN PASSWORD 'x';
CREATE ROLE app_payments LOGIN IN ROLE rds_iam;                 -- IAM login, no password
CREATE ROLE nopass_cert LOGIN;                                  -- no password, not IAM: cannot use a password at all
CREATE ROLE nologin_role NOLOGIN;
-- personal logins
CREATE ROLE dev_ramesh LOGIN PASSWORD 'x';
CREATE ROLE contractor_anita LOGIN PASSWORD 'x' VALID UNTIL '2030-01-01';
-- membership through a group
CREATE ROLE team_admins NOLOGIN IN ROLE rds_superuser;
CREATE ROLE dev_nested LOGIN PASSWORD 'x' IN ROLE team_admins;
-- names that must not break the HTML or the CSV
CREATE ROLE "<script>alert(1)</script>" LOGIN CREATEDB PASSWORD 'x';
CREATE ROLE "=HYPERLINK(""http://x"",""y"")" LOGIN PASSWORD 'x' IN ROLE rds_superuser;
CREATE ROLE "-lead" LOGIN PASSWORD 'x';
CREATE ROLE "0123" LOGIN PASSWORD 'x';
CREATE ROLE "2026-12-31" LOGIN PASSWORD 'x';
-- the audit logins: read-only, no superuser
CREATE ROLE secaudit_ro LOGIN PASSWORD 'auditpw' IN ROLE pg_read_all_settings;
CREATE ROLE iam_audit LOGIN PASSWORD 'FAKETOKEN123' IN ROLE pg_read_all_settings;
CREATE ROLE plain_ro LOGIN PASSWORD 'plainpw';                  -- no pg_read_all_settings: cannot see shared_preload_libraries
-- roles for the per-database checks (see tests/fixture_db.sql)
CREATE ROLE app_inv LOGIN PASSWORD 'x';                          -- service role, matches expected_writers app_*
CREATE ROLE readonly_bi LOGIN PASSWORD 'x';                      -- reader: listed in expected_readers
CREATE ROLE payments_rw NOLOGIN;                                 -- group that gets write on payments
CREATE ROLE dev_noinherit LOGIN NOINHERIT PASSWORD 'x';
CREATE ROLE etl_bulk LOGIN PASSWORD 'x' IN ROLE pg_write_all_data;  -- writes everywhere without any grant
CREATE DATABASE orders;
CREATE DATABASE payments;
CREATE DATABASE inventory;
CREATE DATABASE locked_db ALLOW_CONNECTIONS false;
