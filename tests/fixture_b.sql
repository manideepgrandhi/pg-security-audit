-- tests/fixture_b.sql - a second, smaller simulated server for the --servers-file tests. Fake names only.
SET password_encryption = 'scram-sha-256';
CREATE ROLE rdsadmin LOGIN SUPERUSER PASSWORD 'x';
CREATE ROLE rds_superuser NOLOGIN CREATEROLE CREATEDB;
CREATE ROLE rds_iam NOLOGIN;
CREATE ROLE dba_manideep LOGIN CREATEROLE CREATEDB PASSWORD 'x' IN ROLE rds_superuser;
CREATE ROLE app_billing LOGIN PASSWORD 'x' VALID UNTIL '2099-01-01';
CREATE ROLE dev_priya LOGIN PASSWORD 'x';
CREATE ROLE report_ro LOGIN IN ROLE rds_iam;
CREATE DATABASE billing;
CREATE DATABASE archive;
\c billing
CREATE SCHEMA bill AUTHORIZATION app_billing;
CREATE TABLE bill.invoices (id int) ;
ALTER TABLE bill.invoices OWNER TO app_billing;
GRANT INSERT, UPDATE ON bill.invoices TO dev_priya;
CREATE TABLE bill.priya_notes (id int);
ALTER TABLE bill.priya_notes OWNER TO dev_priya;
GRANT SELECT ON bill.invoices TO PUBLIC;
\c archive
CREATE TABLE public.old_invoices (id int);
GRANT ALL ON public.old_invoices TO PUBLIC;
