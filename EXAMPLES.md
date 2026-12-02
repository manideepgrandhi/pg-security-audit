# Examples

Every host, role and database name below is fake. The output files shown are in [samples/](samples/): they come from the test server and fixture (`tests/fixture.sql`), with the host name replaced by a fake one.

## 1. Check the settings first (no connection)

```bash
./pg_audit.sh --check-conf
```
```text
Settings file: /home/dba/pg-security-audit/pg_audit.conf
Settings in effect (name, value, source: conf = the settings file, CLI = command line):
  port                         5432                               conf
  user                         secaudit_ro                        conf
  maintenance_db               postgres                           conf
  sslmode                      require                            conf
  ...
  output_dir                   ./reports                          conf
  display_tz                   Asia/Kolkata                       conf

OK: configuration is valid (no connection made)
```
A command-line option replaces a value for one run and is labelled `CLI`:
```bash
./pg_audit.sh --check-conf --port 5433 --user secaudit_ro2
```

## 2. One database

```bash
./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --db orders
```
The password comes from `~/.pgpass`:
```text
orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432:*:secaudit_ro:THE_PASSWORD
```

## 3. Every database on the server

```bash
./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --all-dbs
```
```text
2026-12-02 11:48:47 [INFO] server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432
2026-12-02 11:48:47 [INFO] auth: .pgpass / PGPASSWORD (user secaudit_ro)
2026-12-02 11:48:47 [INFO] connected: PostgreSQL 15.20 (Debian 15.20-1.pgdg13+1) (read-only session)
2026-12-02 11:48:47 [INFO] mode: --all-dbs
2026-12-02 11:48:47 [INFO] databases: 4 (inventory, orders, payments, postgres); skipped: rdsadmin, template0, template1
2026-12-02 11:48:47 [INFO] hidden roles: rdsadmin, rdsrepladmin, rds_*, pg_*
2026-12-02 11:48:47 [INFO] personal logins: dev_*, contractor_*
2026-12-02 11:48:47 [INFO] expected writers: app_*, etl_loader
2026-12-02 11:48:48 [INFO] server checks: superusers 6, createrole/createdb 3, no password expiry 12, settings 3 finding(s)
2026-12-02 11:48:48 [INFO] database inventory: write 3, ddl 4, personal owners 0, public grants 3, default privs 0
2026-12-02 11:48:48 [INFO] database orders: write 5, ddl 5, personal owners 3, public grants 2, default privs 3
2026-12-02 11:48:48 [INFO] database payments: write 5, ddl 2, personal owners 1, public grants 1, default privs 1
2026-12-02 11:48:48 [INFO] database postgres: write 1, ddl 0, personal owners 0, public grants 0, default privs 0
2026-12-02 11:48:48 [INFO] findings: 63 (HIGH 26, MEDIUM 23, LOW 14); HIGH includes 3 expected, 23 unexpected
Output (2 files):
  /home/dba/pg-security-audit/reports/pg_audit_orders-prd_20261202_061847.html
  /home/dba/pg-security-audit/reports/pg_audit_orders-prd_20261202_061847.csv
```
Open the files:

- [samples/pg_audit_orders-prd_20261202_061847.html](samples/pg_audit_orders-prd_20261202_061847.html) (screenshot: [samples/pg_audit_orders-prd_20261202_061847.png](samples/pg_audit_orders-prd_20261202_061847.png))
- [samples/pg_audit_orders-prd_20261202_061847.csv](samples/pg_audit_orders-prd_20261202_061847.csv)

`findings` counts HIGH, MEDIUM and LOW findings. `HIGH includes 3 expected` means three HIGH rows are roles listed in `expected_superusers`; they stay in the report, tagged `Expected = yes`. The server-level checks run once, however many databases there are; each database gets its own summary line (`write 5` = five Write privileges rows, and so on).

## 4. IAM login (Aurora)

```bash
./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --all-dbs --auth iam --aws-profile prod
```
The token is made with `aws rds generate-db-auth-token` (region taken from the host name) and handed to `psql` for that one call. The console shows:
```text
2026-12-02 11:40:02 [INFO] auth: IAM token (user secaudit_ro, region us-east-1, profile prod)
```

## 5. Reading the CSV

The header has 22 columns (server-level and per-database rows share them):
```text
"check","severity","server","database","role","can_login","auth","valid_until","rolsuper","member_of","setting","current_value","expected_value","status","object_type","schema","object","privilege","how_granted","expected","notes","collected_at"
```
One finding, as it appears in the file:
```text
"Superusers and rds_superuser members","HIGH","orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com","(server)","app_orders","yes","","","no","rds_superuser","","","","","","","","","","no","rds_superuser member; not in expected_superusers","=""2026-12-02 06:04:39 UTC"""
```
Excel-safe rules: `collected_at` is written as `="2026-12-02 06:04:39 UTC"` so Excel does not turn it into a date. A role named `0123` is written `="0123"`, and a role named `-lead` or `=HYPERLINK(...)` is written with a leading apostrophe so it is text and never a formula. (Google Sheets may show the formula text for `="..."` cells.)

### A per-database finding

```text
"Write privileges","HIGH","orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com","orders","dev_ramesh","yes","","","","","","","","","table","app","app.customers, app.orders, app.scratch_orders, app.tmp_fix_2025","INSERT, UPDATE, DELETE, TRUNCATE","direct","no","not in expected_writers; personal login; 4 tables","=""2026-12-02 06:18:47 UTC"""
```
Read it as: in database `orders`, the personal login `dev_ramesh` can INSERT, UPDATE, DELETE and TRUNCATE four tables in schema `app`, granted directly, and the role is not an expected writer, so HIGH. The same table for an expected role (`app_inv`) is listed with `Expected = yes` and severity LOW.

How rights reach a role is in `how_granted`: `direct`, `ownership`, `inherited (payments_rw)` (the role is a member of that group), `inherited (pg_write_all_data)`, `PUBLIC`, `PUBLIC (default)` (only the PostgreSQL default for functions) or `default (grantor app_inv, grantee PUBLIC)` for `ALTER DEFAULT PRIVILEGES`.

## 5b. Several servers in one run

`servers.txt` (comments and blank lines are allowed; the last line is a server nothing listens on):
```text
# production clusters audited together
orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --all-dbs      # orders cluster: every database
billing-prd.cluster-xxxx.us-east-1.rds.amazonaws.com               # billing cluster: servers_default_scope
reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --db orders   # reports cluster
```
```bash
./pg_audit.sh --servers-file servers.txt; echo "exit $?"
```
```text
2026-12-02 12:24:57 [INFO] servers file /home/dba/pg-security-audit/servers.txt: 3 server(s)
2026-12-02 12:24:57 [INFO] ---- server 1 of 3: orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432 (--all-dbs)
2026-12-02 12:24:57 [INFO] ---- server 2 of 3: billing-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432 (--all-dbs)
2026-12-02 12:24:58 [INFO] ---- server 3 of 3: reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432 (--db orders)
2026-12-02 12:24:58 [INFO] SERVER NOT AUDITED: reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432: cannot audit reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com (database orders) as secaudit_ro: psql: error: connection to server at "reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com" (10.0.3.17), port 5432 failed: Connection timed out
2026-12-02 12:24:58 [INFO] server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432: OK; 4 database(s); findings 75 (HIGH 28, MEDIUM 33, LOW 14)
2026-12-02 12:24:58 [INFO] server billing-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432: OK; 3 database(s); findings 16 (HIGH 7, MEDIUM 5, LOW 4)
2026-12-02 12:24:58 [INFO] server reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432: UNREACHABLE (cannot audit reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com (database orders) as secaudit_ro: psql: error: connection to server at "reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com" (10.0.3.17), port 5432 failed: Connection timed out)
2026-12-02 12:24:58 [INFO] servers: 3 (ok 2, partial 0, not audited 1); findings: 92 (HIGH 36, MEDIUM 38, LOW 18)
Combined report (2 files):
  /home/dba/pg-security-audit/reports/pg_audit_combined_20261202_065458.html
  /home/dba/pg-security-audit/reports/pg_audit_combined_20261202_065458.csv
Per-server reports (4 files):
  /home/dba/pg-security-audit/reports/pg_audit_orders-prd_20261202_065457.html
  /home/dba/pg-security-audit/reports/pg_audit_orders-prd_20261202_065457.csv
  /home/dba/pg-security-audit/reports/pg_audit_billing-prd_20261202_065458.html
  /home/dba/pg-security-audit/reports/pg_audit_billing-prd_20261202_065458.csv
2026-12-02 12:24:58 [INFO] WARNING: 1 of 3 server(s) could not be audited (flagged in the combined report)
exit 6
```
(The full console also shows each server's own steps, indented under its `---- server N of M` line.) The last server could not be reached: the other two were audited, the combined report flags it, and the exit code is `6`.

- [samples/pg_audit_combined_20261202_065458.html](samples/pg_audit_combined_20261202_065458.html) (screenshot: [samples/pg_audit_combined_20261202_065458.png](samples/pg_audit_combined_20261202_065458.png))
- [samples/pg_audit_combined_20261202_065458.csv](samples/pg_audit_combined_20261202_065458.csv): same 22 columns; the `server` column says which server each row is from. The unreachable server is one row:
```text
"Servers not reached","HIGH","reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com","(server)","","","","","","","","","","UNREACHABLE","","","","","","no","cannot audit reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com (database orders) as secaudit_ro: psql: error: connection to server at ""reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com"", port 1 failed: Connection refused","=""2026-12-02 06:54:58 UTC"""
```
- The per-server reports are written as usual and linked from the summary: [orders-prd](samples/pg_audit_orders-prd_20261202_065457.html), [billing-prd](samples/pg_audit_billing-prd_20261202_065458.html).

To use the file from the settings file instead of the command line, set `servers_file = ./servers.txt` in `pg_audit.conf`; then `./pg_audit.sh` needs no other argument. A line without `--db` / `--all-dbs` uses `servers_default_scope`; `--db NAME` or `--all-dbs` on the command line replaces that default for the run.

## 5c. E-mail the report

Settings in `pg_audit.conf` (the same style as rds-patch-compliance):
```text
email = no
alert_emails = dba-team@example.com,oncall@example.com
alert_from = pg-audit@example.com
alert_on = always              # or high-only
attach_csv = yes
attach_html = yes
```
```bash
./pg_audit.sh --servers-file servers.txt --email
```
One mail is sent for the whole run. What arrives:
```text
From: pg-audit@example.com
To: dba-team@example.com, oncall@example.com
Subject: [pg_audit] 3 server(s): HIGH 36, MEDIUM 38, LOW 18; 1 server(s) not audited
Attachments: pg_audit_combined_2026-12-02.csv, pg_audit_combined_2026-12-02.html
```
The body is the report with inline styles ([samples/pg_audit_email_20261202_070252.html](samples/pg_audit_email_20261202_070252.html), screenshot: [samples/pg_audit_email_20261202_070252.png](samples/pg_audit_email_20261202_070252.png)). The plain-text version starts like this ([full text](samples/pg_audit_email_20261202_070252.txt)):
```text
PostgreSQL security and permissions audit: 3 server(s)
Generated: 2026-12-02 07:02:52 UTC | 2026-12-02 12:32:52 IST

server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432: OK; 4 database(s); findings 75 (HIGH 28, MEDIUM 33, LOW 14)
server billing-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432: OK; 3 database(s); findings 16 (HIGH 7, MEDIUM 5, LOW 4)
server reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432: UNREACHABLE (cannot audit reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com (database orders) as secaudit_ro: psql: error: connection to server at "reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com" (10.0.3.17), port 5432 failed: Connection timed out)
servers: 3 (ok 2, partial 0, not audited 1); findings: 92 (HIGH 36, MEDIUM 38, LOW 18)

Findings: 92 (HIGH 36, MEDIUM 38, LOW 18); HIGH includes 5 expected, 31 unexpected

Findings by check:
  Superusers and rds_superuser members: 9
  Roles with CREATEROLE or CREATEDB: 7
  Login roles with no password expiry: 23
  Key settings: 5
  Write privileges: 17
  DDL (CREATE on schema, ownership): 13
  Objects owned by personal logins: 5
  Grants to PUBLIC: 8
  Default privileges: 4
  Servers not reached: 1

HIGH findings (36 of 36):
- Superusers and rds_superuser members | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | =HYPERLINK("http://x","y") -- rds_superuser member; not in expected_superusers
- Superusers and rds_superuser members | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | app_orders -- rds_superuser member; not in expected_superusers
- Superusers and rds_superuser members | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | dba_manideep [Expected] -- rds_superuser member; listed in expected_superusers
- Superusers and rds_superuser members | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | dba_oncall [Expected] -- rds_superuser member; listed in expected_superusers
- Superusers and rds_superuser members | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | dev_nested -- rds_superuser member; not in expected_superusers; personal login
- Superusers and rds_superuser members | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | postgres [Expected] -- superuser; listed in expected_superusers
- Superusers and rds_superuser members | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | team_admins -- rds_superuser member; not in expected_superusers
- Key settings | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | ssl -- SSL is off
- Write privileges | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | database inventory | readonly_bi all tables in inv DELETE (direct) -- not in expected_writers; 1 table
- Write privileges | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | database inventory | etl_bulk all tables (pg_write_all_data) INSERT, UPDATE, DELETE (inherited (pg_write_all_data)) -- not in expected_writers; member of pg_write_all_data: can write every table without a grant
- Write privileges | orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com | database orders | dev_ramesh app.customers, app.orders, app.scratch_orders, app.tmp_fix_2025 INSERT, UPDATE, DELETE, TRUNCATE (direct) -- not in expected_writers; personal login; 4 tables
...
```
The console only says where the mail went:
```text
2026-12-02 12:32:53 [INFO] WARNING: 1 of 3 server(s) could not be audited (flagged in the combined report)
2026-12-02 12:32:53 [INFO] e-mail sent to dba-team@example.com oncall@example.com via sendmail (2 attachment(s))
```
Other ways to use it:

- `--no-email` switches it off for one run, whatever the settings say. `--alert-email ADDR` (repeatable) sends to those addresses instead and implies `--email`.
- `--alert-on high-only` sends only when the run has HIGH findings. When nothing is sent: `e-mail not sent: alert_on = high-only and there are no HIGH findings`.
- If the mail command fails, the reports are still written, the console says `WARNING: the e-mail to ... could not be sent via sendmail`, and the exit code is `7`.

## 6. Which databases were audited

If the login cannot connect to one database, the others are still audited, the reports are written, and the exit code is `5`:
```text
$ ./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --all-dbs; echo $?
...
2026-12-02 12:03:10 [INFO] database inventory: NOT AUDITED: psql: error: connection to server at "orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com" (10.0.1.25), port 5432 failed: FATAL:  permission denied for database "inventory"
...
2026-12-02 12:03:11 [INFO] WARNING: 1 database(s) could not be audited (listed in the report)
5
```
The HTML report shows a warning box with the same message, so a missing database is never mistaken for a clean one. In a `--servers-file` run the same happens per server (exit `5`, or `6` if a whole server was missing).

## 7. Quieter report

To leave function EXECUTE for PUBLIC out of the report (every database has some, because PostgreSQL grants it by default), and to treat your ETL logins as expected, in `pg_audit.conf`:
```text
public_execute = no
expected_writers = app_*,etl_*
```

## 8. When something is wrong

```text
$ ./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --db rdsadmin
pg_audit.sh: --db rdsadmin is in skip_databases and is never audited

$ ./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com
pg_audit.sh: give --db NAME or --all-dbs (see --help)

$ ./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --db orders --password s3cret
pg_audit.sh: the password is never given on the command line: use ~/.pgpass, PGPASSWORD, or auth = iam

$ ./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --db orders --auth iam --sslmode prefer
pg_audit.sh: auth = iam needs sslmode = require, verify-ca or verify-full (found prefer)

$ ./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --db orders
pg_audit.sh: cannot audit orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com (database orders) as secaudit_ro: psql: error: connection to server at "orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com" (10.0.1.25), port 5432 failed: FATAL:  password authentication failed for user "secaudit_ro"
```
No report files are written when the run stops with an error (exit codes: 1 usage, 2 settings, 3 connection or query, 4 output; 5 means the reports were written but a database was not audited; 6 means the reports were written but a server was not audited; 7 means the reports were written but the e-mail could not be sent).
