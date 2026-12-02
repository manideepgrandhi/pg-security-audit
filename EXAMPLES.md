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
2026-12-02 11:34:39 [INFO] server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432
2026-12-02 11:34:39 [INFO] auth: .pgpass / PGPASSWORD (user secaudit_ro)
2026-12-02 11:34:39 [INFO] connected: PostgreSQL 15.12 (read-only session)
2026-12-02 11:34:39 [INFO] mode: --all-dbs
2026-12-02 11:34:39 [INFO] databases: 4 (inventory, orders, payments, postgres); skipped: rdsadmin, template0, template1
2026-12-02 11:34:39 [INFO] hidden roles: rdsadmin, rdsrepladmin, rds_*, pg_*
2026-12-02 11:34:39 [INFO] personal logins: dev_*, contractor_*
2026-12-02 11:34:39 [INFO] server checks: superusers 6, createrole/createdb 3, no password expiry 8, settings 3 finding(s)
2026-12-02 11:34:39 [INFO] findings: 20 (HIGH 6, MEDIUM 13, LOW 1); HIGH includes 3 expected, 3 unexpected
2026-12-02 11:34:39 [INFO] per-database checks: not part of this version
Output (2 files):
  /home/dba/pg-security-audit/reports/pg_audit_orders-prd_20261202_060439.html
  /home/dba/pg-security-audit/reports/pg_audit_orders-prd_20261202_060439.csv
```
Open the files:

- [samples/pg_audit_orders-prd_20261202_060439.html](samples/pg_audit_orders-prd_20261202_060439.html) (screenshot: [samples/pg_audit_orders-prd_20261202_060439.png](samples/pg_audit_orders-prd_20261202_060439.png))
- [samples/pg_audit_orders-prd_20261202_060439.csv](samples/pg_audit_orders-prd_20261202_060439.csv)

`findings` counts HIGH, MEDIUM and LOW findings. `HIGH includes 3 expected` means three HIGH rows are roles listed in `expected_superusers`; they stay in the report, tagged `Expected = yes`. The server-level checks run once, however many databases there are.

## 4. IAM login (Aurora)

```bash
./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --all-dbs --auth iam --aws-profile prod
```
The token is made with `aws rds generate-db-auth-token` (region taken from the host name) and handed to `psql` for that one call. The console shows:
```text
2026-12-02 11:40:02 [INFO] auth: IAM token (user secaudit_ro, region us-east-1, profile prod)
```

## 5. Reading the CSV

The header has 22 columns (the per-database checks in the next release use the same columns):
```text
"check","severity","server","database","role","can_login","auth","valid_until","rolsuper","member_of","setting","current_value","expected_value","status","object_type","schema","object","privilege","how_granted","expected","notes","collected_at"
```
One finding, as it appears in the file:
```text
"Superusers and rds_superuser members","HIGH","orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com","(server)","app_orders","yes","","","no","rds_superuser","","","","","","","","","","no","rds_superuser member; not in expected_superusers","=""2026-12-02 06:04:39 UTC"""
```
Excel-safe rules: `collected_at` is written as `="2026-12-02 06:04:39 UTC"` so Excel does not turn it into a date. A role named `0123` is written `="0123"`, and a role named `-lead` or `=HYPERLINK(...)` is written with a leading apostrophe so it is text and never a formula. (Google Sheets may show the formula text for `="..."` cells.)

## 6. When something is wrong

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
No report files are written when the run stops with an error (exit codes: 1 usage, 2 settings, 3 connection or query, 4 output).
