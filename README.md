# pg-security-audit

`pg_audit.sh` is a **read-only** security and permissions audit for PostgreSQL and Aurora PostgreSQL. You give it a server and a database (or `--all-dbs`) and it writes one HTML report and one Excel-safe CSV, and prints the full path of both.

**Status:** server-level checks are in (this version). Per-database checks (who can write, create or alter objects, ownership by personal logins, grants to PUBLIC, default privileges) come in the next release.

![HTML report: summary cards, findings by check, one table per check](samples/pg_audit_orders-prd_20261202_060439.png)

Sample output with fake host and role names is in [samples/](samples/); commands with their output are in [EXAMPLES.md](EXAMPLES.md).

## What it checks (server level, once per server)

| Check | What is listed | Default severity |
|---|---|---|
| Superusers and `rds_superuser` members | Roles with `rolsuper`, or members of `rds_superuser` directly or through a group | HIGH |
| Roles with CREATEROLE or CREATEDB | Roles that can create roles or databases | MEDIUM |
| Login roles with no password expiry | Login roles whose `rolvaliduntil` is null or `infinity`. IAM-authenticated roles (members of `rds_iam`) are listed as LOW | MEDIUM / LOW |
| Key settings | `ssl`, `rds.force_ssl`, `log_connections`, `log_disconnections`, `pgaudit` in `shared_preload_libraries`, and `pgaudit.log` containing the expected classes. Passing settings are shown too; a setting the server does not have is `N/A` | HIGH (SSL), MEDIUM (logging, pgaudit) |

Roles you expect to hold these rights (your DBAs, the cluster master user) **stay in the report**, with the same severity, tagged **Expected = yes**. Filter them out in the HTML with *Show → Unexpected only*. Roles matching `hidden_roles` (`rdsadmin`, `rds_*`, `pg_*`) are never listed.

The report shows current conditions only: what the server looks like at the time of the run. Nothing is stored on the server and nothing is installed.

## Requirements

- Bash 4.4+, `psql` (any version that can connect to the server), `jq` 1.6+. All three are on a typical jump box or CloudShell. The AWS CLI v2 is needed only for IAM login.
- A login on the server that can read the catalogs (any login can) and, ideally, has `pg_read_all_settings` (see below).

## Audit login

Create one low-privilege login for the audit. It needs no write rights and no superuser:

```sql
CREATE ROLE secaudit_ro LOGIN PASSWORD '...';
GRANT pg_read_all_settings TO secaudit_ro;   -- lets it read shared_preload_libraries
```

For IAM login on Aurora: `GRANT rds_iam TO secaudit_ro;` (no password needed) and allow `rds-db:connect` for that login in IAM.

Without `pg_read_all_settings` the run still works, but `shared_preload_libraries` shows `N/A`. On Aurora and RDS a login cannot read `pg_authid`, so for password logins the report cannot tell whether a password is set: they are labelled `password (assumed)`.

## Quick start

```bash
git clone https://github.com/manideepgrandhi/pg-security-audit.git && cd pg-security-audit
vi pg_audit.conf                      # user, sslmode, expected_* lists, output_dir ...
echo 'orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com:5432:*:secaudit_ro:THE_PASSWORD' >> ~/.pgpass && chmod 600 ~/.pgpass
./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --db orders
./pg_audit.sh --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --all-dbs
```

Open the `.html` file in a browser; the `.csv` opens in Excel.

## Usage

```text
pg_audit.sh --server HOST --db NAME [options]
pg_audit.sh --server HOST --all-dbs [options]
```

| Option | Meaning |
|---|---|
| `-s, --server HOST` | Server host name (cluster endpoint), or a socket folder starting with `/` |
| `-d, --db NAME` | Audit this one database. Refused if it is in `skip_databases` |
| `-a, --all-dbs` | Audit every database that accepts connections, except `skip_databases` (`rdsadmin`, `template0`, `template1`) |
| `-c, --conf FILE` | Settings file (default: `pg_audit.conf` next to the script) |
| `--port`, `-u/--user`, `--sslmode`, `--auth`, `--aws-profile`, `--aws-region`, `-o/--output-dir` | Replace one setting for this run |
| `--check-conf` | Check the settings and show the values in effect, then stop (no connection) |
| `-V`, `-h` | Version, help |

Exit codes: `0` ok, `1` usage error, `2` settings problem, `3` cannot connect or query, `4` cannot write the reports.

The server-level checks run once, even with `--all-dbs`; the database list is shown in the report header and console output.

### Login

- `auth = pgpass` (default): the password comes from `~/.pgpass` (or the file in `PGPASSFILE`) or from the `PGPASSWORD` environment variable. The script never asks for a password and never accepts one on the command line.
- `auth = iam`: the script runs `aws rds generate-db-auth-token` and gives the token to `psql` through `PGPASSWORD` for that one call. The token is never printed or saved. `sslmode` must be `require`, `verify-ca` or `verify-full`. The region comes from `aws_region`, else from the Aurora host name, else `AWS_REGION`.

### Read-only

Every query runs in a `READ ONLY` transaction on a session with `default_transaction_read_only = on` and a `statement_timeout`. Only catalog views are read. The test suite checks the server log of a real PostgreSQL server for any write statement.

## Settings

All settings are in [`pg_audit.conf`](pg_audit.conf), each with a short comment: connection (`port`, `user`, `sslmode`, timeouts), login method, `skip_databases`, hidden roles, personal-login patterns, the `expected_*` role lists, severity per kind of finding, the expected server settings, `output_dir` and `display_tz`. The script has no built-in values: a missing or unknown setting stops the run with a clear message. Command-line options replace a value for one run.

## Output

`output_dir` gets two files per run, named `pg_audit_<server>_<YYYYmmdd_HHMMSS>` (UTC) and created with mode `600`:

- `.html`: summary cards, findings by check, one table per check (severity, database, expected), dark-mode friendly, works offline. The *Show* filter limits the rows by severity or to unexpected ones.
- `.csv`: one row per finding (and per setting checked). Excel-safe: all-digit values with a leading zero and date-like values are written as text (`="0123"`), and any other cell that starts with `=`, `+`, `-` or `@` gets a leading apostrophe.

The console prints each step and, at the end, the full path of every file written.

## Tests

`tests/run_tests.sh` starts a throw-away PostgreSQL server (with simulated `rds_superuser`, `rds_iam` and `rdsadmin` roles, SSL, and an empty library named `pgaudit`), runs the script against it and checks the reports, the exit codes, the IAM flow (with a stub `aws`) and that no write statement reaches the server.

```bash
PG_BINDIR=/usr/lib/postgresql/17/bin tests/run_tests.sh
```

It needs a PostgreSQL server install (`initdb`, `pg_ctl`, `postgres`), `psql`, `jq`, `python3`, `openssl` and `gcc`. Tested on PostgreSQL 14, 15, 16 and 17.

## License

MIT
