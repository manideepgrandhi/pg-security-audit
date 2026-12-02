# pg-security-audit

`pg_audit.sh` is a **read-only** security and permissions audit for PostgreSQL and Aurora PostgreSQL. You give it a server and a database (or `--all-dbs`) and it writes one HTML report and one Excel-safe CSV, and prints the full path of both.

**Status:** server-level checks, per-database checks and multi-server runs (`--servers-file`) are in this version.

![HTML report: summary cards, findings by check, one table per check](samples/pg_audit_orders-prd_20261202_061847.png)

Sample output with fake host and role names is in [samples/](samples/); commands with their output are in [EXAMPLES.md](EXAMPLES.md).

## What it checks

### Server level (once per server)

| Check | What is listed | Default severity |
|---|---|---|
| Superusers and `rds_superuser` members | Roles with `rolsuper`, or members of `rds_superuser` directly or through a group | HIGH |
| Roles with CREATEROLE or CREATEDB | Roles that can create roles or databases | MEDIUM |
| Login roles with no password expiry | Login roles whose `rolvaliduntil` is null or `infinity`. IAM-authenticated roles (members of `rds_iam`) are listed as LOW | MEDIUM / LOW |
| Key settings | `ssl`, `rds.force_ssl`, `log_connections`, `log_disconnections`, `pgaudit` in `shared_preload_libraries`, and `pgaudit.log` containing the expected classes. Passing settings are shown too; a setting the server does not have is `N/A` | HIGH (SSL), MEDIUM (logging, pgaudit) |

Roles you expect to hold these rights (your DBAs, the cluster master user) **stay in the report**, with the same severity, tagged **Expected = yes**. Filter them out in the HTML with *Show → Unexpected only*. Roles matching `hidden_roles` (`rdsadmin`, `rds_*`, `pg_*`) are never listed.

### Per database (`--db`, or every database with `--all-dbs`)

| Check | What is listed | Default severity |
|---|---|---|
| Write privileges | Roles that can INSERT, UPDATE, DELETE or TRUNCATE tables, views or foreign tables: granted directly, through a group (`inherited (group)`), by owning the table, or by `pg_write_all_data` | HIGH |
| DDL (CREATE on schema, ownership) | Roles with CREATE on a schema, schema owners, owners of objects, and the database owner | HIGH |
| Objects owned by personal logins | Schemas, tables, views, sequences and functions owned by a login that matches `personal_logins` (not repeated under DDL) | HIGH |
| Grants to PUBLIC | CREATE on a schema, table/view/sequence privileges, schema USAGE (other than the normal one on `public`), function EXECUTE (listed as `PUBLIC (default)` when it is only the PostgreSQL default) | HIGH (CREATE, write), MEDIUM (read, use, EXECUTE) |
| Default privileges | Entries in `pg_default_acl` (`ALTER DEFAULT PRIVILEGES`): who will automatically get rights on future objects | HIGH (PUBLIC write), MEDIUM (a role gets write), LOW (read only) |

How the per-database rows are built:

- Group membership is followed the way PostgreSQL does it: a member inherits its groups' rights unless it is `NOINHERIT`.
- Many objects with the same rights are one row. A row that covers every table of a schema says `all tables in <schema>`; a long list stops at `max_objects_listed` names and ends with `+N more`.
- Expected access stays in the list, tagged **Expected = yes**, at `severity_expected` (LOW). Expected means the role matches `expected_writers` (write, DDL, ownership, default grants) or `expected_readers` (read-only default grants).
- Superusers and `rds_superuser` members can do everything everywhere, so they are not repeated in every database: the server-level check covers them.
- Objects that belong to an extension, partitions of a table (the parent is listed), objects in `hidden_schemas` and anything owned by or granted to a `hidden_roles` role are left out.
- `pg_write_all_data` members are listed as `all tables (pg_write_all_data)`.
- In the HTML, the *Database* filter limits per-database rows to one database; server-level rows stay visible.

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
| `-f, --servers-file FILE` | Audit every server in the file (see [Many servers](#many-servers)). Replaces `--server`. Also settable as `servers_file` in `pg_audit.conf` |
| `-c, --conf FILE` | Settings file (default: `pg_audit.conf` next to the script) |
| `--port`, `-u/--user`, `--sslmode`, `--auth`, `--aws-profile`, `--aws-region`, `-o/--output-dir` | Replace one setting for this run |
| `--check-conf` | Check the settings and show the values in effect, then stop (no connection) |
| `-V`, `-h` | Version, help |

Exit codes: `0` ok, `1` usage error, `2` settings problem, `3` cannot connect or query, `4` cannot write the reports, `6` (with `--servers-file`) the reports are written but at least one server could not be audited, `5` (with `--all-dbs`, or a server in a `--servers-file` run) reports written, but at least one database could not be audited (for example the login has no CONNECT right). Those databases are named on the console and in a warning at the top of the HTML report.

The server-level checks run once, even with `--all-dbs`; the per-database checks run in every database, and the console prints one summary line per database.

### Login

- `auth = pgpass` (default): the password comes from `~/.pgpass` (or the file in `PGPASSFILE`) or from the `PGPASSWORD` environment variable. The script never asks for a password and never accepts one on the command line.
- `auth = iam`: the script runs `aws rds generate-db-auth-token` and gives the token to `psql` through `PGPASSWORD` for that one call. The token is never printed or saved. `sslmode` must be `require`, `verify-ca` or `verify-full`. The region comes from `aws_region`, else from the Aurora host name, else `AWS_REGION`.

### Read-only

Every query runs in a `READ ONLY` transaction on a session with `default_transaction_read_only = on` and a `statement_timeout`. Only catalog views and the privilege functions (`has_*_privilege`, `pg_has_role`, `aclexplode`) are read. Table contents are never read. The test suite checks the server log of a real PostgreSQL server for any write statement.

### Many servers

`--servers-file FILE` audits several servers in one run. One server per line; `#` starts a comment, blank lines are ignored:

```text
# production clusters
orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --all-dbs     # every database
billing-prd.cluster-xxxx.us-east-1.rds.amazonaws.com              # no scope: servers_default_scope
reports-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --db reports --port 5433
```

- After the host, a line may have `--db NAME` or `--all-dbs` (not both) and `--port N`. A line without a scope gets `servers_default_scope` from `pg_audit.conf` (`all-dbs` or one database name), or `--db` / `--all-dbs` from the command line. A line's `--port` wins over `--port` and `port`.
- The path can be set once as `servers_file` in `pg_audit.conf`. A run with `--server` ignores it; `--server` together with `--servers-file` is refused.
- Every server is audited exactly like a single run, in order, with the same settings and login (`.pgpass` / `PGPASSWORD` entries for each host, or `auth = iam`). Each server gets its usual report pair.
- On top of that, one **combined** report pair is written: `pg_audit_combined_<YYYYmmdd_HHMMSS>.html` and `.csv`. The CSV has the usual 22 columns, with the `server` column filled on every row. The HTML starts with a summary per server (status, PostgreSQL version, databases, HIGH / MEDIUM / LOW, unexpected HIGH, link to that server's own report), has a *Server* filter next to the severity and database filters, and puts a *Server* column in every table.
- A server that cannot be reached or audited does not stop the run. It is flagged in the console (`SERVER NOT AUDITED`), in a warning at the top of the combined HTML, in its summary row (`UNREACHABLE`) and as a row `Servers not reached` in the CSV, at `severity_unreachable` (HIGH). The run exits with **6**. If every server worked but some had databases that could not be opened, the exit code is **5**.
- Two lines with the same host and port are refused. Report files are never overwritten: if two servers would get the same file name in the same second, the second one gets `_2`.

## Settings

All settings are in [`pg_audit.conf`](pg_audit.conf), each with a short comment: connection (`port`, `user`, `sslmode`, timeouts), login method, `skip_databases`, `servers_file` and `servers_default_scope` (many servers), `hidden_schemas`, hidden roles, personal-login patterns, the `expected_*` role lists (including `expected_writers` and `expected_readers`), severity per kind of finding (including `severity_unreachable`), the expected server settings, `max_objects_listed`, `public_execute` (`no` leaves function EXECUTE out of the PUBLIC check), `output_dir` and `display_tz`. The script has no built-in values: a missing or unknown setting stops the run with a clear message. Command-line options replace a value for one run.

## Output

`output_dir` gets two files per run, named `pg_audit_<server>_<YYYYmmdd_HHMMSS>` (UTC) and created with mode `600`:

- `.html`: summary cards, findings by check, one table per check (severity, database, expected), dark-mode friendly, works offline. The *Show* filter limits the rows by severity or to unexpected ones; the *Database* filter appears when more than one database is audited.
- `.csv`: one row per finding (and per setting checked). Excel-safe: all-digit values with a leading zero and date-like values are written as text (`="0123"`), and any other cell that starts with `=`, `+`, `-` or `@` gets a leading apostrophe.

The console prints each step and, at the end, the full path of every file written.

## Tests

`tests/run_tests.sh` starts a throw-away PostgreSQL server (with simulated `rds_superuser`, `rds_iam` and `rdsadmin` roles, SSL, and an empty library named `pgaudit`), loads two fixtures (`tests/fixture.sql`: roles; `tests/fixture_db.sql`: objects, grants and default privileges in the `orders`, `payments` and `inventory` databases), runs the script against it and checks every finding type, the Expected tags, severities, hidden roles and objects, the `+N more` cap, group inheritance, the exit codes (including 5), the IAM flow (with a stub `aws`) and that no write statement reaches the server.

```bash
PG_BINDIR=/usr/lib/postgresql/17/bin tests/run_tests.sh
```

It starts two throw-away servers for the `--servers-file` tests (`tests/fixture_b.sql` is the second one). It needs a PostgreSQL server install (`initdb`, `pg_ctl`, `postgres`), `psql`, `jq`, `python3`, `openssl` and `gcc`. Tested on PostgreSQL 14, 15, 16 and 17.

### CI

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every pull request and on every push to `main`: `shellcheck -S warning` on the scripts, then `tests/run_tests.sh` on a matrix of PostgreSQL 14, 15, 16 and 17 (PGDG packages on `ubuntu-24.04`). Run the same two commands locally before you push.

## License

MIT
