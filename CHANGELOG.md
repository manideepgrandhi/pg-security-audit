# Changelog

Plain-English features for each published release. The What's new page is built from this file.

## Unreleased

## 1.0.0

Released 2 Dec 2026 (IST).

- `pg_audit.sh`: a read-only security and permissions audit for PostgreSQL and Aurora PostgreSQL. Run it with `--server HOST --db NAME`, `--server HOST --all-dbs` (skips `rdsadmin`, `template0` and `template1`), or `--servers-file FILE`.
- Server-level checks, run once per server: superusers and `rds_superuser` members, roles with CREATEROLE or CREATEDB, login roles with no password expiry (IAM-authenticated roles listed as LOW), and key settings (`ssl`, `rds.force_ssl`, `log_connections`, `log_disconnections`, `pgaudit` loaded and `pgaudit.log` classes).
- Per-database checks, for `--db` or every database with `--all-dbs`: write privileges (direct, inherited through groups, or `pg_write_all_data`), DDL (CREATE on schemas, ownership), objects owned by personal logins, grants to PUBLIC, and default privileges (`ALTER DEFAULT PRIVILEGES`).
- Roles you expect (DBAs, the master user, service accounts, `expected_writers`, `expected_readers`) stay in the report, tagged Expected = yes. AWS and system roles (`rdsadmin`, `rds_*`, `pg_*`) are hidden. Superusers are not repeated per database.
- One HTML report (summary cards, a table per check, severity and database filters, light and dark) and one Excel-safe CSV per run. The full path of both is printed. Long object lists stop at `max_objects_listed` with `+N more`.
- `--servers-file FILE`: audit many servers in one run (one host per line, optional `--db` / `--all-dbs` and `--port`; `#` comments allowed). One combined HTML + CSV (server column, summary per server, Server filter), plus the usual report of each server. A server that cannot be reached is flagged, the others continue, and the run exits with `6`.
- E-mail the report: `--email` (or `email = yes`) sends the report as the mail body (HTML with a text version) with the CSV attached, optionally the HTML report too. Works for one server and for `--servers-file`. `--alert-on always` or `high-only`. Uses the local `sendmail` (or `mail` / `mailx`), like rds-backup-compliance and rds-patch-compliance. No mail password is kept; nothing secret is printed. Exit `7` if the e-mail could not be sent (reports are still written).
- Login with `~/.pgpass` or `PGPASSWORD`, or with an IAM token (`aws rds generate-db-auth-token`). The password is never taken from the command line and never printed.
- All settings are in one file, `pg_audit.conf`. `--check-conf` validates it without connecting. Read-only: queries run in a READ ONLY transaction.
- Exit codes: `0` ok, `1` usage, `2` settings, `3` connect or query, `4` output, `5` reports written but a database was not audited, `6` a server was not audited, `7` the e-mail could not be sent.
- GitHub Actions: `shellcheck` plus the test suite on PostgreSQL 14, 15, 16 and 17 for every pull request and every push to `main`. Tested against real local PostgreSQL 14–17 with simulated Aurora roles.
