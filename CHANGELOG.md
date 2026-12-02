# Changelog

Plain-English features for each release.

## Unreleased

- New `pg_audit.sh`: a read-only security and permissions audit for PostgreSQL and Aurora PostgreSQL. Run it with `--server HOST --db NAME` or `--server HOST --all-dbs` (skips `rdsadmin`, `template0` and `template1`).
- Server-level checks, run once per server: superusers and `rds_superuser` members, roles with CREATEROLE or CREATEDB, login roles with no password expiry (IAM-authenticated roles listed as LOW), and key settings (`ssl`, `rds.force_ssl`, `log_connections`, `log_disconnections`, `pgaudit` loaded and `pgaudit.log` classes).
- Roles you expect (DBAs, the master user, service accounts) stay in the report, tagged Expected = yes. AWS and system roles (`rdsadmin`, `rds_*`, `pg_*`) are hidden.
- One HTML report (summary cards, a table per check, severity filter, light and dark) and one Excel-safe CSV per run. The full path of both is printed.
- Login with `~/.pgpass` or `PGPASSWORD`, or with an IAM token (`aws rds generate-db-auth-token`). The password is never taken from the command line and never printed.
- All settings are in one file, `pg_audit.conf`. `--check-conf` validates it without connecting.
- Read-only: queries run in a READ ONLY transaction. Tested against real PostgreSQL 14, 15, 16 and 17 servers with simulated Aurora roles.
- Per-database checks, for `--db` or every database with `--all-dbs`:
  - Write privileges (INSERT, UPDATE, DELETE, TRUNCATE), direct or inherited through groups, plus `pg_write_all_data` members.
  - DDL: CREATE on schemas, schema and object ownership.
  - Objects owned by personal logins (`personal_logins` patterns).
  - Grants to PUBLIC: CREATE on schemas, table/view/sequence access, function EXECUTE.
  - Default privileges (`ALTER DEFAULT PRIVILEGES`).
- Expected access (`expected_writers`, `expected_readers`) stays in the per-database tables, tagged Expected = yes at `severity_expected`. Superusers are not repeated per database. Long object lists stop at `max_objects_listed` with `+N more`.
- HTML: new Database filter, wrapped object names, and a warning when a database could not be audited. `--all-dbs` exits with `5` in that case; the reports are still written.
- New settings in `pg_audit.conf`: `hidden_schemas`, `expected_writers`, `expected_readers`, eleven per-database `severity_*` keys, `max_objects_listed`, `public_execute`.
- Tests now cover every per-database check on PostgreSQL 14, 15, 16 and 17.
- GitHub Actions workflow: `shellcheck` plus the test suite on PostgreSQL 14, 15, 16 and 17 for every pull request and every push to `main`.
