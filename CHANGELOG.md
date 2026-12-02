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
- Per-database checks (write access, DDL, ownership, PUBLIC grants, default privileges) are not in this version.
