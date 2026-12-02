-- lib/server_checks.sql - read-only facts for the server-level checks. Run by pg_audit.sh with psql -At.
-- Prints exactly one line of JSON. Nothing here writes: the transaction is READ ONLY and only catalog views are read.
BEGIN READ ONLY;
-- pg_authid (is a password set?) is readable only by superusers. On Aurora / RDS it is not, so the answer is null there.
SELECT has_table_privilege('pg_authid', 'SELECT') AS authid_readable \gset
\if :authid_readable
  \set has_password '(SELECT a.rolpassword IS NOT NULL FROM pg_authid a WHERE a.oid = r.oid)'
\else
  \set has_password 'NULL::boolean'
\endif
-- Settings come from pg_settings. A login with pg_read_all_settings (or a superuser) may also read settings that exist only as
-- placeholders (for example rds.force_ssl on plain PostgreSQL) through current_setting(name, true), which is null when unset.
-- Without that privilege current_setting() on shared_preload_libraries is an error, so it is not used.
SELECT pg_has_role(current_user, 'pg_read_all_settings', 'USAGE') AS read_all_settings \gset
\if :read_all_settings
  \set setting_value 'coalesce(ps.setting, current_setting(n, true))'
\else
  \set setting_value 'ps.setting'
\endif
WITH RECURSIVE m(member, roleid) AS (
    SELECT member, roleid FROM pg_auth_members
    UNION
    SELECT m.member, a.roleid FROM m JOIN pg_auth_members a ON a.member = m.roleid
)
SELECT json_build_object(
    'server_version', current_setting('server_version'),
    'audit_user', current_user,
    'authid_readable', :'authid_readable'::boolean,
    'is_rds', EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rds_superuser'),
    'databases', (SELECT coalesce(json_agg(json_build_object('name', datname, 'allow_conn', datallowconn) ORDER BY datname), '[]'::json)
                  FROM pg_database),
    'roles', (SELECT coalesce(json_agg(json_build_object(
                  'name', r.rolname,
                  'super', r.rolsuper,
                  'login', r.rolcanlogin,
                  'createrole', r.rolcreaterole,
                  'createdb', r.rolcreatedb,
                  'valid_until', r.rolvaliduntil::text,
                  'has_password', :has_password,
                  'member_of', (SELECT coalesce(json_agg(g.rolname ORDER BY g.rolname), '[]'::json)
                                FROM m JOIN pg_roles g ON g.oid = m.roleid WHERE m.member = r.oid)
              ) ORDER BY r.rolname), '[]'::json)
              FROM pg_roles r),
    'settings', (SELECT coalesce(json_object_agg(n, :setting_value) FILTER (WHERE :setting_value IS NOT NULL), '{}'::json)
                 FROM unnest(ARRAY['ssl', 'rds.force_ssl', 'log_connections', 'log_disconnections',
                                   'shared_preload_libraries', 'pgaudit.log']) AS n
                 LEFT JOIN pg_settings ps ON ps.name = n)
);
COMMIT;
