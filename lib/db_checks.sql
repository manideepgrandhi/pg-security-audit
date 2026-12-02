-- lib/db_checks.sql - read-only facts for the per-database checks. Run by pg_audit.sh in each database with psql -At.
-- Prints exactly one line of JSON. Nothing here writes: the transaction is READ ONLY and only catalog views are read.
-- psql variables set by the script (never typed into the SQL):
--   :hidden_roles    text[] of LIKE patterns   roles that are never listed
--   :hidden_schemas  text[] of LIKE patterns   schemas that are never looked at
--   :max_objects     integer                   object names kept per row (the row still says how many there are)
--   :public_execute  'yes' / 'no'              list functions that PUBLIC can execute
BEGIN READ ONLY;
WITH
ids AS (
    SELECT (SELECT oid FROM pg_roles WHERE rolname = 'rds_superuser')     AS rds_su,
           (SELECT oid FROM pg_roles WHERE rolname = 'pg_write_all_data') AS wad
),
-- Roles that can hold a privilege in the findings: not hidden. "privileged" = superuser or rds_superuser member,
-- already reported by the server-level checks, so they are left out of the per-database privilege rows.
allroles AS (
    SELECT r.oid, r.rolname, r.rolcanlogin,
           (r.rolsuper OR coalesce(pg_has_role(r.oid, i.rds_su, 'MEMBER'), false)) AS privileged
    FROM pg_roles r, ids i
    WHERE NOT (r.rolname LIKE ANY (:'hidden_roles'::text[]))
),
holders AS (SELECT oid, rolname, rolcanlogin FROM allroles WHERE NOT privileged),
-- inh: holder inherits the privileges granted to grantee (same role, or member with INHERIT).
inh AS (
    SELECT h.oid AS holder, h.rolname AS holder_name, g.oid AS grantee, g.rolname AS grantee_name
    FROM holders h JOIN pg_roles g ON pg_has_role(h.oid, g.oid, 'USAGE')
),
rel AS (
    SELECT c.oid, n.nspname AS schema, c.relname AS name, c.relowner,
           CASE c.relkind WHEN 'S' THEN 'sequence' WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view'
                          WHEN 'f' THEN 'foreign table' ELSE 'table' END AS kind,
           c.relacl IS NULL AS acl_default,
           coalesce(c.relacl, acldefault((CASE WHEN c.relkind = 'S' THEN 's' ELSE 'r' END)::"char", c.relowner)) AS acl
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND NOT c.relispartition
      AND NOT (n.nspname LIKE ANY (:'hidden_schemas'::text[]))
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
),
sch AS (
    SELECT n.oid, n.nspname AS schema, n.nspowner,
           coalesce(n.nspacl, acldefault('n', n.nspowner)) AS acl
    FROM pg_namespace n
    WHERE NOT (n.nspname LIKE ANY (:'hidden_schemas'::text[]))
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_namespace'::regclass AND d.objid = n.oid AND d.deptype = 'e')
),
fn AS (
    SELECT p.oid, n.nspname AS schema, p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' AS name,
           p.proowner, CASE p.prokind WHEN 'p' THEN 'procedure' ELSE 'function' END AS kind,
           p.proacl IS NULL AS acl_default,
           coalesce(p.proacl, acldefault('f', p.proowner)) AS acl
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE NOT (n.nspname LIKE ANY (:'hidden_schemas'::text[]))
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
),
tot AS (SELECT schema, kind, count(*) AS n FROM rel GROUP BY schema, kind),
-- ---- write privileges: one line per (table or view, holder), then grouped by what the holder can do and how
wr_entry AS (
    SELECT r.schema, r.name, r.kind, i.holder_name AS role, i.grantee_name, e.privilege_type AS priv
    FROM rel r CROSS JOIN LATERAL aclexplode(r.acl) e
    JOIN inh i ON i.grantee = e.grantee
    WHERE r.kind IN ('table', 'view', 'foreign table') AND e.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE')
),
wr_obj AS (
    SELECT schema, name, kind, role,
           ARRAY(SELECT p FROM unnest(array_agg(DISTINCT priv)) p ORDER BY array_position(ARRAY['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE'], p)) AS privs,
           array_agg(DISTINCT priv) FILTER (WHERE grantee_name = role) AS direct_privs,
           array_agg(DISTINCT grantee_name ORDER BY grantee_name) FILTER (WHERE grantee_name <> role) AS via
    FROM wr_entry GROUP BY schema, name, kind, role
),
wr_txt AS (
    SELECT schema, name, kind, role, array_to_string(privs, ', ') AS privs,
           CASE WHEN via IS NULL THEN 'direct'
                WHEN direct_privs IS NULL THEN 'inherited (' || array_to_string(via, ', ') || ')'
                ELSE 'direct + inherited (' || array_to_string(via, ', ') || ')' END AS how
    FROM wr_obj
),
wr_grp AS (
    SELECT w.schema, w.kind, w.role, w.privs, w.how, count(*) AS n, t.n AS total,
           (array_agg(w.name ORDER BY w.name))[1:(:max_objects)] AS names
    FROM wr_txt w JOIN tot t ON t.schema = w.schema AND t.kind = w.kind
    GROUP BY w.schema, w.kind, w.role, w.privs, w.how, t.n
),
-- ---- DDL: CREATE on a schema (the owner has it too)
sch_create AS (
    SELECT s.schema, i.holder_name AS role, i.holder = s.nspowner AS owner,
           bool_or(i.grantee = i.holder) AS direct,
           array_agg(DISTINCT i.grantee_name ORDER BY i.grantee_name) FILTER (WHERE i.grantee <> i.holder) AS via
    FROM sch s CROSS JOIN LATERAL aclexplode(s.acl) e
    JOIN inh i ON i.grantee = e.grantee
    WHERE e.privilege_type = 'CREATE'
    GROUP BY s.schema, i.holder_name, i.holder = s.nspowner
),
-- ---- ownership of schemas and objects (owner can ALTER and DROP). "privileged" owners are flagged, not dropped.
own AS (
    SELECT 'schema'::text AS kind, NULL::text AS schema, schema AS name, nspowner AS owner FROM sch
    UNION ALL SELECT kind, schema, name, relowner FROM rel
    UNION ALL SELECT kind, schema, name, proowner FROM fn
),
own_grp AS (
    SELECT o.kind, o.schema, a.rolname AS owner, a.rolcanlogin AS owner_login, a.privileged AS owner_privileged,
           count(*) AS n, (array_agg(o.name ORDER BY o.name))[1:(:max_objects)] AS names
    FROM own o JOIN allroles a ON a.oid = o.owner
    GROUP BY o.kind, o.schema, a.rolname, a.rolcanlogin, a.privileged
),
db_owner AS (
    SELECT a.rolname AS owner, a.rolcanlogin AS owner_login, a.privileged AS owner_privileged
    FROM pg_database d JOIN allroles a ON a.oid = d.datdba WHERE d.datname = current_database()
),
-- ---- grants to PUBLIC
pub_rel AS (
    SELECT r.schema, r.kind, array_to_string(ARRAY(SELECT p FROM unnest(array_agg(DISTINCT e.privilege_type)) p
                  ORDER BY array_position(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'USAGE', 'MAINTAIN'], p)), ', ') AS privs
    , r.name
    FROM rel r CROSS JOIN LATERAL aclexplode(r.acl) e
    WHERE e.grantee = 0
    GROUP BY r.schema, r.kind, r.name
),
pub_rel_grp AS (
    SELECT p.schema, p.kind, p.privs, count(*) AS n, t.n AS total, (array_agg(p.name ORDER BY p.name))[1:(:max_objects)] AS names
    FROM pub_rel p JOIN tot t ON t.schema = p.schema AND t.kind = p.kind
    GROUP BY p.schema, p.kind, p.privs, t.n
),
pub_sch AS (
    SELECT s.schema, array_to_string(ARRAY(SELECT p FROM unnest(array_agg(DISTINCT e.privilege_type)) p ORDER BY p), ', ') AS privs
    FROM sch s CROSS JOIN LATERAL aclexplode(s.acl) e
    WHERE e.grantee = 0 GROUP BY s.schema
),
pub_fn AS (
    SELECT f.schema, f.kind, f.acl_default, count(*) AS n, (array_agg(f.name ORDER BY f.name))[1:(:max_objects)] AS names
    FROM fn f CROSS JOIN LATERAL aclexplode(f.acl) e
    WHERE e.grantee = 0 AND e.privilege_type = 'EXECUTE' AND :'public_execute' = 'yes'
    GROUP BY f.schema, f.kind, f.acl_default
),
-- ---- default privileges (pg_default_acl): what objects created later will be granted. The grantor's own rights are skipped.
defs AS (
    SELECT pg_get_userbyid(d.defaclrole) AS grantor, nullif(n.nspname, '') AS schema,
           CASE d.defaclobjtype WHEN 'r' THEN 'table' WHEN 'S' THEN 'sequence' WHEN 'f' THEN 'function'
                                WHEN 'T' THEN 'type' WHEN 'n' THEN 'schema' ELSE d.defaclobjtype::text END AS kind,
           CASE WHEN e.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(e.grantee) END AS grantee,
           array_agg(DISTINCT e.privilege_type) AS privs,
           -- true when the grantee gets everything the owner has by default for that kind of object
           array_agg(DISTINCT e.privilege_type) @> (SELECT array_agg(x.privilege_type) FROM aclexplode(
               acldefault((CASE d.defaclobjtype WHEN 'S' THEN 's' ELSE d.defaclobjtype::text END)::"char", d.defaclrole)) x
               WHERE x.grantee = d.defaclrole) AS is_all
    FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
    CROSS JOIN LATERAL aclexplode(d.defaclacl) e
    WHERE e.grantee <> d.defaclrole
      AND NOT (pg_get_userbyid(d.defaclrole) LIKE ANY (:'hidden_roles'::text[]))
      AND NOT (CASE WHEN e.grantee = 0 THEN false ELSE pg_get_userbyid(e.grantee) LIKE ANY (:'hidden_roles'::text[]) END)
      AND (d.defaclnamespace = 0 OR NOT (n.nspname LIKE ANY (:'hidden_schemas'::text[])))
    GROUP BY d.defaclrole, n.nspname, d.defaclobjtype, e.grantee
)
SELECT json_build_object(
    'database', current_database(),
    'write', (SELECT coalesce(json_agg(json_build_object('schema', w.schema, 'kind', w.kind, 'role', w.role,
                  'can_login', h.rolcanlogin, 'privileges', w.privs, 'how', w.how, 'n', w.n, 'total', w.total, 'names', w.names)
                  ORDER BY w.schema, w.kind, w.role, w.privs), '[]'::json)
              FROM wr_grp w JOIN holders h ON h.rolname = w.role),
    'all_data_writers', (SELECT coalesce(json_agg(json_build_object('role', h.rolname, 'can_login', h.rolcanlogin) ORDER BY h.rolname), '[]'::json)
                         FROM holders h, ids i WHERE i.wad IS NOT NULL AND pg_has_role(h.oid, i.wad, 'USAGE')),
    'schema_create', (SELECT coalesce(json_agg(json_build_object('schema', c.schema, 'role', c.role, 'can_login', h.rolcanlogin,
                  'owner', c.owner,
                  'how', CASE WHEN c.direct THEN 'direct' ELSE 'inherited (' || array_to_string(c.via, ', ') || ')' END)
                  ORDER BY c.schema, c.role), '[]'::json)
              FROM sch_create c JOIN holders h ON h.rolname = c.role),
    'owned', (SELECT coalesce(json_agg(json_build_object('kind', kind, 'schema', schema, 'owner', owner, 'can_login', owner_login,
                  'privileged', owner_privileged, 'n', n, 'names', names) ORDER BY kind, schema, owner), '[]'::json) FROM own_grp),
    'db_owner', (SELECT row_to_json(db_owner) FROM db_owner),
    'public_rel', (SELECT coalesce(json_agg(json_build_object('schema', schema, 'kind', kind, 'privileges', privs, 'n', n, 'total', total, 'names', names)
                  ORDER BY schema, kind, privs), '[]'::json) FROM pub_rel_grp),
    'public_schema', (SELECT coalesce(json_agg(json_build_object('schema', schema, 'privileges', privs) ORDER BY schema), '[]'::json) FROM pub_sch),
    'public_fn', (SELECT coalesce(json_agg(json_build_object('schema', schema, 'kind', kind, 'default', acl_default, 'n', n, 'names', names)
                  ORDER BY schema, kind, acl_default), '[]'::json) FROM pub_fn),
    'defaults', (SELECT coalesce(json_agg(json_build_object('grantor', grantor, 'schema', schema, 'kind', kind, 'grantee', grantee,
                  'privileges', ARRAY(SELECT p FROM unnest(privs) p ORDER BY array_position(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN', 'USAGE', 'CREATE', 'EXECUTE'], p)),
                  'is_all', is_all) ORDER BY grantor, schema, kind, grantee), '[]'::json) FROM defs)
);
COMMIT;
