#!/usr/bin/env bash
# tests/run_tests.sh - runs pg_audit.sh against a real throw-away PostgreSQL server with simulated Aurora / RDS roles.
# Needs: psql, jq, python3, openssl, gcc (for the empty "pgaudit" stub library) and a PostgreSQL server install
# (initdb, pg_ctl, postgres). Set PG_BINDIR to its bin folder if it is not the one pg_config reports.
# Everything lives in a temp folder that is removed at the end. Nothing here touches a real server.
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
PG_BINDIR=${PG_BINDIR:-$(pg_config --bindir 2>/dev/null || true)}
for tool in initdb pg_ctl postgres; do
    [[ -x "$PG_BINDIR/$tool" ]] || { echo "Missing $PG_BINDIR/$tool: install a PostgreSQL server or set PG_BINDIR" >&2; exit 1; }
done
for tool in psql jq python3 openssl gcc; do command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }; done

T=$(mktemp -d "${TMPDIR:-/tmp}/pg_audit_test.XXXXXX")
PORT=${PG_TEST_PORT:-55442}
SOCK=$T/sock; DATA=$T/data; OUT=$T/out; WORK=$T/work; mkdir -p "$SOCK" "$OUT" "$WORK"
# decoy files: if a pattern such as pg_* or * were expanded by the shell, these names would leak into the report
touch "$WORK/pg_decoy.txt" "$WORK/rds_decoy.txt" "$WORK/dev_decoy.txt"
cleanup() { "$PG_BINDIR/pg_ctl" -D "$DATA" -m immediate stop >/dev/null 2>&1 || true; rm -rf -- "$T"; }
trap cleanup EXIT
unset PGHOST PGHOSTADDR PGPORT PGUSER PGDATABASE PGPASSWORD PGPASSFILE PGSERVICE PGSSLMODE PGOPTIONS
export PGPASSFILE=/nonexistent/pgpass   # nothing from the real home folder leaks into the tests

PASS=0; FAIL=0
ok()   { PASS=$((PASS + 1)); }
bad()  { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1" >&2; [[ -n "${2:-}" ]] && printf '      %s\n' "$2" >&2; }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok; else bad "$d"; fi; }
# jqok DESC FILE JQ_EXPR: the CSV in FILE, as a list of objects, must satisfy the jq expression
csvj() { python3 -c 'import csv,json,sys; print(json.dumps(list(csv.DictReader(open(sys.argv[1], newline="", encoding="utf-8")))))' "$1"; }
jqok() { local d=$1 f=$2 e=$3; if csvj "$f" | jq -e "$e" >/dev/null 2>&1; then ok; else bad "$d" "jq: $e"; fi; }
# run NAME ARGS...: run pg_audit.sh, keep stdout/stderr/exit code in $OUT/NAME.*
run() { local n=$1; shift; ( cd "$WORK" && "$ROOT/pg_audit.sh" "$@" >"$OUT/$n.out" 2>"$OUT/$n.err" </dev/null; echo $? >"$OUT/$n.rc" ); }
rc()  { cat "$OUT/$1.rc"; }
newest() { ls -t "$OUT"/"$1"/*."$2" 2>/dev/null | head -n1; }

# ---------------------------------------------------------------------------- 1. command line and settings file
echo "== command line and settings file"
CONF=$ROOT/pg_audit.conf
run help --help;               [[ $(rc help) == 0 ]] && grep -q -- '--all-dbs' "$OUT/help.out" && ok || bad "--help"
run ver --version;             [[ $(rc ver) == 0 ]] && grep -q '^pg_audit.sh [0-9]' "$OUT/ver.out" && ok || bad "--version"
run nosrv --db x;              [[ $(rc nosrv) == 1 ]] && grep -q -- '--server is required' "$OUT/nosrv.err" && ok || bad "--server required"
run nodb --server h;           [[ $(rc nodb) == 1 ]] && grep -q -- '--db NAME or --all-dbs' "$OUT/nodb.err" && ok || bad "--db or --all-dbs required"
run both --server h --db x --all-dbs; [[ $(rc both) == 1 ]] && ok || bad "--db and --all-dbs together refused"
run badopt --server h --nope;  [[ $(rc badopt) == 1 ]] && ok || bad "unknown option refused"
run pw --server h --db x --password secret; [[ $(rc pw) == 1 ]] && ! grep -q secret "$OUT/pw.err" && ok || bad "--password refused and not echoed"
run noconf --server h --db x --conf "$T/missing.conf"; [[ $(rc noconf) == 2 ]] && ok || bad "missing conf exit 2"
run skipdb --server h --db rdsadmin; [[ $(rc skipdb) == 1 ]] && grep -q skip_databases "$OUT/skipdb.err" && ok || bad "--db rdsadmin refused"
run cc --check-conf;           [[ $(rc cc) == 0 ]] && grep -q 'configuration is valid' "$OUT/cc.out" && ok || bad "--check-conf"
run cc2 --check-conf --port 6543 -u someone; grep -E '^  port +6543 +CLI' "$OUT/cc2.out" >/dev/null && grep -E '^  user +someone +CLI' "$OUT/cc2.out" >/dev/null && grep -E '^  sslmode +require +conf' "$OUT/cc2.out" >/dev/null && ok || bad "CLI overrides win and are labelled"
bad_conf() {   # bad_conf NAME SED_EXPR EXPECTED_TEXT
    sed -E "$2" "$CONF" >"$T/$1.conf"
    run "$1" --check-conf --conf "$T/$1.conf"
    if [[ $(rc "$1") == 2 ]] && grep -q -- "$3" "$OUT/$1.err"; then ok; else bad "conf error: $1" "$(cat "$OUT/$1.err")"; fi
}
bad_conf unknownkey 's/^port = 5432/port = 5432\nbogus = 1/' "unknown setting 'bogus'"
bad_conf dupkey 's/^port = 5432/port = 5432\nport = 5433/' "'port' appears twice"
bad_conf missingkey '/^display_tz/d' "missing setting 'display_tz'"
bad_conf badport 's/^port = 5432/port = 99999/' "port"
bad_conf badsev 's/^severity_ssl = HIGH/severity_ssl = SEVERE/' "severity_ssl"
bad_conf badsslmode 's/^sslmode = require/sslmode = maybe/' "sslmode"
bad_conf badclass 's/^expected_pgaudit_log = .*/expected_pgaudit_log = ddl,bogus/' "not a pgaudit class"
bad_conf badline 's/^port = 5432/port 5432/' "expected 'key = value'"
bad_conf iamprefer 's/^auth = pgpass/auth = iam/; s/^sslmode = require/sslmode = prefer/' "auth = iam needs sslmode"
bad_conf badtz 's/^display_tz = .*/display_tz = Mars\/Olympus/' "display_tz"
bad_conf badsev2 's/^severity_write = HIGH/severity_write = CRITICAL/' "severity_write"
bad_conf badmax 's/^max_objects_listed = 5/max_objects_listed = 0/' "max_objects_listed"
bad_conf badpubexec 's/^public_execute = yes/public_execute = maybe/' "public_execute"
bad_conf emptyuser 's/^user = .*/user =/' "must not be empty"
sed -E 's/^port = 5432 *$/port = 5433   # comment after a value/' "$CONF" >"$T/trail.conf"
run trail --check-conf --conf "$T/trail.conf"; grep -E '^  port +5433 ' "$OUT/trail.out" >/dev/null && ok || bad "trailing # comment ignored"

# ---------------------------------------------------------------------------- 2. throw-away server
echo "== starting PostgreSQL ($("$PG_BINDIR/postgres" --version))"
"$PG_BINDIR/initdb" -D "$DATA" -U postgres --no-locale -E UTF8 --auth-local=trust --auth-host=scram-sha-256 >"$T/init.log" 2>&1 || { cat "$T/init.log"; exit 1; }
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -keyout "$T/server.key" -out "$T/server.crt" >/dev/null 2>&1
chmod 600 "$T/server.key"
PGMAJOR=$("$PG_BINDIR/postgres" --version | sed -E 's/^[^0-9]*([0-9]+).*/\1/')
gcc -shared -fPIC -DPGV=$((PGMAJOR * 100)) -o "$T/pgaudit.so" "$ROOT/tests/stub_pgaudit.c" || { echo "cannot build the pgaudit stub" >&2; exit 1; }
write_server_conf() {   # write_server_conf  (ssl, log_connections, rds.force_ssl, pgaudit.log from the variables below)
    cat >"$DATA/postgresql.auto.conf" <<CONF
listen_addresses = '127.0.0.1'
unix_socket_directories = '$SOCK'
port = $PORT
ssl = ${S_SSL:-on}
ssl_cert_file = '$T/server.crt'
ssl_key_file = '$T/server.key'
rds.force_ssl = ${S_FORCE:-1}
log_connections = ${S_LOGCONN:-off}
log_disconnections = ${S_LOGDISC:-off}
log_statement = all
log_line_prefix = '%a|%u|'
dynamic_library_path = '$T:\$libdir'
shared_preload_libraries = '${S_PRELOAD:-}'
${S_PGAUDIT:+pgaudit.log = '$S_PGAUDIT'}
CONF
}
start_server() { "$PG_BINDIR/pg_ctl" -D "$DATA" -l "$T/server.log" -w -t 60 restart >/dev/null 2>&1 || "$PG_BINDIR/pg_ctl" -D "$DATA" -l "$T/server.log" -w -t 60 start >/dev/null; }
write_server_conf; start_server || { cat "$T/server.log"; exit 1; }
export PGHOST=$SOCK PGPORT=$PORT PGUSER=postgres
psql -X -q -v ON_ERROR_STOP=1 -f "$ROOT/tests/fixture.sql" || { echo "fixture failed" >&2; exit 1; }
psql -X -q -d postgres -f "$ROOT/tests/fixture_db.sql" 2>"$T/fixture_db.err" || { cat "$T/fixture_db.err" >&2; echo "database fixture failed" >&2; exit 1; }
unset PGHOST PGPORT PGUSER
printf '127.0.0.1:%s:*:secaudit_ro:auditpw\n127.0.0.1:%s:*:iam_audit:FAKETOKEN123\n127.0.0.1:%s:*:plain_ro:plainpw\n' "$PORT" "$PORT" "$PORT" >"$T/pgpass"; chmod 600 "$T/pgpass"

# A conf for this test server (copy of the shipped one with the connection and expected lists adjusted)
sed -E "s|^port = .*|port = $PORT|; s|^output_dir = .*|output_dir = $OUT/reports|; s|^expected_no_expiry =.*|expected_no_expiry = etl_loader|" "$CONF" >"$T/test.conf"

# ---------------------------------------------------------------------------- 3. superuser audit over the socket, one database
echo "== server-level checks (socket, superuser login)"
run a1 --server "$SOCK" --user postgres --db orders --conf "$T/test.conf" --sslmode disable
[[ $(rc a1) == 0 ]] && ok || bad "run a1 exit 0" "$(cat "$OUT/a1.err")"
H=$(ls "$OUT"/reports/*.html 2>/dev/null | head -n1); C=$(ls "$OUT"/reports/*.csv 2>/dev/null | head -n1)
[[ -f "$H" && -f "$C" ]] && ok || bad "html and csv written"
grep -q '^Output (2 files):' "$OUT/a1.err" && grep -qx "  $H" "$OUT/a1.err" && grep -qx "  $C" "$OUT/a1.err" && ok || bad "full output paths printed"
[[ "$H" == /* ]] && ok || bad "output paths are absolute"
[[ $(stat -c %a "$H") == 600 && $(stat -c %a "$C") == 600 ]] && ok || bad "report files are mode 600"
grep -q 'mode: --db orders' "$OUT/a1.err" && ok || bad "console shows mode"
grep -qE 'findings: [0-9]+ \(HIGH [0-9]+, MEDIUM [0-9]+, LOW [0-9]+\)' "$OUT/a1.err" && ok || bad "console findings line"
jqok "csv has the 22 sample columns" "$C" '.[0] | keys | length == 22'
jqok "server rows say (server) in the Database column, database rows name the database" "$C" 'all(.[] | select(.check | IN("Superusers and rds_superuser members", "Roles with CREATEROLE or CREATEDB", "Login roles with no password expiry", "Key settings")); .database == "(server)") and all(.[] | select(.check | IN("Write privileges", "DDL (CREATE on schema, ownership)", "Objects owned by personal logins", "Grants to PUBLIC", "Default privileges")); .database == "orders")'
jqok "hidden roles are never listed (rdsadmin, rds_*, pg_*)" "$C" 'all(.[]; (.role | test("^(rdsadmin|rdsrepladmin|rds_|pg_)") | not))'
jqok "rdsXhelper is not hidden by rds_* (the _ is literal)" "$C" 'any(.[]; .role == "rdsxhelper")'
jqok "superusers: postgres is a superuser, expected" "$C" 'any(.[]; .check | startswith("Superusers")) and any(.[]; (.check | startswith("Superusers")) and .role == "postgres" and .rolsuper == "yes" and .expected == "yes" and .severity == "HIGH")'
jqok "superusers: dba_manideep is a rds_superuser member, expected" "$C" 'any(.[]; (.check | startswith("Superusers")) and .role == "dba_manideep" and .member_of == "rds_superuser" and .expected == "yes")'
jqok "superusers: app_orders is a rds_superuser member, not expected" "$C" 'any(.[]; (.check | startswith("Superusers")) and .role == "app_orders" and .expected == "no" and .severity == "HIGH")'
jqok "superusers: membership through a group is found (dev_nested via team_admins)" "$C" 'any(.[]; (.check | startswith("Superusers")) and .role == "dev_nested" and .member_of == "rds_superuser" and (.notes | contains("personal login")))'
jqok "superusers: rdsadmin superuser is hidden" "$C" 'all(.[]; .role != "rdsadmin")'
jqok "createrole: dba_manideep CREATEROLE, CREATEDB expected" "$C" 'any(.[]; (.check | startswith("Roles with CREATEROLE")) and .role == "dba_manideep" and .privilege == "CREATEROLE, CREATEDB" and .expected == "yes" and .severity == "MEDIUM")'
jqok "createrole: deploy_bot CREATEDB not expected" "$C" 'any(.[]; (.check | startswith("Roles with CREATEROLE")) and .role == "deploy_bot" and .privilege == "CREATEDB" and .expected == "no")'
jqok "expiry: dev_ramesh listed, MEDIUM, personal login" "$C" 'any(.[]; (.check | startswith("Login roles")) and .role == "dev_ramesh" and .severity == "MEDIUM" and .auth == "password" and .valid_until == "null" and (.notes | contains("personal login")))'
jqok "expiry: IAM role app_payments is LOW and expected" "$C" 'any(.[]; (.check | startswith("Login roles")) and .role == "app_payments" and .auth == "IAM" and .severity == "LOW" and .expected == "yes")'
jqok "expiry: etl_loader tagged expected through expected_no_expiry (still MEDIUM)" "$C" 'any(.[]; (.check | startswith("Login roles")) and .role == "etl_loader" and .expected == "yes" and .severity == "MEDIUM")'
jqok "expiry: infinity counts as no expiry" "$C" 'any(.[]; (.check | startswith("Login roles")) and .role == "deploy_bot" and .valid_until == "infinity")'
jqok "expiry: a role with an expiry date is not listed" "$C" 'all(.[]; (.check | startswith("Login roles") | not) or (.role != "contractor_anita" and .role != "app_orders"))'
jqok "expiry: NOLOGIN roles are not listed" "$C" 'all(.[]; (.check | startswith("Login roles") | not) or .role != "nologin_role")'
jqok "expiry: login role with no password and no IAM is skipped when pg_authid is readable" "$C" 'all(.[]; (.check | startswith("Login roles") | not) or .role != "nopass_cert")'
jqok "settings: ssl on is OK, not a finding" "$C" 'any(.[]; .setting == "ssl" and .current_value == "on" and .status == "OK" and .severity == "")'
jqok "settings: rds.force_ssl = 1 is OK" "$C" 'any(.[]; .setting == "rds.force_ssl" and .status == "OK")'
jqok "settings: log_connections off is a MEDIUM finding" "$C" 'any(.[]; .setting == "log_connections" and .status == "FAIL" and .severity == "MEDIUM" and .current_value == "off")'
jqok "settings: log_disconnections off is a MEDIUM finding" "$C" 'any(.[]; .setting == "log_disconnections" and .status == "FAIL" and .severity == "MEDIUM")'
jqok "settings: pgaudit not loaded is a MEDIUM finding, pgaudit.log is N/A" "$C" 'any(.[]; .setting == "shared_preload_libraries" and .status == "FAIL" and .severity == "MEDIUM") and any(.[]; .setting == "pgaudit.log" and .status == "N/A" and .severity == "")'

# ---------------------------------------------------------------------------- 4. CSV is Excel-safe
echo "== CSV and HTML safety"
jqok "CSV: leading-zero role name is a text formula =\"0123\"" "$C" 'any(.[]; .role == "=\"0123\"")'
jqok "CSV: date-like role name is a text formula" "$C" 'any(.[]; .role == "=\"2026-12-31\"")'
jqok "CSV: role starting with - is guarded with a leading apostrophe" "$C" 'any(.[]; .role == "'"'"'-lead")'
jqok "CSV: role starting with = (formula) is guarded" "$C" 'any(.[]; (.role | startswith("'"'"'=HYPERLINK")))'
jqok "CSV: collected_at is a text formula" "$C" 'all(.[]; .collected_at | test("^=\"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]+ UTC\"$"))'
jqok "CSV: no cell starts with a bare = + @ - (only =\"...\" text formulas)" "$C" 'all(.[][]; (test("^[=+@-]") | not) or test("^=\"[^\"]*\"$"))'
python3 - "$C" >/dev/null 2>&1 <<'PY' && ok || bad "CSV: every line has 22 fields and the header is first"
import csv,sys
rows=list(csv.reader(open(sys.argv[1],newline='',encoding='utf-8')))
assert rows[0][0]=='check' and all(len(r)==22 for r in rows)
PY
! grep -q '<script>alert' "$H" && grep -q '&lt;script&gt;alert(1)&lt;/script&gt;' "$H" && ok || bad "HTML: role names are escaped"
! grep -qiE 'auditpw|FAKETOKEN|password *=' "$H" "$C" && ok || bad "no password or token in the reports"
HEAD=$(sed -n '/<header>/,/<\/header>/p' "$H")
grep -q 'Generated 20[0-9-]* [0-9:]* UTC &middot; 20[0-9-]* [0-9:]* IST' <<<"$HEAD" && ok || bad "HTML header: UTC and IST time" "$HEAD"
! grep -qiE 'region|us-east|ap-south' <<<"$HEAD" && ok || bad "HTML header has no region noise"
grep -q 'hidden roles: rdsadmin, rdsrepladmin, rds_\*, pg_\*' <<<"$HEAD" && ok || bad "HTML header lists hidden roles"
! grep -qE 'decoy' "$H" "$C" && ok || bad "patterns with * are not expanded by the shell (decoy file names leaked)"
grep -q 'database orders' <<<"$HEAD" && ok || bad "HTML header names the database scope"
grep -c '<section id=' "$H" | grep -qx 9 && ok || bad "HTML: nine check sections"
! grep -q 'not part of this version' "$H" && ok || bad "HTML: no leftover 'not part of this version' note"
grep -q 'prefers-color-scheme: dark' "$H" && ok || bad "HTML: dark mode CSS"
grep -q '<option value="UNEXP">' "$H" && ok || bad "HTML: filter present"
python3 - "$H" >/dev/null 2>&1 <<'PY' && ok || bad "HTML: tags balance"
import sys
from html.parser import HTMLParser
void={'meta','br','img','input','link','hr'}
class P(HTMLParser):
    def __init__(s): super().__init__(); s.st=[]
    def handle_starttag(s,t,a):
        if t not in void: s.st.append(t)
    def handle_endtag(s,t):
        assert s.st and s.st.pop()==t, t
p=P(); p.feed(open(sys.argv[1],encoding='utf-8').read()); assert not p.st
PY

# ---------------------------------------------------------------------------- 5. --all-dbs
echo "== --all-dbs"
rm -rf "$OUT/reports"
run a2 --server "$SOCK" --user postgres --all-dbs --conf "$T/test.conf" --sslmode disable
[[ $(rc a2) == 0 ]] && ok || bad "run a2 exit 0" "$(cat "$OUT/a2.err")"
grep -q 'databases: 4 (inventory, orders, payments, postgres); skipped: rdsadmin, template0, template1' "$OUT/a2.err" && ok || bad "--all-dbs lists databases, skips template0/1, rdsadmin and no-connect databases" "$(grep databases: "$OUT/a2.err")"
H2=$(ls "$OUT"/reports/*.html | head -n1)
grep -q 'all databases (inventory, orders, payments, postgres)' "$H2" && ok || bad "HTML header lists the databases"
grep -q '<select id="f-db"' "$H2" && grep -q '<option value="payments">payments</option>' "$H2" && ok || bad "HTML has a database filter with --all-dbs"
grep -q 'data-db="orders"' "$H2" && ok || bad "HTML rows carry their database"
grep -q 'database orders: write [0-9]*, ddl [0-9]*, personal owners [0-9]*, public grants [0-9]*, default privs [0-9]*' "$OUT/a2.err" && ok || bad "console: one summary line per database"
! grep -qiE 'bulk\.t[0-9]|dev_ramesh' <<<"$(sed -n '/<header>/,/<\/header>/p' "$H2")" && ok || bad "header has no findings data"
cp "$H2" "$T/all_dbs.html"
C2=$(ls "$OUT"/reports/*.csv | head -n1)

echo "== per-database checks"
DBCHK='"Write privileges", "DDL (CREATE on schema, ownership)", "Objects owned by personal logins", "Grants to PUBLIC", "Default privileges"'
jqok "every database is audited: rows exist for orders, payments, inventory and postgres" "$C2" '[.[] | select(.check == "Write privileges") | .database] | unique == ["inventory", "orders", "payments", "postgres"]'
jqok "database column names the database; locked_db is not audited" "$C2" "all(.[] | select(.check | IN($DBCHK)); .database | IN(\"orders\", \"payments\", \"inventory\", \"postgres\"))"
jqok "privileged roles (superuser, rds_superuser members) are not repeated per database" "$C2" "all(.[] | select(.check | IN($DBCHK)); .role | IN(\"postgres\", \"dba_manideep\", \"dba_oncall\", \"app_orders\", \"team_admins\", \"dev_nested\") | not)"
jqok "hidden roles and the objects they own never appear" "$C2" "all(.[] | select(.check | IN($DBCHK)); (.role | test(\"^(rds|pg_)\") | not) and (.object | contains(\"aws_internal\") | not) and (.how_granted | contains(\"rds_helper\") | not))"
echo "-- write privileges"
jqok "write: personal login dev_ramesh has direct INSERT, UPDATE, DELETE, TRUNCATE on app tables, HIGH, not expected" "$C2" 'any(.[]; .check == "Write privileges" and .database == "orders" and .role == "dev_ramesh" and .schema == "app" and (.object | contains("app.orders")) and .privilege == "INSERT, UPDATE, DELETE, TRUNCATE" and .how_granted == "direct" and .severity == "HIGH" and .expected == "no")'
jqok "write: expected service role app_inv is listed, tagged yes, LOW" "$C2" 'any(.[]; .check == "Write privileges" and .database == "orders" and .role == "app_inv" and .expected == "yes" and .severity == "LOW")'
jqok "write: read-only role readonly_bi with DELETE is HIGH" "$C2" 'any(.[]; .check == "Write privileges" and .database == "orders" and .role == "readonly_bi" and .privilege == "DELETE" and .severity == "HIGH" and .expected == "no")'
jqok "write: a role holding the right on every table of a schema reads \"all tables in inv\"" "$C2" 'any(.[]; .check == "Write privileges" and .database == "inventory" and .role == "readonly_bi" and .object == "all tables in inv")'
jqok "write: group payments_rw is listed (direct), contractor_anita inherits through it" "$C2" 'any(.[]; .check == "Write privileges" and .database == "payments" and .role == "payments_rw" and .how_granted == "direct" and .privilege == "INSERT, UPDATE") and any(.[]; .check == "Write privileges" and .database == "payments" and .role == "contractor_anita" and .how_granted == "inherited (payments_rw)" and .severity == "HIGH")'
jqok "write: NOINHERIT member dev_noinherit does not inherit, so is not listed" "$C2" "all(.[] | select(.check | IN($DBCHK)); .role != \"dev_noinherit\")"
jqok "write: the owner holds write by default (etl_loader on ledger, expected)" "$C2" 'any(.[]; .check == "Write privileges" and .database == "payments" and .role == "etl_loader" and (.object | contains("public.ledger")) and .expected == "yes" and .severity == "LOW")'
jqok "write: member of pg_write_all_data is listed in every database" "$C2" '[.[] | select(.check == "Write privileges" and .role == "etl_bulk" and .how_granted == "inherited (pg_write_all_data)") | .database] | sort == ["inventory", "orders", "payments", "postgres"]'
jqok "write: PUBLIC is never listed as a role in this check (see Grants to PUBLIC)" "$C2" 'all(.[] | select(.check == "Write privileges"); .role != "PUBLIC")'
echo "-- DDL and ownership"
jqok "ddl: dev_ramesh can CREATE in schema app, HIGH" "$C2" 'any(.[]; (.check | startswith("DDL")) and .database == "orders" and .role == "dev_ramesh" and .object_type == "schema" and .object == "app" and .privilege == "CREATE" and .severity == "HIGH")'
jqok "ddl: schema owner app_inv shown as OWNER, expected, LOW" "$C2" 'any(.[]; (.check | startswith("DDL")) and .database == "orders" and .role == "app_inv" and .object == "app" and .privilege == "OWNER" and .expected == "yes" and .severity == "LOW")'
jqok "ddl: contractor_anita has CREATE on public in payments" "$C2" 'any(.[]; (.check | startswith("DDL")) and .database == "payments" and .role == "contractor_anita" and .object == "public" and .privilege == "CREATE")'
jqok "ddl: object ownership by a service role is listed (etl_loader owns ledger)" "$C2" 'any(.[]; (.check | startswith("DDL")) and .database == "payments" and .role == "etl_loader" and .privilege == "OWNER" and .how_granted == "ownership" and (.object | contains("public.ledger")))'
jqok "ddl: objects owned by personal logins are not repeated under DDL" "$C2" 'all(.[] | select(.check | startswith("DDL")); (.object_type == "schema") or (.role | test("^(dev_|contractor_)") | not))'
echo "-- objects owned by personal logins"
jqok "owners: dev_ramesh owns app.scratch_orders and app.tmp_fix_2025, HIGH" "$C2" 'any(.[]; .check == "Objects owned by personal logins" and .database == "orders" and .role == "dev_ramesh" and .object_type == "table" and (.object | contains("app.scratch_orders") and contains("app.tmp_fix_2025")) and .severity == "HIGH")'
jqok "owners: a long list is cut at max_objects_listed with +N more (5 names, +3 more)" "$C2" 'any(.[]; .check == "Objects owned by personal logins" and (.object | endswith("bulk.t5, +3 more")) and (.object | contains("bulk.t6") | not))'
jqok "owners: personal schema owner is listed" "$C2" 'any(.[]; .check == "Objects owned by personal logins" and .object_type == "schema" and .object == "bulk" and .role == "dev_ramesh")'
jqok "owners: contractor_anita owns payments.public.anita_backup" "$C2" 'any(.[]; .check == "Objects owned by personal logins" and .database == "payments" and .role == "contractor_anita" and (.object | contains("public.anita_backup")))'
jqok "owners: service roles (app_inv, etl_loader) are not personal" "$C2" 'all(.[] | select(.check == "Objects owned by personal logins"); .role | IN("dev_ramesh", "contractor_anita"))'
echo "-- grants to PUBLIC"
jqok "public: CREATE on the public schema is HIGH" "$C2" 'any(.[]; .check == "Grants to PUBLIC" and .database == "orders" and .object_type == "schema" and .object == "public" and .privilege == "CREATE" and .severity == "HIGH" and .role == "PUBLIC")'
jqok "public: the usual USAGE on schema public alone is not a finding, USAGE on another schema is" "$C2" 'all(.[]; .check != "Grants to PUBLIC" or .object != "public" or .privilege != "USAGE") and any(.[]; .check == "Grants to PUBLIC" and .object == "inv" and .privilege == "USAGE")'
jqok "public: table SELECT granted to PUBLIC is MEDIUM" "$C2" 'any(.[]; .check == "Grants to PUBLIC" and .database == "payments" and (.object | contains("public.ledger")) and .privilege == "SELECT" and .severity == "MEDIUM")'
jqok "public: function EXECUTE by default is listed as PUBLIC (default)" "$C2" 'any(.[]; .check == "Grants to PUBLIC" and .database == "orders" and .privilege == "EXECUTE" and .how_granted == "PUBLIC (default)" and (.object | contains("app.price_lookup()")))'
jqok "public: explicit GRANT EXECUTE is listed, REVOKEd function is not" "$C2" 'any(.[]; .check == "Grants to PUBLIC" and .database == "inventory" and .how_granted == "PUBLIC" and (.object | contains("inv.open_fn()"))) and all(.[] | select(.check == "Grants to PUBLIC"); (.object | contains("private_fn")) | not)'
jqok "public: sequence USAGE is listed" "$C2" 'any(.[]; .check == "Grants to PUBLIC" and .object_type == "sequence" and .privilege == "USAGE")'
jqok "public: extension functions (pg_stat_statements) are left out" "$C2" 'all(.[]; (.object | contains("pg_stat_statements")) | not)'
echo "-- default privileges"
jqok "defaults: INSERT, UPDATE, DELETE to PUBLIC is HIGH" "$C2" 'any(.[]; .check == "Default privileges" and .database == "orders" and (.how_granted | contains("grantee PUBLIC")) and .privilege == "INSERT, UPDATE, DELETE" and .severity == "HIGH" and .expected == "no")'
jqok "defaults: ALL to a personal login is MEDIUM, not expected" "$C2" 'any(.[]; .check == "Default privileges" and (.how_granted | contains("grantee dev_ramesh")) and .privilege == "ALL" and .severity == "MEDIUM" and .expected == "no")'
jqok "defaults: SELECT to readonly_bi is LOW and expected (expected_readers)" "$C2" 'any(.[]; .check == "Default privileges" and .database == "orders" and (.how_granted | contains("grantee readonly_bi")) and .severity == "LOW" and .expected == "yes")'
jqok "defaults: a default without a schema reads \"in any schema\"" "$C2" 'any(.[]; .check == "Default privileges" and .database == "payments" and (.object | endswith("in any schema")) and .role == "etl_loader")'
jqok "defaults: hidden grantee (rds_helper) is not listed" "$C2" 'all(.[] | select(.check == "Default privileges"); .how_granted | contains("rds_helper") | not)'
echo "-- settings change the result"
rm -rf "$OUT/reports"
sed -E 's|^expected_writers = .*|expected_writers = dev_*,app_*|; s|^hidden_schemas = .*|hidden_schemas = pg_catalog,information_schema,pg_toast,pg_temp_*,pg_toast_temp_*,bulk|; s|^public_execute = .*|public_execute = no|; s|^max_objects_listed = .*|max_objects_listed = 1|; s|^severity_public_schema_create = .*|severity_public_schema_create = LOW|; s|^severity_expected = .*|severity_expected = MEDIUM|' "$T/test.conf" >"$T/alt2.conf"
run f1 --server "$SOCK" --user postgres --db orders --conf "$T/alt2.conf" --sslmode disable
F=$(ls "$OUT"/reports/*.csv | head -n1)
jqok "expected_writers = dev_*: dev_ramesh rows are expected and use severity_expected" "$F" 'all(.[] | select(.check == "Write privileges" and .role == "dev_ramesh"); .expected == "yes" and .severity == "MEDIUM")'
jqok "hidden_schemas hides the bulk schema everywhere" "$F" 'all(.[]; (.object | test("bulk")) | not)'
jqok "public_execute = no leaves function EXECUTE out" "$F" 'all(.[]; .privilege != "EXECUTE")'
jqok "max_objects_listed = 1 cuts the list" "$F" 'any(.[]; .check == "Objects owned by personal logins" and (.object | endswith("+1 more")))'
jqok "severity_public_schema_create = LOW applies" "$F" 'any(.[]; .check == "Grants to PUBLIC" and .privilege == "CREATE" and .severity == "LOW")'
rm -rf "$OUT/reports"
run a3 --server "$SOCK" --user postgres --db nosuchdb --conf "$T/test.conf" --sslmode disable
[[ $(rc a3) == 3 ]] && grep -q 'nosuchdb' "$OUT/a3.err" && ok || bad "unknown database exit 3" "$(cat "$OUT/a3.err")"

# ---------------------------------------------------------------------------- 6. audit login without superuser, TCP + SSL, .pgpass and PGPASSWORD
echo "== read-only audit login over TCP with SSL"
rm -rf "$OUT/reports"
PGPASSFILE=$T/pgpass run b1 --server 127.0.0.1 --user secaudit_ro --db postgres --conf "$T/test.conf"
[[ $(rc b1) == 0 ]] && ok || bad "run b1 (pgpass, sslmode require) exit 0" "$(cat "$OUT/b1.err")"
grep -q 'auth: .pgpass / PGPASSWORD (user secaudit_ro)' "$OUT/b1.err" && ok || bad "console shows pgpass auth"
B=$(ls "$OUT"/reports/*.csv | head -n1)
[[ $B == *pg_audit_127-0-0-1_* ]] && ok || bad "IP address server label in file name" "$B"
jqok "limited login: password presence unknown, roles shown as password (assumed)" "$B" 'any(.[]; .role == "dev_ramesh" and .auth == "password (assumed)")'
jqok "limited login: no-password role listed because pg_authid is not readable" "$B" 'any(.[]; (.check | startswith("Login roles")) and .role == "nopass_cert")'
jqok "limited login: settings visible through pg_read_all_settings" "$B" 'any(.[]; .setting == "ssl" and .status == "OK")'
jqok "limited login: per-database checks work without superuser" "$B" 'any(.[]; .check == "Write privileges" and .database == "postgres")'
rm -rf "$OUT/reports"
PGPASSFILE=$T/pgpass run b1p --server 127.0.0.1 --user plain_ro --db postgres --conf "$T/test.conf"
[[ $(rc b1p) == 0 ]] && ok || bad "run b1p (login without pg_read_all_settings) exit 0" "$(cat "$OUT/b1p.err")"
P=$(ls "$OUT"/reports/*.csv | head -n1)
jqok "no pg_read_all_settings: shared_preload_libraries is N/A (not an error, not a finding)" "$P" 'any(.[]; .setting == "shared_preload_libraries" and .status == "N/A" and .severity == "") and any(.[]; .setting == "ssl" and .status == "OK")'
rm -rf "$OUT/reports"
rm -rf "$OUT/reports"
psql -X -q -h "$SOCK" -p "$PORT" -U postgres -d postgres -c "REVOKE CONNECT ON DATABASE inventory FROM PUBLIC"
PGPASSFILE=$T/pgpass run b6 --server 127.0.0.1 --user secaudit_ro --all-dbs --conf "$T/test.conf"
psql -X -q -h "$SOCK" -p "$PORT" -U postgres -d postgres -c "GRANT CONNECT ON DATABASE inventory TO PUBLIC"
[[ $(rc b6) == 5 ]] && ok || bad "a database that cannot be opened: reports written, exit 5" "rc=$(rc b6) $(cat "$OUT/b6.err")"
B6=$(ls "$OUT"/reports/*.csv | head -n1)
jqok "not audited: the other databases are still audited" "$B6" 'any(.[]; .check == "Write privileges" and .database == "orders") and all(.[]; .database != "inventory")'
grep -q 'inventory' "$OUT/b6.err" && grep -q "NOT AUDITED" "$OUT/b6.err" && ok || bad "console names the database that was not audited" "$(cat "$OUT/b6.err")"
grep -q 'class="warnbox"' "$(ls "$OUT"/reports/*.html | head -n1)" && grep -q 'Not audited' "$(ls "$OUT"/reports/*.html | head -n1)" && ok || bad "HTML warns about the database that was not audited"
rm -rf "$OUT/reports"
PGPASSFILE=/nonexistent PGPASSWORD=auditpw run b2 --server 127.0.0.1 --user secaudit_ro --db postgres --conf "$T/test.conf"
[[ $(rc b2) == 0 ]] && ok || bad "run b2 (PGPASSWORD env) exit 0" "$(cat "$OUT/b2.err")"
rm -rf "$OUT/reports"
PGPASSFILE=/nonexistent PGPASSWORD=wrongpw run b3 --server 127.0.0.1 --user secaudit_ro --db postgres --conf "$T/test.conf"
[[ $(rc b3) == 3 ]] && grep -q 'password authentication failed' "$OUT/b3.err" && ! grep -q wrongpw "$OUT/b3.err" && [[ ! -d "$OUT/reports" ]] && ok || bad "wrong password: exit 3, clear message, no files, password not echoed" "$(cat "$OUT/b3.err")"
PGPASSFILE=/nonexistent run b4 --server 127.0.0.1 --user secaudit_ro --db postgres --conf "$T/test.conf" </dev/null
[[ $(rc b4) == 3 ]] && ok || bad "no password at all: exit 3, never prompts" "$(cat "$OUT/b4.err")"
run b5 --server 127.0.0.1 --port 1 --user secaudit_ro --db postgres --conf "$T/test.conf"
[[ $(rc b5) == 3 && ! -d "$OUT/reports" ]] && ok || bad "unreachable server: exit 3, no files"

# ---------------------------------------------------------------------------- 7. IAM token
echo "== IAM token"
mkdir -p "$T/bin"
cat >"$T/bin/aws" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$T/aws.args"
[[ -n "\${AWS_STUB_FAIL:-}" ]] && { echo "Unable to locate credentials" >&2; exit 255; }
printf 'FAKETOKEN123\n'
STUB
chmod +x "$T/bin/aws"
sed -E "s|^auth = .*|auth = iam|; s|^aws_region =.*|aws_region = eu-west-1|; s|^aws_profile =.*|aws_profile = prod|" "$T/test.conf" >"$T/iam.conf"
rm -rf "$OUT/reports"; : >"$T/aws.args"
PATH="$T/bin:$PATH" run c1 --server 127.0.0.1 --user iam_audit --db postgres --conf "$T/iam.conf"
[[ $(rc c1) == 0 ]] && ok || bad "run c1 (IAM) exit 0" "$(cat "$OUT/c1.err")"
grep -qx "rds generate-db-auth-token --hostname 127.0.0.1 --port $PORT --username iam_audit --region eu-west-1 --profile prod" "$T/aws.args" && ok || bad "aws CLI called with host, port, user, region, profile" "$(cat "$T/aws.args")"
grep -q 'auth: IAM token (user iam_audit, region eu-west-1, profile prod)' "$OUT/c1.err" && ok || bad "console shows IAM auth"
! grep -rq FAKETOKEN123 "$OUT/c1.err" "$OUT/c1.out" "$OUT/reports" && ok || bad "token never printed or saved"
: >"$T/aws.args"; rm -rf "$OUT/reports"
sed -E "s|^aws_region = .*|aws_region =|" "$T/iam.conf" >"$T/iam_noregion.conf"
PATH="$T/bin:$PATH" run c2 --server orders-prd.cluster-xxxx.us-east-1.rds.amazonaws.com --user iam_audit --db postgres --conf "$T/iam_noregion.conf"
grep -q -- '--region us-east-1' "$T/aws.args" && ok || bad "region taken from the Aurora host name" "$(cat "$T/aws.args")"
PATH="$T/bin:$PATH" run c3 --server 127.0.0.1 --user iam_audit --db postgres --conf "$T/iam_noregion.conf"
[[ $(rc c3) == 2 ]] && grep -q 'aws_region' "$OUT/c3.err" && ok || bad "IAM with no region: exit 2 and says set aws_region" "$(cat "$OUT/c3.err")"
AWS_STUB_FAIL=1 PATH="$T/bin:$PATH" run c4 --server 127.0.0.1 --user iam_audit --db postgres --conf "$T/iam.conf"
[[ $(rc c4) == 3 ]] && grep -q 'Unable to locate credentials' "$OUT/c4.err" && ok || bad "aws failure: exit 3 with the AWS message" "$(cat "$OUT/c4.err")"
# no aws CLI on the PATH: a clean error (only checked when the box has no aws in the system folders)
mkdir -p "$T/nobin"; for b in bash env dirname mktemp rm cat head grep date tr basename jq psql cp mkdir; do ln -sf "$(command -v $b)" "$T/nobin/$b"; done
PATH="$T/nobin" run c6 --server 127.0.0.1 --user iam_audit --db postgres --conf "$T/iam.conf"
[[ $(rc c6) == 3 ]] && grep -q 'needs the AWS CLI' "$OUT/c6.err" && ok || bad "no aws CLI: exit 3 with a clear message" "$(cat "$OUT/c6.err")"
run c7 --server 127.0.0.1 --user iam_audit --db postgres --conf "$T/test.conf" --auth iam --sslmode prefer
[[ $(rc c7) == 2 ]] && ok || bad "--auth iam --sslmode prefer refused"

# ---------------------------------------------------------------------------- 8. read-only proof
echo "== read-only"
APPLOG=$(grep -E '^pg_audit\|' "$T/server.log" || true)
[[ -n "$APPLOG" ]] && ok || bad "server log shows pg_audit sessions (log_statement = all)"
! grep -qiE 'statement: *(insert|update|delete|truncate|create|alter|drop|grant|revoke|copy|vacuum|analyze|set role|set session)' <<<"$APPLOG" && ok || bad "pg_audit sent no write or privilege statement" "$(grep -iE 'statement: *(insert|update|delete|create|alter|drop|grant)' <<<"$APPLOG" | head -3)"
grep -q 'BEGIN READ ONLY' <<<"$APPLOG" && ok || bad "audit runs in a READ ONLY transaction"
PGOPTIONS='-c default_transaction_read_only=on' psql -X -q -h "$SOCK" -p "$PORT" -U postgres -d postgres -c 'CREATE TABLE should_fail(i int)' >/dev/null 2>"$T/ro.err"
grep -q 'read-only transaction' "$T/ro.err" && ok || bad "the session settings used by the script really block writes"
psql -X -At -h "$SOCK" -p "$PORT" -U postgres -d postgres -c "SELECT count(*) FROM pg_class WHERE relname LIKE 'secaudit%'" | grep -qx 0 && ok || bad "nothing was created on the server"

# ---------------------------------------------------------------------------- 9. settings that change the result
echo "== expected lists, hidden roles, severities"
sed -E 's|^hidden_roles = .*|hidden_roles = rdsadmin,rdsrepladmin,rds_*,pg_*,dev_*|; s|^severity_superuser = .*|severity_superuser = LOW|; s|^expected_superusers = .*|expected_superusers = *|' "$T/test.conf" >"$T/alt.conf"
rm -rf "$OUT/reports"
run d1 --server "$SOCK" --user postgres --db postgres --conf "$T/alt.conf" --sslmode disable
D=$(ls "$OUT"/reports/*.csv | head -n1)
jqok "hidden_roles from the conf hides dev_*" "$D" 'all(.[]; .role | startswith("dev_") | not)'
jqok "severity_superuser = LOW applies" "$D" 'all(.[] | select(.check | startswith("Superusers")); .severity == "LOW" and .expected == "yes")'
rm -rf "$OUT/reports"
run d2 --server "$SOCK" --user postgres --db postgres --conf "$T/test.conf" --sslmode disable -o "$T/other_out"
[[ $(rc d2) == 0 && -n "$(ls "$T"/other_out/*.html 2>/dev/null)" ]] && grep -q "$T/other_out/pg_audit_" "$OUT/d2.err" && ok || bad "-o overrides output_dir and the folder is created"

# ---------------------------------------------------------------------------- 9b. many servers (--servers-file)
echo "== many servers (--servers-file)"
PORT_B=$((PORT + 1)); DATA_B=$T/dataB; SOCK_B=$T/sockB; mkdir -p "$SOCK_B" "$T/alias"; ln -s "$SOCK" "$T/alias/sock"   # alias/sock: the same server as A under another name (same report label)
"$PG_BINDIR/initdb" -D "$DATA_B" -U postgres --no-locale -E UTF8 --auth-local=trust --auth-host=scram-sha-256 >"$T/initB.log" 2>&1 || { cat "$T/initB.log"; exit 1; }
cat >"$DATA_B/postgresql.auto.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '$SOCK_B'
port = $PORT_B
ssl = off
log_connections = on
log_disconnections = on
dynamic_library_path = '$T:\$libdir'
shared_preload_libraries = 'pgaudit'
pgaudit.log = 'ddl,role,write'
CONF
"$PG_BINDIR/pg_ctl" -D "$DATA_B" -l "$T/serverB.log" -w -t 60 start >/dev/null || { cat "$T/serverB.log"; exit 1; }
PGHOST=$SOCK_B PGPORT=$PORT_B PGUSER=postgres psql -X -q -v ON_ERROR_STOP=1 -d postgres -f "$ROOT/tests/fixture_b.sql" || { echo "fixture B failed" >&2; exit 1; }
trap '"$PG_BINDIR/pg_ctl" -D "$DATA_B" -m immediate stop >/dev/null 2>&1; cleanup' EXIT
MS=(--user postgres --sslmode disable --conf "$T/test.conf")
cat >"$T/servers.txt" <<EOF
# servers for the combined report
$SOCK --all-dbs                      # server A (the main fixture)

   $SOCK_B --port $PORT_B --db billing # server B, one database
$T/alias/sock --port $PORT --db postgres  # server A again under another name: same report label as A
127.0.0.1 --port 1 --db orders       # nothing listens here
EOF
rm -rf "$OUT/reports"
run m1 --servers-file "$T/servers.txt" "${MS[@]}"
[[ $(rc m1) == 6 ]] && ok || bad "unreachable server: exit 6" "rc=$(rc m1) $(tail -5 "$OUT/m1.err")"
MH=$(ls "$OUT"/reports/pg_audit_combined_*.html 2>/dev/null | head -n1); MC=$(ls "$OUT"/reports/pg_audit_combined_*.csv 2>/dev/null | head -n1)
[[ -n "$MH" && -n "$MC" ]] && ok || bad "combined HTML and CSV written even though one server was unreachable"
[[ "$(ls "$OUT"/reports/pg_audit_sock_*.html | wc -l)" == 2 && "$(ls "$OUT"/reports/pg_audit_sock_*.csv | wc -l)" == 2 && "$(ls "$OUT"/reports/pg_audit_sockB_*.html | wc -l)" == 1 ]] && ok || bad "one report pair per audited server, no overwriting (two servers with the same label in the same second)" "$(ls "$OUT/reports")"
grep -q "$MH" "$OUT/m1.err" && grep -q "$MC" "$OUT/m1.err" && ok || bad "console prints the full path of the combined reports"
for f in "$OUT"/reports/pg_audit_sock*; do grep -q "$f" "$OUT/m1.err" || bad "console prints the full path of $f"; done; ok
grep -q 'SERVER NOT AUDITED: 127.0.0.1:1' "$OUT/m1.err" && ok || bad "console flags the unreachable server"
grep -q 'servers: 4 (ok 3, partial 0, not audited 1); findings:' "$OUT/m1.err" && ok || bad "console summary line for all servers"
grep -q "server $SOCK_B:$PORT_B: OK; 1 database(s)" "$OUT/m1.err" && ok || bad "console: summary per server"
head -n1 "$MC" | grep -q '^"check","severity","server","database","role"' && [[ $(head -n1 "$MC" | tr ',' '\n' | wc -l) == 22 ]] && ok || bad "combined CSV has the same 22 columns"
jqok "combined CSV: rows from both servers, in the server column" "$MC" "([.[].server] | unique | map(select(. != \"\")) | length) >= 3 and any(.[]; .server == \"$SOCK\" and .database == \"orders\") and any(.[]; .database == \"billing\")"
jqok "combined CSV: per-database rows of server B are tied to server B" "$MC" "all(.[] | select(.database == \"billing\"); .server == \"$SOCK_B\")"
jqok "combined CSV: unreachable server is a HIGH row with the reason" "$MC" 'any(.[]; .check == "Servers not reached" and .severity == "HIGH" and (.server | contains("127.0.0.1")) and .status == "UNREACHABLE" and (.notes | contains("Connection refused")))'
jqok "combined CSV: Excel-safe like the single reports (role =HYPERLINK is text)" "$MC" 'any(.[]; .role == "'"'"'=HYPERLINK(\"http://x\",\"y\")")'
! grep -qE '(^|,)"=[A-Z]' "$MC" && ok || bad "combined CSV: no cell starts with a bare ="
A_ROWS=0; for f in "$OUT"/reports/pg_audit_sock*.csv; do A_ROWS=$(( A_ROWS + $(csvj "$f" | jq length) )); done
[[ $(csvj "$MC" | jq length) == $((A_ROWS + 1)) ]] && ok || bad "combined rows = rows of the per-server reports + 1 unreachable row" "$A_ROWS vs $(csvj "$MC" | jq length)"
grep -q 'Servers not audited: 127.0.0.1:1' "$MH" && grep -q 'class="warnbox"' "$MH" && ok || bad "combined HTML warns about the unreachable server"
grep -q '>UNREACHABLE<' "$MH" && ok || bad "combined HTML summary table flags UNREACHABLE"
grep -q '<h2>Servers</h2>' "$MH" && grep -q '<select id="f-srv"' "$MH" && grep -q '<select id="f-db"' "$MH" && ok || bad "combined HTML: summary per server and server and database filters"
for f in "$OUT"/reports/pg_audit_sock*.html; do grep -q "href=\"$(basename "$f")\"" "$MH" || bad "combined HTML links to $(basename "$f")"; done; ok
[[ "$(grep -c '<section id=' "$MH")" == 10 ]] && ok || bad "combined HTML: nine check sections plus the servers-not-reached section"
! grep -q '<script>alert' "$MH" && grep -q '&lt;script&gt;alert(1)&lt;/script&gt;' "$MH" && ok || bad "combined HTML escapes server data"
jqok "single reports are unchanged: server A's own CSV has no Servers not reached row" "$(ls "$OUT"/reports/pg_audit_sock_*.csv | head -n1)" 'all(.[]; .check != "Servers not reached")'

echo "-- all servers up: exit 0, severity_unreachable is a setting"
printf '%s\n%s\n' "$SOCK --all-dbs" "$SOCK_B --port $PORT_B" >"$T/servers_ok.txt"
rm -rf "$OUT/reports"
run m2 --servers-file "$T/servers_ok.txt" "${MS[@]}"
[[ $(rc m2) == 0 ]] && ! grep -q 'WARNING' "$OUT/m2.err" && ok || bad "all servers reachable: exit 0, no warning" "rc=$(rc m2)"
MC2=$(ls "$OUT"/reports/pg_audit_combined_*.csv | head -n1)
jqok "a line without --db/--all-dbs uses servers_default_scope (all-dbs): server B audited in full" "$MC2" 'any(.[]; .database == "archive") and any(.[]; .database == "billing")'
jqok "all up: no Servers not reached row" "$MC2" 'all(.[]; .check != "Servers not reached")'
rm -rf "$OUT/reports"
sed -E 's|^servers_default_scope = .*|servers_default_scope = billing|; s|^severity_unreachable = .*|severity_unreachable = MEDIUM|' "$T/test.conf" >"$T/multi.conf"
run m3 --servers-file "$T/servers.txt" --user postgres --sslmode disable --conf "$T/multi.conf"
MC3=$(ls "$OUT"/reports/pg_audit_combined_*.csv | head -n1)
jqok "severity_unreachable = MEDIUM applies" "$MC3" 'any(.[]; .check == "Servers not reached" and .severity == "MEDIUM")'
rm -rf "$OUT/reports"
printf '%s\n%s\n' "$SOCK --all-dbs" "$SOCK_B --port $PORT_B" >"$T/servers_nodb.txt"
run m3b --servers-file "$T/servers_nodb.txt" --user postgres --sslmode disable --conf "$T/multi.conf"
MC3b=$(ls "$OUT"/reports/pg_audit_combined_*.csv | head -n1)
jqok "servers_default_scope = billing: a bare line audits only that database" "$MC3b" 'any(.[]; .database == "billing") and all(.[]; .database != "archive")'
rm -rf "$OUT/reports"
run m3c --servers-file "$T/servers_nodb.txt" --db postgres --user postgres --sslmode disable --conf "$T/multi.conf"
MC3c=$(ls "$OUT"/reports/pg_audit_combined_*.csv | head -n1)
jqok "--db on the command line is the default for lines without one" "$MC3c" 'all(.[]; .database != "archive" and .database != "billing")'

echo "-- servers_file in the settings file; --server is not mixed with it"
rm -rf "$OUT/reports"
sed -E "s|^servers_file =.*|servers_file = $T/servers_ok.txt|" "$T/test.conf" >"$T/multi2.conf"
run m4 --user postgres --sslmode disable --conf "$T/multi2.conf"
[[ $(rc m4) == 0 && -n "$(ls "$OUT"/reports/pg_audit_combined_*.html 2>/dev/null)" ]] && ok || bad "servers_file in the conf is enough" "rc=$(rc m4) $(tail -3 "$OUT/m4.err")"
rm -rf "$OUT/reports"
run m5 --server "$SOCK" --db orders --user postgres --sslmode disable --conf "$T/multi2.conf"
[[ $(rc m5) == 0 && -z "$(ls "$OUT"/reports/pg_audit_combined_* 2>/dev/null)" && -n "$(ls "$OUT"/reports/pg_audit_sock_*.html 2>/dev/null)" ]] && ok || bad "--server ignores servers_file from the conf: a normal single run" "rc=$(rc m5)"
run m6 --server "$SOCK" --servers-file "$T/servers_ok.txt" --db orders "${MS[@]}"
[[ $(rc m6) == 1 ]] && grep -q 'not both' "$OUT/m6.err" && ok || bad "--server with --servers-file refused (exit 1)"
run m6b "${MS[@]}"
[[ $(rc m6b) == 1 ]] && grep -q -- '--servers-file' "$OUT/m6b.err" && ok || bad "nothing to audit: exit 1 mentions --servers-file"
run m7 --check-conf --servers-file "$T/servers_ok.txt" --conf "$T/test.conf"
grep -E "^  servers_file +$T/servers_ok.txt +CLI" "$OUT/m7.out" >/dev/null && ok || bad "--check-conf shows servers_file from the command line"

echo "-- a database that cannot be opened on one server: exit 5, reports written"
psql -X -q -h "$SOCK" -p "$PORT" -U postgres -d postgres -c "REVOKE CONNECT ON DATABASE inventory FROM PUBLIC"
printf '127.0.0.1 --port %s --all-dbs\n' "$PORT" >"$T/servers_tcp.txt"
rm -rf "$OUT/reports"
PGPASSFILE=$T/pgpass run m8 --servers-file "$T/servers_tcp.txt" --user secaudit_ro --conf "$T/test.conf"
psql -X -q -h "$SOCK" -p "$PORT" -U postgres -d postgres -c "GRANT CONNECT ON DATABASE inventory TO PUBLIC"
[[ $(rc m8) == 5 ]] && ok || bad "partial server: exit 5" "rc=$(rc m8) $(tail -4 "$OUT/m8.err")"
grep -q 'Databases not audited: 127.0.0.1: inventory' "$(ls "$OUT"/reports/pg_audit_combined_*.html | head -n1)" && ok || bad "combined HTML lists the database that was not audited"
grep -q 'Partial: 1 database(s) not audited' "$(ls "$OUT"/reports/pg_audit_combined_*.html | head -n1)" && ok || bad "combined HTML summary says Partial"
rm -rf "$OUT/reports"

echo "-- bad servers files stop the run before anything is audited (exit 2)"
sf_bad() {   # sf_bad NAME 'file content' 'message part'
    printf '%b' "$2" >"$T/sf_$1.txt"; rm -rf "$OUT/reports"
    run "sf_$1" --servers-file "$T/sf_$1.txt" "${MS[@]}"
    [[ $(rc "sf_$1") == 2 ]] && grep -q -- "$3" "$OUT/sf_$1.err" && [[ -z "$(ls "$OUT/reports" 2>/dev/null)" ]] && ok || bad "servers file: $1" "rc=$(rc "sf_$1") $(cat "$OUT/sf_$1.err")"
}
sf_bad unknown 'host1 --frobnicate\n' "line 1: unexpected '--frobnicate'"
sf_bad nodbname 'host1 --db\n' "line 1: --db needs a database name"
sf_bad badport 'ok.example.com\nhost2 --port 99999\n' "line 2: --port needs a number"
sf_bad both 'host1 --db x --all-dbs\n' "not both"
sf_bad dup 'host1\nhost1 --all-dbs\n' "line 2: host1 (port [0-9]*) is listed twice"
sf_bad badhost 'ho;st\n' "is not a host name"
sf_bad dash '--evil\n' "is not a host name"
sf_bad empty '# only a comment\n\n' "lists no servers"
run sf_missing --servers-file "$T/nonexistent.txt" "${MS[@]}"
[[ $(rc sf_missing) == 2 ]] && grep -q 'servers file not found' "$OUT/sf_missing.err" && ok || bad "missing servers file: exit 2"
bad_conf badscope 's/^servers_default_scope = .*/servers_default_scope = two words/' "servers_default_scope"
bad_conf badsevun 's/^severity_unreachable = HIGH/severity_unreachable = SEVERE/' "severity_unreachable"
rm -rf "$OUT/reports"

# ---------------------------------------------------------------------------- 9c. e-mail (stub mailers, nothing is really sent)
echo "== e-mail (stub sendmail / mail)"
MAILOUT=$T/mailout; mkdir -p "$MAILOUT" "$T/stub"
cat >"$T/stub/sendmail" <<STUB
#!/bin/sh
f=\$(mktemp "$MAILOUT/m.XXXXXX"); echo "\$*" >"\$f.args"; cat >"\$f"
STUB
cat >"$T/stub/mail" <<STUB
#!/bin/sh
f=\$(mktemp "$MAILOUT/m.XXXXXX"); echo "\$*" >"\$f.args"; cat >"\$f"
STUB
printf '#!/bin/sh\ncat >/dev/null\necho "mailer refused the message" >&2\nexit 1\n' >"$T/stub/failmail"
printf '#!/bin/sh\ncat >/dev/null\nsleep 10\n' >"$T/stub/slowmail"
chmod +x "$T/stub/sendmail" "$T/stub/mail" "$T/stub/failmail" "$T/stub/slowmail"
sed -E "s|^mail_command =.*|mail_command = $T/stub/sendmail|; s|^alert_emails =.*|alert_emails = dba-team@example.com,oncall@example.com|; s|^alert_from =.*|alert_from = pg-audit@example.com|" "$T/test.conf" >"$T/mail.conf"
mails() { find "$MAILOUT" -maxdepth 1 -name 'm.*' ! -name '*.args' | sort; }
lastmail() { mails | tail -n1; }
mailj() { python3 "$ROOT/tests/decode_mail.py" "$1"; }
clear_mail() { rm -f "$MAILOUT"/m.*; rm -rf "$OUT/reports"; }
ME=(--user postgres --sslmode disable)

clear_mail
run e1 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail.conf"
[[ $(rc e1) == 0 && -z "$(mails)" ]] && ok || bad "email = no and no --email: no mail" "rc=$(rc e1)"
clear_mail
PGPASSWORD=sekret-pw-123 run e2 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail.conf" --email
[[ $(rc e2) == 0 && $(mails | wc -l) == 1 ]] && ok || bad "--email: exit 0 and exactly one mail" "rc=$(rc e2) $(tail -3 "$OUT/e2.err")"
EM=$(lastmail); EC=$(ls "$OUT"/reports/*.csv | head -n1); EH=$(ls "$OUT"/reports/*.html | head -n1)
[[ "$(cat "$EM.args")" == "-t -oi" ]] && ok || bad "sendmail is called as -t -oi (recipients from the headers)" "$(cat "$EM.args")"
HI=$(csvj "$EC" | jq '[.[] | select(.severity == "HIGH")] | length'); ME_=$(csvj "$EC" | jq '[.[] | select(.severity == "MEDIUM")] | length'); LO=$(csvj "$EC" | jq '[.[] | select(.severity == "LOW")] | length')
mailj "$EM" | jq -e --arg s "[pg_audit] sock: HIGH $HI, MEDIUM $ME_, LOW $LO" '.subject == $s and .from == "pg-audit@example.com" and .to == "dba-team@example.com, oncall@example.com"' >/dev/null && ok || bad "subject carries the severity counts; From and To headers" "$(mailj "$EM" | jq -c '[.subject,.from,.to]') vs HIGH $HI MEDIUM $ME_ LOW $LO"
mailj "$EM" | jq -e '.type == "multipart/mixed" and ([.parts[] | select(.multipart | not) | .type] | sort == ["text/csv", "text/html", "text/plain"])' >/dev/null && ok || bad "multipart: text and HTML body plus the CSV (HTML report not attached by default)" "$(mailj "$EM" | jq -c '[.parts[]|[.type,.filename]]')"
mailj "$EM" | jq -e --arg h "$(sha256sum "$EC" | cut -d' ' -f1)" --arg n "pg_audit_sock_$(date -u +%Y-%m-%d).csv" 'any(.parts[]; .filename == $n and .sha256 == $h and .disposition == "attachment")' >/dev/null && ok || bad "the CSV attachment is the written CSV, named <prefix>_<server>_<date>.csv"
mailj "$EM" | jq -e '(.parts[] | select(.type == "text/html" and .filename == null) | .text) as $b | ($b | contains("style=")) and ($b | test("<style|<script|var\\(--") | not) and ($b | contains("dev_ramesh")) and ($b | contains("&lt;script&gt;alert(1)&lt;/script&gt;")) and ($b | contains("<script>") | not)' >/dev/null && ok || bad "HTML body: inline styles only, no <style> or script, all findings, data escaped"
mailj "$EM" | jq -e '(.parts[] | select(.type == "text/plain") | .text) | contains("HIGH findings (") and contains("dev_ramesh") and contains("Findings by check:")' >/dev/null && ok || bad "text body: counts per check and the HIGH findings"
! grep -q 'sekret-pw-123' "$EM" "$OUT/e2.err" "$OUT/e2.out" && ok || bad "a password from the environment never appears in the mail or the console"
grep -q 'e-mail sent to dba-team@example.com oncall@example.com via sendmail (1 attachment(s))' "$OUT/e2.err" && ok || bad "console: who it was sent to, how, attachments (no body, no secrets)"
mailj "$EM" | jq -e '(.headers | map(ascii_downcase) | index("bcc")) == null' >/dev/null && ok || bad "no Bcc or other injected header"

echo "-- attachments and switches"
clear_mail
run e3 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail.conf" --email --attach-html yes
EM=$(lastmail); EH=$(ls "$OUT"/reports/*.html | head -n1)
mailj "$EM" | jq -e --arg h "$(sha256sum "$EH" | cut -d' ' -f1)" 'any(.parts[]; .type == "text/html" and (.filename // "" | endswith(".html")) and .sha256 == $h)' >/dev/null && ok || bad "--attach-html yes: the full HTML report is attached too"
clear_mail
run e4 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail.conf" --email --attach-csv no
mailj "$(lastmail)" | jq -e '.type == "multipart/alternative" and all(.parts[]; .filename == null)' >/dev/null && ok || bad "--attach-csv no and attach_html = no: no attachments, text + HTML only"
clear_mail
sed -E 's|^email = no|email = yes|' "$T/mail.conf" >"$T/mail_on.conf"
run e5 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail_on.conf"
[[ $(mails | wc -l) == 1 ]] && ok || bad "email = yes in the settings file sends without --email"
clear_mail
run e6 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail_on.conf" --no-email
[[ $(rc e6) == 0 && -z "$(mails)" ]] && ok || bad "--no-email wins over email = yes"
clear_mail
run e6b --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail_on.conf" --no-email --email
[[ -z "$(mails)" ]] && ok || bad "--no-email wins even when --email is also given"
clear_mail
run e7 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail.conf" --alert-email ops@example.com --alert-email second@example.com
mailj "$(lastmail)" | jq -e '.to == "ops@example.com, second@example.com"' >/dev/null && ok || bad "--alert-email (repeatable) replaces alert_emails and turns e-mail on" "$(mailj "$(lastmail)" | jq -c .to)"
run e7b --check-conf --conf "$T/mail.conf" --email --alert-on high-only
grep -E '^  email +yes +CLI' "$OUT/e7b.out" >/dev/null && grep -E '^  alert_on +high-only +CLI' "$OUT/e7b.out" >/dev/null && ok || bad "--check-conf shows email and alert_on from the command line"

echo "-- alert_on = high-only"
clear_mail
run e8 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail.conf" --email --alert-on high-only
[[ $(mails | wc -l) == 1 ]] && ok || bad "high-only with HIGH findings: sent"
sed -E 's/^(severity_[a-z_]+) = HIGH/\1 = LOW/' "$T/mail.conf" >"$T/nohigh.conf"
clear_mail
run e9 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/nohigh.conf" --email --alert-on high-only
[[ $(rc e9) == 0 && -z "$(mails)" ]] && grep -q 'e-mail not sent: alert_on = high-only and there are no HIGH findings' "$OUT/e9.err" && ok || bad "high-only without HIGH findings: not sent, says why" "$(tail -3 "$OUT/e9.err")"
[[ -n "$(ls "$OUT"/reports/*.csv 2>/dev/null)" ]] && ok || bad "reports are still written when no e-mail is sent"
clear_mail
run e10 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/nohigh.conf" --email
[[ $(mails | wc -l) == 1 ]] && ok || bad "alert_on = always sends even without HIGH findings"
sed -E 's|^expected_superusers = .*|expected_superusers = *|; s|^severity_superuser = .*|severity_superuser = HIGH|' "$T/nohigh.conf" >"$T/onlyexp.conf"
clear_mail
run e11 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/onlyexp.conf" --email --alert-on high-only
[[ $(mails | wc -l) == 1 ]] && ok || bad "high-only counts HIGH findings that are tagged Expected"
clear_mail
sed -E 's|^alert_ignore_expected = no|alert_ignore_expected = yes|' "$T/onlyexp.conf" >"$T/ignexp.conf"
run e12 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/ignexp.conf" --email --alert-on high-only
[[ -z "$(mails)" ]] && ok || bad "alert_ignore_expected = yes: only-Expected HIGH findings do not trigger"

echo "-- text-only mailer, failures"
clear_mail
sed -E "s|^mail_command =.*|mail_command = $T/stub/mail|" "$T/mail.conf" >"$T/mail_mailx.conf"
run e13 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail_mailx.conf" --email
EM=$(lastmail)
grep -q "^-r pg-audit@example.com -s \[pg_audit\] sock: HIGH [0-9]*, MEDIUM [0-9]*, LOW [0-9]* -- dba-team@example.com oncall@example.com$" "$EM.args" && head -n1 "$EM" | grep -q 'PostgreSQL security and permissions audit' && ok || bad "mail / mailx: text summary only, subject, recipients" "$(cat "$EM.args")"
grep -q 'sends the text summary only' "$OUT/e13.err" && ok || bad "console says mail sends text only"
clear_mail
sed -E "s|^mail_command =.*|mail_command = $T/stub/failmail|" "$T/mail.conf" >"$T/mail_fail.conf"
run e14 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail_fail.conf" --email
[[ $(rc e14) == 7 ]] && grep -q 'could not be sent' "$OUT/e14.err" && [[ -n "$(ls "$OUT"/reports/*.csv)" ]] && ok || bad "mailer failure: reports written, warning, exit 7" "rc=$(rc e14) $(tail -2 "$OUT/e14.err")"
clear_mail
sed -E "s|^mail_command =.*|mail_command = $T/stub/slowmail|; s|^mail_timeout = .*|mail_timeout = 1|" "$T/mail.conf" >"$T/mail_slow.conf"
run e15 --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mail_slow.conf" --email
[[ $(rc e15) == 7 ]] && ok || bad "mail_timeout stops a stuck mailer: exit 7" "rc=$(rc e15)"

echo "-- bad e-mail settings (exit 2 / 1, nothing audited)"
mail_bad() {   # mail_bad NAME EXIT 'sed expression' 'text' [extra args]
    local n=$1 code=$2 sx=$3 txt=$4; shift 4
    sed -E "$sx" "$T/mail.conf" >"$T/mb_$n.conf"; clear_mail
    run "mb_$n" --server "$SOCK" --db orders "${ME[@]}" --conf "$T/mb_$n.conf" "$@"
    [[ $(rc "mb_$n") == "$code" ]] && grep -q -- "$txt" "$OUT/mb_$n.err" && [[ -z "$(ls "$OUT/reports" 2>/dev/null)" ]] && ok || bad "e-mail setting: $n" "rc=$(rc "mb_$n") $(cat "$OUT/mb_$n.err")"
}
mail_bad norcpt 2 's|^alert_emails =.*|alert_emails =|' "alert_emails is empty" --email
mail_bad badrcpt 2 's|^alert_emails =.*|alert_emails = not an address|' "is not an e-mail address"
mail_bad badfrom 2 's|^alert_from =.*|alert_from = a@x.com,b@y.com|' "alert_from"
mail_bad badon 2 's|^alert_on = .*|alert_on = sometimes|' "alert_on"
mail_bad badprefix 2 's|^attach_prefix = .*|attach_prefix = a/b|' "attach_prefix"
mail_bad badsubj 2 's|^email_subject_prefix = .*|email_subject_prefix = caf\xc3\xa9|' "email_subject_prefix"
mail_bad badtmo 2 's|^mail_timeout = .*|mail_timeout = 0|' "mail_timeout"
mail_bad nomailer 2 "s|^mail_command =.*|mail_command = $T/stub/nothing-here|" "no mail command was found" --email
mail_bad badcli 1 's|^email = no|email = no|' "--alert-email" --alert-email 'x y@example.com'
mail_bad inject 1 's|^email = no|email = no|' "--alert-email" --alert-email $'a@example.com\nBcc: evil@example.com'
clear_mail

echo "-- many servers: one mail for the whole run"
clear_mail
run e16 --servers-file "$T/servers.txt" "${ME[@]}" --conf "$T/mail.conf" --email --attach-html yes
[[ $(rc e16) == 6 && $(mails | wc -l) == 1 ]] && ok || bad "--servers-file --email: one mail, exit 6 stays" "rc=$(rc e16) mails=$(mails | wc -l) $(tail -3 "$OUT/e16.err")"
EM=$(lastmail); MC=$(ls "$OUT"/reports/pg_audit_combined_*.csv | head -n1); MH=$(ls "$OUT"/reports/pg_audit_combined_*.html | head -n1)
mailj "$EM" | jq -e '.subject | startswith("[pg_audit] 4 server(s): HIGH ") and endswith("; 1 server(s) not audited")' >/dev/null && ok || bad "multi subject: servers, counts, servers not audited" "$(mailj "$EM" | jq -c .subject)"
mailj "$EM" | jq -e --arg c "$(sha256sum "$MC" | cut -d' ' -f1)" --arg h "$(sha256sum "$MH" | cut -d' ' -f1)" --arg d "$(date -u +%Y-%m-%d)" \
    'any(.parts[]; .filename == "pg_audit_combined_\($d).csv" and .sha256 == $c) and any(.parts[]; .filename == "pg_audit_combined_\($d).html" and .sha256 == $h)' >/dev/null && ok || bad "multi: the combined CSV and HTML are attached"
mailj "$EM" | jq -e '(.parts[] | select(.type == "text/html" and .filename == null) | .text) as $b | ($b | contains("Server not audited: 127.0.0.1:1")) and ($b | contains(">Servers<")) and ($b | contains("UNREACHABLE")) and ($b | test("<script|<style") | not)' >/dev/null && ok || bad "multi HTML body: server summary and the unreachable server, inline styles"
mailj "$EM" | jq -e '(.parts[] | select(.type == "text/plain") | .text) | contains("UNREACHABLE") and contains("servers: 4 (ok 3, partial 0, not audited 1)")' >/dev/null && ok || bad "multi text body: summary per server"
clear_mail
run e17 --servers-file "$T/servers_ok.txt" "${ME[@]}" --conf "$T/mail.conf" --email
[[ $(rc e17) == 0 && $(mails | wc -l) == 1 ]] && ok || bad "multi, all servers up: one mail, exit 0"
clear_mail
run e18 --servers-file "$T/servers_ok.txt" "${ME[@]}" --conf "$T/mail.conf" --email --no-email
[[ -z "$(mails)" ]] && ok || bad "multi: --no-email"
clear_mail
run e19 --servers-file "$T/servers.txt" "${ME[@]}" --conf "$T/nohigh.conf" --email --alert-on high-only
[[ $(rc e19) == 6 && -z "$(mails)" ]] && ok || bad "multi high-only, severity_unreachable = LOW and nothing HIGH: no mail (exit 6 stays)" "rc=$(rc e19) mails=$(mails | wc -l)"
clear_mail
sed -E 's|^severity_unreachable = .*|severity_unreachable = HIGH|' "$T/nohigh.conf" >"$T/nohigh_unr.conf"
run e20 --servers-file "$T/servers.txt" "${ME[@]}" --conf "$T/nohigh_unr.conf" --email --alert-on high-only
[[ $(rc e20) == 6 && $(mails | wc -l) == 1 ]] && ok || bad "multi high-only: an unreachable server is a HIGH finding and triggers the mail" "rc=$(rc e20) mails=$(mails | wc -l)"
clear_mail
run e21 --servers-file "$T/servers_ok.txt" "${ME[@]}" --conf "$T/mail_fail.conf" --email
[[ $(rc e21) == 7 ]] && ok || bad "multi: mailer failure after a clean run: exit 7" "rc=$(rc e21)"
clear_mail
rm -rf "$OUT/reports"

# ---------------------------------------------------------------------------- 10. settings the live server can change: pgaudit, logging, SSL
echo "== pgaudit loaded, logging on, SSL off (server restarts)"
settings_case() {   # settings_case NAME  (server variables set by the caller): run and leave the CSV in $SC
    rm -rf "$OUT/reports"; write_server_conf; start_server || { cat "$T/server.log" >&2; exit 1; }
    run "$1" --server "$SOCK" --user postgres --db postgres --conf "$T/test.conf" --sslmode disable
    [[ $(rc "$1") == 0 ]] || bad "run $1 exit 0" "$(cat "$OUT/$1.err")"
    SC=$(ls "$OUT"/reports/*.csv | head -n1)
}
S_PRELOAD=pgaudit S_PGAUDIT=ddl S_LOGCONN=on S_LOGDISC=on settings_case e1
jqok "pgaudit loaded: shared_preload_libraries OK" "$SC" 'any(.[]; .setting == "shared_preload_libraries" and .status == "OK" and (.current_value | contains("pgaudit")))'
jqok "pgaudit.log = ddl: FAIL, note lists role and write" "$SC" 'any(.[]; .setting == "pgaudit.log" and .status == "FAIL" and .severity == "MEDIUM" and (.notes | contains("role, write")))'
jqok "log_connections / log_disconnections on: OK" "$SC" 'all(.[] | select(.setting | IN("log_connections", "log_disconnections")); .status == "OK")'
S_PRELOAD=pgaudit S_PGAUDIT='ddl, role, write, read' settings_case e2
jqok "pgaudit.log with all expected classes (and more): OK" "$SC" 'any(.[]; .setting == "pgaudit.log" and .status == "OK")'
S_PRELOAD=pgaudit S_PGAUDIT=all settings_case e3
jqok "pgaudit.log = all: OK" "$SC" 'any(.[]; .setting == "pgaudit.log" and .status == "OK")'
S_PRELOAD=pgaudit S_PGAUDIT=none settings_case e3b
jqok "pgaudit.log = none: FAIL" "$SC" 'any(.[]; .setting == "pgaudit.log" and .status == "FAIL")'
S_SSL=off S_FORCE=0 settings_case e4
jqok "ssl off: HIGH finding" "$SC" 'any(.[]; .setting == "ssl" and .status == "FAIL" and .severity == "HIGH")'
jqok "rds.force_ssl = 0: HIGH finding" "$SC" 'any(.[]; .setting == "rds.force_ssl" and .status == "FAIL" and .severity == "HIGH")'
S_SSL=off S_FORCE=0 S_PRELOAD=pgaudit S_PGAUDIT='ddl,role,write' S_LOGCONN=on S_LOGDISC=on settings_case e5
jqok "all settings good except ssl: only the two SSL findings in Key settings" "$SC" '[.[] | select(.check == "Key settings" and .status == "FAIL")] | length == 2'

echo
printf 'passed %d, failed %d\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
