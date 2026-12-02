#!/usr/bin/env bash
# pg_audit.sh - read-only security and permissions audit for PostgreSQL and Aurora PostgreSQL.
#
#   ./pg_audit.sh --server HOST --db NAME        audit one database (server-level checks run once)
#   ./pg_audit.sh --server HOST --all-dbs        audit every database on the server (skips rdsadmin, template0, template1)
#
# SERVER-LEVEL checks (once): superusers and rds_superuser members, CREATEROLE / CREATEDB roles, login roles with no
# password expiry, and key settings (ssl, connection logging, pgaudit).
# PER-DATABASE checks (each database): write privileges, DDL (CREATE on schemas, ownership), objects owned by personal
# logins, grants to PUBLIC, and default privileges.
# Output: one HTML report and one Excel-safe CSV, with the full path of each file printed at the end.
#
# Read-only: the session is a READ ONLY transaction and only catalog views are read. Nothing is installed on the server.
# Every setting lives in pg_audit.conf (next to this script, or --conf FILE). There are no built-in values.
# Needs: bash 4.4+, psql, jq 1.6+; the AWS CLI only with auth = iam.
#
# Exit codes: 0 ok, 1 usage error, 2 settings file problem, 3 cannot connect or query, 4 cannot write output,
#             5 reports written, but some databases could not be audited (--all-dbs).
set -uo pipefail

SCRIPT_VERSION="0.1.0"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
LIBDIR="$SCRIPT_DIR/lib"
umask 077

# ---------------------------------------------------------------------------- messages
log_info() { printf '%s [INFO] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&2; }
die() { local code=$1; shift; printf 'pg_audit.sh: %s\n' "$*" >&2; exit "$code"; }

usage() {
    cat <<USAGE
pg_audit.sh $SCRIPT_VERSION - read-only security and permissions audit for PostgreSQL / Aurora PostgreSQL

Usage:
  pg_audit.sh --server HOST --db NAME [options]
  pg_audit.sh --server HOST --all-dbs [options]

What to audit (one of --db / --all-dbs is required):
  -s, --server HOST        Server host name (cluster endpoint), or a socket folder starting with /
  -d, --db NAME            Audit this one database
  -a, --all-dbs            Audit every database on the server except skip_databases

Settings (each overrides the value in pg_audit.conf for this run):
  -c, --conf FILE          Settings file                       [default: pg_audit.conf next to the script]
      --port N             Server port
  -u, --user NAME          Login role used for the audit
      --sslmode MODE       disable, allow, prefer, require, verify-ca or verify-full
      --auth pgpass|iam    Password from .pgpass / PGPASSWORD, or an IAM token (aws rds generate-db-auth-token)
      --aws-profile NAME   AWS CLI profile for the IAM token
      --aws-region NAME    Region for the IAM token
  -o, --output-dir DIR     Folder for the HTML and CSV reports

Other:
      --check-conf         Validate the settings and show the values in effect, then stop (no connection)
  -V, --version            Show the version
  -h, --help               Show this help

The password is never given on the command line: put it in ~/.pgpass (chmod 600), export PGPASSWORD, or use auth = iam.
USAGE
}

# ---------------------------------------------------------------------------- settings
# Every key must be in the conf file. ALLOWED lists them in the order they are shown by --check-conf.
ALLOWED=(port user maintenance_db sslmode connect_timeout statement_timeout auth aws_profile aws_region skip_databases
    hidden_schemas hidden_roles personal_logins expected_superusers expected_createrole expected_writers expected_readers expected_no_expiry
    severity_superuser severity_createrole severity_no_expiry severity_no_expiry_iam severity_ssl severity_logging severity_pgaudit
    severity_write severity_ddl severity_personal_owner severity_public_schema_create severity_public_write severity_public_object
    severity_public_execute severity_default_public severity_default_role severity_default_read severity_expected
    expected_ssl expected_rds_force_ssl expected_log_connections expected_log_disconnections pgaudit_library expected_pgaudit_log
    max_objects_listed public_execute output_dir display_tz)
# These may be empty; every other key needs a value.
MAY_BE_EMPTY=(aws_profile aws_region expected_no_expiry display_tz personal_logins hidden_schemas expected_writers expected_readers)
declare -A CONF=()
declare -A CLI_SET=()

in_list() { local x=$1; shift; local i; for i in "$@"; do [[ "$i" == "$x" ]] && return 0; done; return 1; }
trim() { local s=$1; s="${s#"${s%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"; printf '%s' "$s"; }

# load_conf FILE: read key = value lines as text (never sourced). Unknown, duplicate or malformed lines stop the run.
load_conf() {
    local f=$1 line n=0 key val
    [[ -r "$f" ]] || die 2 "settings file not found or not readable: $f (use --conf FILE)"
    local -A seen=()
    while IFS= read -r line || [[ -n "$line" ]]; do
        n=$((n + 1))
        line=${line%$'\r'}
        [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
        if [[ "$line" =~ ^[[:space:]]*([a-z_]+)[[:space:]]*=(.*)$ ]]; then
            key=${BASH_REMATCH[1]}; val=${BASH_REMATCH[2]}
        else
            die 2 "$f line $n: expected 'key = value', found: $line"
        fi
        val=$(trim "$val")
        [[ "$val" == \#* ]] && val=""
        val=${val%%[[:space:]]\#*}
        val=$(trim "$val")
        in_list "$key" "${ALLOWED[@]}" || die 2 "$f line $n: unknown setting '$key'"
        [[ -z "${seen[$key]:-}" ]] || die 2 "$f line $n: '$key' appears twice"
        seen[$key]=1
        CONF[$key]=$val
    done <"$f"
    for key in "${ALLOWED[@]}"; do
        [[ -n "${seen[$key]:-}" ]] || die 2 "$f: missing setting '$key' (every setting must be in the file)"
    done
}

# apply_cli: command-line values replace conf values for this run.
apply_cli() { local k; for k in "${!CLI_SET[@]}"; do CONF[$k]=${CLI_SET[$k]}; done; }

need_int() {   # need_int KEY MIN MAX
    local v=${CONF[$1]}
    [[ "$v" =~ ^[0-9]+$ ]] && (( v >= $2 && v <= $3 )) || die 2 "setting $1 = '$v': must be a whole number from $2 to $3"
}
need_one_of() { local key=$1; shift; in_list "${CONF[$key]}" "$@" || die 2 "setting $key = '${CONF[$key]}': allowed values are $*"; }

validate_conf() {
    local k
    for k in "${ALLOWED[@]}"; do
        [[ -n "${CONF[$k]}" ]] || in_list "$k" "${MAY_BE_EMPTY[@]}" || die 2 "setting $k must not be empty"
    done
    need_int port 1 65535; need_int connect_timeout 1 86400; need_int statement_timeout 1 86400
    need_one_of sslmode disable allow prefer require verify-ca verify-full
    need_one_of auth pgpass iam
    need_int max_objects_listed 1 100
    need_one_of public_execute yes no
    for k in "${ALLOWED[@]}"; do
        [[ "$k" == severity_* ]] || continue
        need_one_of "$k" HIGH MEDIUM LOW
    done
    need_one_of expected_ssl on off
    need_one_of expected_rds_force_ssl 1 0
    need_one_of expected_log_connections on off
    need_one_of expected_log_disconnections on off
    local c
    while IFS= read -r c; do
        in_list "$c" read write function role ddl misc misc_set || die 2 "setting expected_pgaudit_log: '$c' is not a pgaudit class (read, write, function, role, ddl, misc, misc_set)"
    done < <(list_words "${CONF[expected_pgaudit_log]}")
    [[ -z "${CONF[display_tz]}" || ! -d /usr/share/zoneinfo || -e "/usr/share/zoneinfo/${CONF[display_tz]}" ]] \
        || die 2 "setting display_tz = '${CONF[display_tz]}': not a time zone name (example: Asia/Kolkata)"
    if [[ "${CONF[auth]}" == iam ]]; then
        in_list "${CONF[sslmode]}" require verify-ca verify-full || die 2 "auth = iam needs sslmode = require, verify-ca or verify-full (found ${CONF[sslmode]})"
    fi
}

# list_words "a, b,c": one trimmed item per line. Read with read -a so * and ? stay literal (no file name expansion).
list_words() { local -a items=(); local x; IFS=, read -r -a items <<<"$1"; for x in "${items[@]}"; do x=$(trim "$x"); [[ -n "$x" ]] && printf '%s\n' "$x"; done; return 0; }
list_json() { list_words "$1" | jq -R . | jq -sc .; }

# severity_json: the per-database severity settings as a JSON object (severity_write -> write ...).
severity_json() {
    local k
    for k in write ddl personal_owner public_schema_create public_write public_object public_execute default_public default_role default_read expected; do
        printf '%s\n%s\n' "$k" "${CONF[severity_$k]}"
    done | jq -Rn '[inputs] | [range(0; length; 2) as $i | {(.[$i]): .[$i + 1]}] | add'
}

# ---------------------------------------------------------------------------- arguments
SERVER=""; DB=""; ALL_DBS=0; CONF_FILE=""; CHECK_CONF=0
parse_args() {
    while (( $# )); do
        case $1 in
            -s|--server)       [[ $# -ge 2 ]] || die 1 "$1 needs a value"; SERVER=$2; shift 2 ;;
            -d|--db)           [[ $# -ge 2 ]] || die 1 "$1 needs a value"; DB=$2; shift 2 ;;
            -a|--all-dbs)      ALL_DBS=1; shift ;;
            -c|--conf)         [[ $# -ge 2 ]] || die 1 "$1 needs a value"; CONF_FILE=$2; shift 2 ;;
            --port)            [[ $# -ge 2 ]] || die 1 "$1 needs a value"; CLI_SET[port]=$2; shift 2 ;;
            -u|--user)         [[ $# -ge 2 ]] || die 1 "$1 needs a value"; CLI_SET[user]=$2; shift 2 ;;
            --sslmode)         [[ $# -ge 2 ]] || die 1 "$1 needs a value"; CLI_SET[sslmode]=$2; shift 2 ;;
            --auth)            [[ $# -ge 2 ]] || die 1 "$1 needs a value"; CLI_SET[auth]=$2; shift 2 ;;
            --aws-profile)     [[ $# -ge 2 ]] || die 1 "$1 needs a value"; CLI_SET[aws_profile]=$2; shift 2 ;;
            --aws-region)      [[ $# -ge 2 ]] || die 1 "$1 needs a value"; CLI_SET[aws_region]=$2; shift 2 ;;
            -o|--output-dir)   [[ $# -ge 2 ]] || die 1 "$1 needs a value"; CLI_SET[output_dir]=$2; shift 2 ;;
            --check-conf)      CHECK_CONF=1; shift ;;
            -V|--version)      echo "pg_audit.sh $SCRIPT_VERSION"; exit 0 ;;
            -h|--help)         usage; exit 0 ;;
            --password|--pass|--pwd|-W) die 1 "the password is never given on the command line: use ~/.pgpass, PGPASSWORD, or auth = iam" ;;
            *)                 die 1 "unknown option: $1 (see --help)" ;;
        esac
    done
    if (( ! CHECK_CONF )); then
        [[ -n "$SERVER" ]] || die 1 "--server is required (see --help)"
        (( ALL_DBS )) && [[ -n "$DB" ]] && die 1 "use --db NAME or --all-dbs, not both"
        (( ALL_DBS )) || [[ -n "$DB" ]] || die 1 "give --db NAME or --all-dbs (see --help)"
    fi
}

show_conf() {   # the values in effect, with where each came from
    local k src
    echo "Settings file: $CONF_FILE"
    echo "Settings in effect (name, value, source: conf = the settings file, CLI = command line):"
    for k in "${ALLOWED[@]}"; do
        src=conf; [[ -n "${CLI_SET[$k]+x}" ]] && src=CLI
        printf '  %-28s %-34s %s\n' "$k" "${CONF[$k]:-(empty)}" "$src"
    done
}

# ---------------------------------------------------------------------------- connection
TMP=""
cleanup() { [[ -n "$TMP" && -d "$TMP" ]] && rm -rf -- "$TMP"; }
trap cleanup EXIT

# iam_region: the region for the token: aws_region, else the Aurora host name, else AWS_REGION / AWS_DEFAULT_REGION.
iam_region() {
    local region=${CONF[aws_region]}
    if [[ -z "$region" && "$SERVER" =~ \.([a-z]{2}(-[a-z]+)+-[0-9])\.rds\.amazonaws\.com(\.cn)?$ ]]; then region=${BASH_REMATCH[1]}; fi
    region=${region:-${AWS_REGION:-${AWS_DEFAULT_REGION:-}}}
    [[ -n "$region" ]] || die 2 "auth = iam: cannot work out the region from the server name; set aws_region in the settings file"
    printf '%s' "$region"
}

# iam_token REGION: print a short-lived password for the audit login. The token is only ever passed to psql through PGPASSWORD.
iam_token() {
    command -v aws >/dev/null 2>&1 || die 3 "auth = iam needs the AWS CLI (aws) on the PATH"
    local region=$1
    local args=(rds generate-db-auth-token --hostname "$SERVER" --port "${CONF[port]}" --username "${CONF[user]}" --region "$region")
    [[ -n "${CONF[aws_profile]}" ]] && args+=(--profile "${CONF[aws_profile]}")
    local tok
    tok=$(aws "${args[@]}" 2>"$TMP/aws.err") || die 3 "could not get an IAM token: $(head -n1 "$TMP/aws.err")"
    [[ -n "$tok" ]] || die 3 "the AWS CLI returned an empty IAM token"
    printf '%s' "$tok"
}

# like_array GLOBS: "rds_*,pg_*" -> a PostgreSQL text[] literal of LIKE patterns, for psql -v (passed as data, never pasted into SQL).
like_array() {
    list_words "$1" | jq -R '
        gsub("\\\\"; "\\\\") | gsub("%"; "\\%") | gsub("_"; "\\_") | gsub("\\*"; "%") | gsub("\\?"; "_")   # glob -> LIKE
        | gsub("\\\\"; "\\\\") | gsub("\""; "\\\"")                                                  # -> array element
        | "\"" + . + "\""' | jq -rs '"{" + join(",") + "}"'
}

# run_sql DB SQLFILE OUTFILE [psql args]: run an audit SQL file in DB, JSON line to OUTFILE. Returns 0, or 1 with $SQL_ERR set.
# Connection details travel in PG* variables, never on the command line.
run_sql() {
    local db=$1 sqlfile=$2 out=$3 rc; shift 3
    local -a env=(PGHOST="$SERVER" PGPORT="${CONF[port]}" PGUSER="${CONF[user]}" PGDATABASE="$db" PGSSLMODE="${CONF[sslmode]}"
        PGCONNECT_TIMEOUT="${CONF[connect_timeout]}" PGAPPNAME=pg_audit
        PGOPTIONS="-c default_transaction_read_only=on -c statement_timeout=$(( ${CONF[statement_timeout]} * 1000 ))")
    [[ "${CONF[auth]}" == iam ]] && env+=(PGPASSWORD="$IAM_TOKEN")
    env "${env[@]}" psql -X -q -At -w -v ON_ERROR_STOP=1 "$@" -f "$sqlfile" >"$out" 2>"$TMP/psql.err"
    rc=$?
    if (( rc != 0 )); then
        SQL_ERR=$(grep -m1 -E '^(psql: error|ERROR|FATAL)' "$TMP/psql.err" || head -n1 "$TMP/psql.err")
        SQL_ERR=${SQL_ERR:-psql failed (exit $rc)}
        return 1
    fi
    jq -e 'type == "object"' "$out" >/dev/null 2>&1 || { SQL_ERR="unexpected answer from the server (not the audit JSON)"; return 1; }
}

# run_audit_sql DB: the server-level facts (lib/server_checks.sql) into $TMP/facts.json.
run_audit_sql() {
    run_sql "$1" "$LIBDIR/server_checks.sql" "$TMP/facts.json" || die 3 "cannot audit $SERVER (database $1) as ${CONF[user]}: $SQL_ERR"
    jq -e 'has("roles")' "$TMP/facts.json" >/dev/null 2>&1 || die 3 "unexpected answer from the server (not the audit JSON)"
}

# run_db_sql DB: the per-database facts (lib/db_checks.sql), appended as one line to $TMP/dbfacts.ndjson.
run_db_sql() {
    run_sql "$1" "$LIBDIR/db_checks.sql" "$TMP/db_one.json" \
        -v "hidden_roles=$HIDDEN_ROLES_ARR" -v "hidden_schemas=$HIDDEN_SCHEMAS_ARR" \
        -v "max_objects=${CONF[max_objects_listed]}" -v "public_execute=${CONF[public_execute]}" || return 1
    jq -c . "$TMP/db_one.json" >>"$TMP/dbfacts.ndjson"
}

# ---------------------------------------------------------------------------- main
main() {
    parse_args "$@"
    [[ -n "$CONF_FILE" ]] || CONF_FILE="$SCRIPT_DIR/pg_audit.conf"
    load_conf "$CONF_FILE"
    apply_cli
    validate_conf
    if (( CHECK_CONF )); then show_conf; echo; echo "OK: configuration is valid (no connection made)"; exit 0; fi

    command -v psql >/dev/null 2>&1 || die 1 "psql not found on the PATH"
    command -v jq >/dev/null 2>&1 || die 1 "jq not found on the PATH"
    [[ -r "$LIBDIR/server_checks.sql" && -r "$LIBDIR/db_checks.sql" && -r "$LIBDIR/audit.jq" && -r "$LIBDIR/report.css" ]] || die 1 "missing files in $LIBDIR (keep lib/ next to the script)"
    TMP=$(mktemp -d "${TMPDIR:-/tmp}/pg_audit.XXXXXX") || die 4 "cannot create a temporary folder"

    local -a skip=(); mapfile -t skip < <(list_words "${CONF[skip_databases]}")
    if [[ -n "$DB" ]] && in_list "$DB" "${skip[@]}"; then die 1 "--db $DB is in skip_databases and is never audited"; fi

    IAM_TOKEN=""; IAM_REGION=""
    if [[ "${CONF[auth]}" == iam ]]; then
        IAM_REGION=$(iam_region) || exit $?
        IAM_TOKEN=$(iam_token "$IAM_REGION") || exit $?
    fi

    local connect_db=${DB:-${CONF[maintenance_db]}}
    log_info "server $SERVER:${CONF[port]}"
    if [[ "${CONF[auth]}" == iam ]]; then
        log_info "auth: IAM token (user ${CONF[user]}, region $IAM_REGION${CONF[aws_profile]:+, profile ${CONF[aws_profile]}})"
    else
        log_info "auth: .pgpass / PGPASSWORD (user ${CONF[user]})"
    fi
    run_audit_sql "$connect_db"
    local version; version=$(jq -r '.server_version' "$TMP/facts.json")
    log_info "connected: PostgreSQL $version (read-only session)"

    local skip_json dbs_json scope_txt
    local -a db_list=()
    skip_json=$(list_json "${CONF[skip_databases]}")
    if (( ALL_DBS )); then
        dbs_json=$(jq -c --argjson skip "$skip_json" '[.databases[] | select(.allow_conn) | .name | select(. as $n | $skip | index($n) | not)]' "$TMP/facts.json")
        mapfile -t db_list < <(jq -r '.[]' <<<"$dbs_json")
        scope_txt="all databases ($(jq -r 'join(", ")' <<<"$dbs_json"))"
        log_info "mode: --all-dbs"
        log_info "databases: ${#db_list[@]} ($(jq -r 'join(", ")' <<<"$dbs_json")); skipped: ${CONF[skip_databases]//,/, }"
    else
        db_list=("$DB")
        scope_txt="database $DB"
        log_info "mode: --db $DB"
    fi
    log_info "hidden roles: ${CONF[hidden_roles]//,/, }"
    local pl=${CONF[personal_logins]//,/, }
    log_info "personal logins: ${pl:-(none)}"

    local el=${CONF[expected_writers]//,/, }
    log_info "expected writers: ${el:-(none)}"

    # per-database checks: one read-only query per database. In --all-dbs a database that cannot be audited is reported, not fatal.
    HIDDEN_ROLES_ARR=$(like_array "${CONF[hidden_roles]}"); HIDDEN_SCHEMAS_ARR=$(like_array "${CONF[hidden_schemas]}")
    : >"$TMP/dbfacts.ndjson"
    local d audited_json="[]" not_audited_json="[]"
    for d in "${db_list[@]}"; do
        if run_db_sql "$d"; then
            audited_json=$(jq -c --arg d "$d" '. + [$d]' <<<"$audited_json")
        elif (( ! ALL_DBS )); then
            die 3 "cannot audit $SERVER (database $d) as ${CONF[user]}: $SQL_ERR"
        else
            log_info "database $d: NOT AUDITED: $SQL_ERR"
            not_audited_json=$(jq -c --arg m "$d ($SQL_ERR)" '. + [$m]' <<<"$not_audited_json")
        fi
    done

    # label for file names and the header: first part of the host name, or the folder name of a socket
    local label
    if [[ "$SERVER" == /* ]]; then label=$(basename -- "$SERVER")
    elif [[ "$SERVER" =~ ^[0-9.:]+$ ]]; then label=$SERVER
    else label=${SERVER%%.*}; fi
    label=$(printf '%s' "$label" | tr -c 'A-Za-z0-9_\n-' '-')
    [[ -n "$label" ]] || label=server

    local now utc_txt local_txt stamp
    now=$(date +%s)
    utc_txt=$(date -u -d "@$now" '+%Y-%m-%d %H:%M:%S UTC')
    stamp=$(date -u -d "@$now" '+%Y%m%d_%H%M%S')
    local_txt=""; [[ -n "${CONF[display_tz]}" ]] && local_txt=$(TZ="${CONF[display_tz]}" date -d "@$now" '+%Y-%m-%d %H:%M:%S %Z')

    local cfg_json meta_json
    cfg_json=$(jq -n \
        --argjson hidden "$(list_json "${CONF[hidden_roles]}")" --argjson personal "$(list_json "${CONF[personal_logins]}")" \
        --argjson esu "$(list_json "${CONF[expected_superusers]}")" --argjson ecr "$(list_json "${CONF[expected_createrole]}")" \
        --argjson eno "$(list_json "${CONF[expected_no_expiry]}")" --argjson epl "$(list_json "${CONF[expected_pgaudit_log]}")" \
        --argjson ew "$(list_json "${CONF[expected_writers]}")" --argjson er "$(list_json "${CONF[expected_readers]}")" \
        --argjson sev "$(severity_json)" \
        --arg s1 "${CONF[severity_superuser]}" --arg s2 "${CONF[severity_createrole]}" --arg s3 "${CONF[severity_no_expiry]}" \
        --arg s4 "${CONF[severity_no_expiry_iam]}" --arg s5 "${CONF[severity_ssl]}" --arg s6 "${CONF[severity_logging]}" \
        --arg s7 "${CONF[severity_pgaudit]}" --arg essl "${CONF[expected_ssl]}" --arg efs "${CONF[expected_rds_force_ssl]}" \
        --arg elc "${CONF[expected_log_connections]}" --arg eld "${CONF[expected_log_disconnections]}" --arg lib "${CONF[pgaudit_library]}" \
        '{hidden_roles: $hidden, personal_logins: $personal, expected_superusers: $esu, expected_createrole: $ecr,
          expected_no_expiry: $eno, expected_pgaudit_log: $epl, expected_writers: $ew, expected_readers: $er,
          severity: ({superuser: $s1, createrole: $s2, no_expiry: $s3, no_expiry_iam: $s4, ssl: $s5, logging: $s6, pgaudit: $s7} + $sev),
          expected_ssl: $essl, expected_rds_force_ssl: $efs, expected_log_connections: $elc, expected_log_disconnections: $eld,
          pgaudit_library: $lib}')
    meta_json=$(jq -n --arg server "$SERVER" --arg port "${CONF[port]}" --arg label "$label" --arg utc "$utc_txt" --arg loc "$local_txt" --arg scope "$scope_txt" \
        --argjson dbs "$audited_json" --argjson na "$not_audited_json" \
        '{server: $server, port: $port, label: $label, generated_utc: $utc, generated_local: $loc, scope: $scope, databases: $dbs, not_audited: $na}')

    render() { jq -r --arg mode "$1" --argjson cfg "$cfg_json" --argjson meta "$meta_json" --rawfile css "$LIBDIR/report.css" --slurpfile dbs "$TMP/dbfacts.ndjson" -f "$LIBDIR/audit.jq" "$TMP/facts.json"; }

    render log >"$TMP/log.txt" || die 3 "could not evaluate the audit results"
    render html >"$TMP/report.html" || die 3 "could not build the HTML report"
    render csv >"$TMP/report.csv" || die 3 "could not build the CSV report"
    while IFS= read -r line; do log_info "$line"; done <"$TMP/log.txt"

    local outdir=${CONF[output_dir]}
    mkdir -p -- "$outdir" || die 4 "cannot create the output folder $outdir"
    outdir=$(cd -- "$outdir" && pwd -P) || die 4 "cannot open the output folder ${CONF[output_dir]}"
    local base="$outdir/pg_audit_${label}_${stamp}"
    local -a written=()
    cp -- "$TMP/report.html" "$base.html" || die 4 "cannot write $base.html"; written+=("$base.html")
    cp -- "$TMP/report.csv" "$base.csv" || die 4 "cannot write $base.csv"; written+=("$base.csv")
    printf 'Output (%d files):\n' "${#written[@]}" >&2
    printf '  %s\n' "${written[@]}" >&2
    if (( $(jq 'length' <<<"$not_audited_json") > 0 )); then
        log_info "WARNING: $(jq 'length' <<<"$not_audited_json") database(s) could not be audited (listed in the report)"
        exit 5
    fi
}

main "$@"
