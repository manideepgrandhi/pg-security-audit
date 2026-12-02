# lib/audit.jq - evaluates the facts from lib/server_checks.sql and renders one output mode.
# E-mail (--email): modes email_html and email_text (one server), multi_email_html and multi_email_text (many servers): the report as
# an e-mail-safe HTML body (inline styles only, no script) and a plain-text version.
# Many servers (--servers-file): modes multi_html, multi_csv, multi_log; the input is the combined JSON that pg_audit.sh builds
# from every server's rows (see "many servers" below) and cfg, meta and dbs are not used.
#   jq -r --arg mode MODE --argjson cfg CFG --argjson meta META --rawfile css lib/report.css --slurpfile dbs DBFACTS -f lib/audit.jq FACTS
# FACTS = lib/server_checks.sql output (one object); DBFACTS = lib/db_checks.sql output, one object per database audited.
# Modes: rows (JSON array of rows), csv, log (console summary lines), html.
# Everything the server returns (role names ...) is data: it is escaped in HTML and guarded in CSV.

# ---------------------------------------------------------------------------- patterns
# g2re: role name pattern (* and ?) -> anchored regex.
def g2re: gsub("(?<c>[\\\\.^$|+()\\[\\]{}])"; "\\\(.c)") | gsub("\\*"; ".*") | gsub("\\?"; ".") | "^" + . + "$";
def matches($pats): . as $n | any($pats[]; . as $p | $n | test($p | g2re));
def yn: if . then "yes" else "no" end;
def joined($sep): map(select(. != "")) | join($sep);
def ison($v): ($v | ascii_downcase | IN("off", "false", "0", "no", "")) | not;   # true = switched on

# ---------------------------------------------------------------------------- row shape (one shape for HTML and CSV)
def blank: {check: "", severity: "", database: "(server)", role: "", can_login: "", auth: "", valid_until: "",
  rolsuper: "", member_of: "", setting: "", current_value: "", expected_value: "", status: "", object_type: "",
  schema: "", object: "", privilege: "", how_granted: "", expected: "", notes: "", is_finding: true};

def roles: [.roles[] | select(.name | matches($cfg.hidden_roles) | not)];
def person($r): if ($r.name | matches($cfg.personal_logins)) then "personal login" else "" end;

# ---------------------------------------------------------------------------- the four server-level checks
def c_super: "Superusers and rds_superuser members";
def c_crole: "Roles with CREATEROLE or CREATEDB";
def c_exp:   "Login roles with no password expiry";
def c_set:   "Key settings";

def superusers:
  roles[] | . as $r | select($r.super or ($r.member_of | index("rds_superuser") != null))
  | ($r.name | matches($cfg.expected_superusers)) as $exp
  | blank + {check: c_super, severity: $cfg.severity.superuser, role: $r.name, can_login: ($r.login | yn),
      rolsuper: ($r.super | yn), member_of: (if ($r.member_of | index("rds_superuser")) then "rds_superuser" else "" end),
      expected: ($exp | yn),
      notes: ([ (if $r.super and ($r.member_of | index("rds_superuser")) then "superuser and rds_superuser member"
                 elif $r.super then "superuser" else "rds_superuser member" end),
                (if $exp then "listed in expected_superusers" else "not in expected_superusers" end),
                person($r) ] | joined("; "))};

def creators:
  roles[] | . as $r | select($r.createrole or $r.createdb)
  | ($r.name | matches($cfg.expected_createrole)) as $exp
  | blank + {check: c_crole, severity: $cfg.severity.createrole, role: $r.name, can_login: ($r.login | yn),
      privilege: ([ (if $r.createrole then "CREATEROLE" else "" end), (if $r.createdb then "CREATEDB" else "" end) ] | joined(", ")),
      expected: ($exp | yn),
      notes: ([ (if $exp then "listed in expected_createrole" else "not in expected_createrole" end), person($r) ] | joined("; "))};

# A login role with a null (or infinity) rolvaliduntil never has to change its password.
# has_password is null when the audit login cannot read pg_authid (Aurora / RDS): the method is then assumed to be a password.
def noexpiry:
  roles[] | . as $r
  | select($r.login and ($r.valid_until == null or $r.valid_until == "infinity"))
  | ($r.member_of | index("rds_iam") != null) as $iam
  | select($iam or $r.has_password != false)
  | ($r.name | matches($cfg.expected_no_expiry)) as $listed
  | blank + {check: c_exp, severity: (if $iam then $cfg.severity.no_expiry_iam else $cfg.severity.no_expiry end),
      role: $r.name, can_login: "yes",
      auth: (if $iam then "IAM" elif $r.has_password == true then "password" else "password (assumed)" end),
      valid_until: ($r.valid_until // "null"), expected: (($iam or $listed) | yn),
      notes: ([ (if $iam then "IAM authentication (rds_iam)" else "password authentication" end),
                "rolvaliduntil is " + ($r.valid_until // "null"),
                (if $listed and ($iam | not) then "listed in expected_no_expiry" else "" end),
                person($r) ] | joined("; "))};

def setting_row($f; $name; $exp_txt; $status; $sev; $note):
  blank + {check: c_set, severity: (if $status == "FAIL" then $sev else "" end), setting: $name,
    current_value: ($f.settings[$name] // ""), expected_value: $exp_txt, status: $status, notes: $note,
    is_finding: ($status == "FAIL")};

def bool_setting($f; $name; $exp; $sev; $what):
  ($f.settings[$name]) as $cur | ison($exp) as $want
  | if $cur == null then setting_row($f; $name; $exp; "N/A"; $sev; "not available on this server or not visible to this login")
    elif ison($cur) == $want then setting_row($f; $name; $exp; "OK"; $sev; $what + (if $want then " is on" else " is off" end))
    else setting_row($f; $name; $exp; "FAIL"; $sev; $what + (if $want then " is off" else " is on" end)) end;

def settings_rows:
  . as $f
  | ($cfg.pgaudit_library) as $lib
  | (.settings.shared_preload_libraries) as $spl
  | ($spl != null and ($spl | split(",") | map(gsub("^\\s+|\\s+$|\""; "")) | index($lib) != null)) as $loaded
  | bool_setting($f; "ssl"; $cfg.expected_ssl; $cfg.severity.ssl; "SSL"),
    bool_setting($f; "rds.force_ssl"; $cfg.expected_rds_force_ssl; $cfg.severity.ssl; "SSL forced for connections (rds.force_ssl)"),
    bool_setting($f; "log_connections"; $cfg.expected_log_connections; $cfg.severity.logging; "Connection logging"),
    bool_setting($f; "log_disconnections"; $cfg.expected_log_disconnections; $cfg.severity.logging; "Disconnection logging"),
    ( if $spl == null then setting_row($f; "shared_preload_libraries"; $lib + " loaded"; "N/A"; $cfg.severity.pgaudit; "not visible to this login (needs pg_read_all_settings)")
      elif $loaded then setting_row($f; "shared_preload_libraries"; $lib + " loaded"; "OK"; $cfg.severity.pgaudit; $lib + " is loaded")
      else setting_row($f; "shared_preload_libraries"; $lib + " loaded"; "FAIL"; $cfg.severity.pgaudit; $lib + " is not loaded") end ),
    ( ($cfg.expected_pgaudit_log | join(", ")) as $exp_txt
      | ($f.settings["pgaudit.log"]) as $cur
      | if $cur == null then
          setting_row($f; "pgaudit.log"; $exp_txt; "N/A"; $cfg.severity.pgaudit;
            if $loaded then "not visible to this login" elif $spl == null then "not set, and shared_preload_libraries is not visible to this login" else "pgaudit is not loaded" end)
        else ($cur | ascii_downcase | split(",") | map(gsub("^\\s+|\\s+$"; ""))) as $have
          | ($cfg.expected_pgaudit_log | map(select(. as $c | ($have | index("all")) == null and ($have | index($c)) == null))) as $missing
          | if ($missing | length) == 0 then setting_row($f; "pgaudit.log"; $exp_txt; "OK"; $cfg.severity.pgaudit; "pgaudit logs the expected classes")
            else setting_row($f; "pgaudit.log"; $exp_txt; "FAIL"; $cfg.severity.pgaudit; "pgaudit.log does not log: " + ($missing | join(", "))) end
        end );


# ---------------------------------------------------------------------------- the five per-database checks
def c_write:  "Write privileges";
def c_ddl:    "DDL (CREATE on schema, ownership)";
def c_owner:  "Objects owned by personal logins";
def c_public: "Grants to PUBLIC";
def c_def:    "Default privileges";

def plural: . + "s";
def objlist($schema; $names; $n):
  ($names | map(if $schema != null and $schema != "" then $schema + "." + . else . end) | join(", "))
  + (if $n > ($names | length) then ", +\($n - ($names | length)) more" else "" end);
# "all tables in app" when the row covers every object of that kind in the schema, else the names (capped, with "+N more")
def objtext($schema; $kind; $names; $n; $total):
  if $total != null and $total > 0 and $n == $total then "all \($kind | plural) in \($schema)" else objlist($schema; $names; $n) end;
def isw($name): $name | matches($cfg.expected_writers);
def isr($name): $name | matches($cfg.expected_readers);
def dbrow($d): blank + {database: $d.database};
def hid($name): $name | matches($cfg.hidden_roles);
def pers($name): if ($name | matches($cfg.personal_logins)) then "personal login" else "" end;
def sevx($exp; $base): if $exp then $cfg.severity.expected else $base end;
def wnote($exp; $name; $extra): [ (if $exp then "listed in expected_writers" else "not in expected_writers" end), pers($name), $extra ] | joined("; ");

def write_rows($d):
  ( $d.write[] | select(hid(.role) | not) | . as $w | isw($w.role) as $exp
    | dbrow($d) + {check: c_write, severity: sevx($exp; $cfg.severity.write), role: $w.role, can_login: ($w.can_login | yn),
        object_type: $w.kind, schema: $w.schema, object: objtext($w.schema; $w.kind; $w.names; $w.n; $w.total),
        privilege: $w.privileges, how_granted: $w.how, expected: ($exp | yn),
        notes: wnote($exp; $w.role; "\($w.n) \($w.kind)\(if $w.n == 1 then "" else "s" end)")} ),
  ( $d.all_data_writers[] | select(hid(.role) | not) | . as $w | isw($w.role) as $exp
    | dbrow($d) + {check: c_write, severity: sevx($exp; $cfg.severity.write), role: $w.role, can_login: ($w.can_login | yn),
        object_type: "table", object: "all tables (pg_write_all_data)", privilege: "INSERT, UPDATE, DELETE",
        how_granted: "inherited (pg_write_all_data)", expected: ($exp | yn),
        notes: wnote($exp; $w.role; "member of pg_write_all_data: can write every table without a grant")} );

def ddl_rows($d):
  ( $d.schema_create[] | select(hid(.role) | not) | . as $s | isw($s.role) as $exp
    | dbrow($d) + {check: c_ddl, severity: sevx($exp; $cfg.severity.ddl), role: $s.role, can_login: ($s.can_login | yn),
        object_type: "schema", schema: $s.schema, object: $s.schema, privilege: (if $s.owner then "OWNER" else "CREATE" end),
        how_granted: $s.how, expected: ($exp | yn),
        notes: wnote($exp; $s.role; if $s.owner then "owns the schema: can create, alter and drop objects in it" else "can create objects in the schema" end)} ),
  # objects owned by someone: the owner can ALTER and DROP them. Personal logins are listed under their own check.
  ( $d.owned[] | select(.kind != "schema" and (.privileged | not) and (hid(.owner) | not) and (.owner | matches($cfg.personal_logins) | not))
    | . as $o | isw($o.owner) as $exp
    | dbrow($d) + {check: c_ddl, severity: sevx($exp; $cfg.severity.ddl), role: $o.owner, can_login: ($o.can_login | yn),
        object_type: $o.kind, schema: $o.schema, object: objlist($o.schema; $o.names; $o.n), privilege: "OWNER", how_granted: "ownership",
        expected: ($exp | yn), notes: wnote($exp; $o.owner; "owns \($o.n) \($o.kind)\(if $o.n == 1 then "" else "s" end): can alter and drop")} ),
  ( $d.db_owner // empty | select((.owner_privileged | not) and (hid(.owner) | not) and (.owner | matches($cfg.personal_logins) | not))
    | . as $o | isw($o.owner) as $exp
    | dbrow($d) + {check: c_ddl, severity: sevx($exp; $cfg.severity.ddl), role: $o.owner, can_login: ($o.owner_login | yn),
        object_type: "database", object: $d.database, privilege: "OWNER", how_granted: "ownership", expected: ($exp | yn),
        notes: wnote($exp; $o.owner; "owns the database: can create schemas and drop the database")} );

def owner_rows($d):
  ( $d.owned[] | select((hid(.owner) | not) and (.owner | matches($cfg.personal_logins))) | . as $o | isw($o.owner) as $exp
    | dbrow($d) + {check: c_owner, severity: sevx($exp; $cfg.severity.personal_owner), role: $o.owner, can_login: ($o.can_login | yn),
        object_type: $o.kind, schema: ($o.schema // ""), object: objlist($o.schema; $o.names; $o.n), privilege: "OWNER", how_granted: "ownership",
        expected: ($exp | yn),
        notes: ["personal login owns \($o.n) \($o.kind)\(if $o.n == 1 then "" else "s" end)", (if $exp then "listed in expected_writers" else "" end)] | joined("; ")} ),
  ( $d.db_owner // empty | select((hid(.owner) | not) and (.owner | matches($cfg.personal_logins))) | . as $o | isw($o.owner) as $exp
    | dbrow($d) + {check: c_owner, severity: sevx($exp; $cfg.severity.personal_owner), role: $o.owner, can_login: ($o.owner_login | yn),
        object_type: "database", object: $d.database, privilege: "OWNER", how_granted: "ownership", expected: ($exp | yn),
        notes: "personal login owns the database"} );

def haswrite($privs): ($privs | split(", ") | any(. == "INSERT" or . == "UPDATE" or . == "DELETE" or . == "TRUNCATE"));

def public_rows($d):
  ( $d.public_rel[] | . as $p
    | dbrow($d) + {check: c_public, severity: (if haswrite($p.privileges) then $cfg.severity.public_write else $cfg.severity.public_object end),
        role: "PUBLIC", object_type: $p.kind, schema: $p.schema, object: objtext($p.schema; $p.kind; $p.names; $p.n; $p.total),
        privilege: $p.privileges, how_granted: "PUBLIC", expected: "no",
        notes: "every role has \($p.privileges) on \($p.n) \($p.kind)\(if $p.n == 1 then "" else "s" end)"} ),
  ( $d.public_schema[] | . as $s | ($s.privileges | split(", ")) as $ps
    | ( if ($ps | index("CREATE")) then
          dbrow($d) + {check: c_public, severity: $cfg.severity.public_schema_create, role: "PUBLIC", object_type: "schema", schema: $s.schema,
            object: $s.schema, privilege: "CREATE", how_granted: "PUBLIC", expected: "no",
            notes: "every role can create objects in schema \($s.schema)"} else empty end ),
      ( if ($ps | index("USAGE")) and $s.schema != "public" then
          dbrow($d) + {check: c_public, severity: $cfg.severity.public_object, role: "PUBLIC", object_type: "schema", schema: $s.schema,
            object: $s.schema, privilege: "USAGE", how_granted: "PUBLIC", expected: "no",
            notes: "every role can use schema \($s.schema)"} else empty end ) ),
  ( $d.public_fn[] | . as $f
    | dbrow($d) + {check: c_public, severity: $cfg.severity.public_execute, role: "PUBLIC", object_type: $f.kind, schema: $f.schema,
        object: objlist($f.schema; $f.names; $f.n), privilege: "EXECUTE", how_granted: (if $f.default then "PUBLIC (default)" else "PUBLIC" end),
        expected: "no",
        notes: ((if $f.default then "PostgreSQL default: PUBLIC can execute new functions until it is revoked" else "explicit GRANT EXECUTE to PUBLIC" end)
                + "; \($f.n) \($f.kind)\(if $f.n == 1 then "" else "s" end)")} );

def default_rows($d):
  $d.defaults[] | select((hid(.grantor) | not) and (.grantee == "PUBLIC" or (hid(.grantee) | not))) | . as $x
  | ($x.privileges | join(", ")) as $pv
  | (if $x.is_all then "ALL" else $pv end) as $shown
  | ($x.is_all or haswrite($pv) or ($x.privileges | index("CREATE") != null)) as $writeish
  | ($x.grantee != "PUBLIC" and (isw($x.grantee) or (($writeish | not) and isr($x.grantee)))) as $exp
  | dbrow($d) + {check: c_def,
      severity: (if $exp then $cfg.severity.expected
                 elif $x.grantee == "PUBLIC" then (if $writeish then $cfg.severity.default_public else $cfg.severity.public_object end)
                 elif $writeish then $cfg.severity.default_role else $cfg.severity.default_read end),
      role: $x.grantor, object_type: $x.kind, schema: ($x.schema // ""),
      object: "future \($x.kind | plural)\(if $x.schema != null then " in " + $x.schema else " in any schema" end)",
      privilege: $shown, how_granted: "default (grantor \($x.grantor), grantee \($x.grantee))", expected: ($exp | yn),
      notes: "new \($x.kind | plural)\(if $x.schema != null then " in " + $x.schema else "" end) created by \($x.grantor) are granted \($shown) to \($x.grantee)"};

def db_rows($d): write_rows($d), ddl_rows($d), owner_rows($d), public_rows($d), default_rows($d);

# rows: every row of every check, in report order. Passing settings stay in (current conditions); they are not findings.
def rows: [superusers, creators, noexpiry, settings_rows, ($dbs[] | db_rows(.))];
def findings($rs): [$rs[] | select(.is_finding)];
def count($rs; $s): [findings($rs)[] | select(.severity == $s)] | length;

# ---------------------------------------------------------------------------- CSV (Excel-safe)
# Leading-zero digit strings and date-like text become ="..." so Excel keeps them as text;
# anything else starting with = + - @ (or a tab / CR) gets a leading apostrophe so it is never a formula.
def csvcell:
  (if . == null then "" else tostring end)
  | if test("^0[0-9]+$") then "=\"\(.)\""
    elif test("^[0-9]{1,4}[-/.][0-9]{1,2}[-/.][0-9]{1,4}") then "=\"\(.)\""
    elif test("^[=+@\\-\t\r]") then "'" + .
    else . end;
def csvrow: map(csvcell) | @csv;
def csv_cols: ["check", "severity", "server", "database", "role", "can_login", "auth", "valid_until", "rolsuper", "member_of",
  "setting", "current_value", "expected_value", "status", "object_type", "schema", "object", "privilege", "how_granted",
  "expected", "notes", "collected_at"];

# ---------------------------------------------------------------------------- HTML
def sections: [
  {id: "superusers", title: c_super, desc: "Roles that are superuser or members of rds_superuser. Roles matching hidden_roles are left out.",
   cols: ["role", "can_login", "rolsuper", "member_of", "expected", "notes", "severity", "database"]},
  {id: "createrole", title: c_crole, desc: "Roles that can create roles or databases.",
   cols: ["role", "can_login", "privilege", "expected", "notes", "severity", "database"]},
  {id: "expiry", title: c_exp, desc: "Login roles whose rolvaliduntil is null or infinity. Roles with an expiry date are left out. IAM roles are listed at the lower severity.",
   cols: ["role", "can_login", "auth", "valid_until", "expected", "notes", "severity", "database"]},
  {id: "settings", title: c_set, desc: "SSL, connection logging and pgaudit, read from the live server. Passing settings are shown so you can see the current values.",
   cols: ["setting", "current_value", "expected_value", "status", "notes", "severity", "database"]},
  {id: "write", title: c_write, desc: "INSERT, UPDATE, DELETE or TRUNCATE on tables, views and foreign tables, granted directly or inherited through a group. Superusers and rds_superuser members are covered by the server-level checks. Expected access (expected_writers) is tagged and rated at severity_expected.",
   cols: ["database", "role", "schema", "object", "privilege", "how_granted", "expected", "notes", "severity"]},
  {id: "ddl", title: c_ddl, desc: "CREATE on a schema, ownership of a schema, and ownership of objects (an owner can ALTER and DROP them). Objects owned by personal logins are listed under their own check.",
   cols: ["database", "role", "object", "privilege", "how_granted", "expected", "notes", "severity"]},
  {id: "owners", title: c_owner, desc: "Schemas, tables, views, sequences and functions owned by a login that matches personal_logins, not by an application or service role.",
   cols: ["database", "object", "object_type", "role", "expected", "notes", "severity"]},
  {id: "public", title: c_public, desc: "Privileges granted to PUBLIC (every role): CREATE on schemas, access to tables, views and sequences, and EXECUTE on functions (PostgreSQL grants EXECUTE to PUBLIC by default). Extension objects and hidden schemas are left out.",
   cols: ["database", "object_type", "object", "privilege", "how_granted", "notes", "severity"]},
  {id: "defaults", title: c_def, desc: "ALTER DEFAULT PRIVILEGES (pg_default_acl): what objects created later are granted automatically.",
   cols: ["database", "how_granted", "schema", "object_type", "privilege", "expected", "notes", "severity"]}
];
def colname: {role: "Role", can_login: "Can login", rolsuper: "rolsuper", member_of: "Member of", expected: "Expected", notes: "Notes",
  severity: "Severity", database: "Database", privilege: "Privilege", auth: "Auth", valid_until: "Valid until", setting: "Setting",
  current_value: "Current value", expected_value: "Expected value", status: "Status", schema: "Schema", object: "Object",
  how_granted: "How granted", object_type: "Object type", server: "Server"}[.];
def esc: (if . == null then "" else tostring end) | @html;
def badge($r):
  if $r.is_finding then "<span class=\"sev \($r.severity | ascii_downcase | if . == "medium" then "med" else . end)\">\($r.severity | esc)</span>"
  elif $r.status == "OK" then "<span class=\"sev ok\">OK</span>"
  elif $r.status == "N/A" then "<span class=\"sev na\">N/A</span>"
  else "" end;
def cell($c; $r):
  if $c == "severity" then "<td class=\"c-sev\">\(badge($r))</td>"
  elif $c == "status" then "<td class=\"\(if $r.status == "OK" then "ok" elif ($r.status | IN("FAIL", "UNREACHABLE", "NOT AUDITED")) then "bad" else "" end)\">\($r.status | esc)</td>"
  elif $c == "expected" then "<td class=\"\(if $r.expected == "yes" then "exp-yes" else "exp-no" end)\">\($r.expected | esc)</td>"
  elif $c == "object" or $c == "how_granted" then "<td class=\"wrap\">\($r[$c] | esc)</td>"
  elif $c == "notes" then "<td class=\"notes\">\($r.notes | esc)</td>"
  else "<td>\($r[$c] | esc)</td>" end;
def rowattrs($r): " data-srv=\"\(($r.server // "") | esc)\" data-db=\"\($r.database | esc)\" data-sev=\"\($r.severity)\" data-exp=\"\($r.expected)\" data-f=\"\(if $r.is_finding then 1 else 0 end)\"";
def rowclass($r):
  [ (if $r.is_finding then "sev-" + ($r.severity | ascii_downcase) elif $r.status == "N/A" then "sev-na" else "sev-ok" end),
    (if $r.is_finding and $r.expected == "yes" then "is-expected" else "" end) ] | joined(" ");
def card($cls; $v; $l; $s; $href):
  (if $href != "" then "a" else "div" end) as $tag
  | "<\($tag) class=\"card \($cls)\"\(if $href != "" then " href=\"#\($href)\"" else "" end)><div class=\"v\">\($v | esc)</div><div class=\"l\">\($l | esc)</div><div class=\"s\">\($s | esc)</div></\($tag)>";

def html($rs):
  .server_version as $ver
  | ([ findings($rs)[] | select(.severity == "HIGH" and .expected == "yes") ] | length) as $exp_high
  | count($rs; "HIGH") as $h | count($rs; "MEDIUM") as $m | count($rs; "LOW") as $l | (findings($rs) | length) as $n
  | [ card("c-tot"; 1; "Server"; $meta.label; ""),
      card("c-tot"; ($meta.databases | length); "Databases"; ($meta.databases | join(", ")); ""),
      card("c-tot"; $n; "Findings"; "\($exp_high) HIGH tagged expected"; ""),
      card("c-bad"; $h; "HIGH"; "\($h - $exp_high) unexpected, \($exp_high) expected"; ""),
      card("c-warn"; $m; "MEDIUM"; ""; ""),
      card("c-info"; $l; "LOW"; ""; "") ] | join("") as $cards
  | [ sections[] | . as $s | [ $rs[] | select(.check == $s.title) ] as $sr | (findings($sr) | length) as $sn
      | ([ findings($sr)[] | .severity ] | group_by(.) | map("\(length) \(.[0])") | join(", ")) as $sub
      | card((if ([findings($sr)[] | select(.severity == "HIGH")] | length) > 0 then "c-bad" elif $sn > 0 then "c-warn" else "c-ok" end) + " chk";
             $sn; $s.title; (if $s.id == "settings" then "\($sn) finding(s) of \($sr | length) checked" elif $sub == "" then "none" else $sub end); $s.id) ] | join("") as $checkcards
  | [ sections[] | . as $s | [ $rs[] | select(.check == $s.title) ] as $sr | (findings($sr) | length) as $sn
      | "<section id=\"\($s.id)\" class=\"sec\"><h2>\($s.title | esc) <span class=\"count\">\($sn) finding\(if $sn == 1 then "" else "s" end)</span></h2>"
        + "<p class=\"desc\">\($s.desc | esc)</p><div class=\"twrap\"><table><thead><tr>"
        + ([ $s.cols[] | "<th>\(colname)</th>" ] | join(""))
        + "</tr></thead><tbody>"
        + (if ($sr | length) == 0 then "<tr><td colspan=\"\($s.cols | length)\">No rows.</td></tr>"
           else ([ $sr[] | . as $r | "<tr class=\"\(rowclass($r))\"\(rowattrs($r))>\([ $s.cols[] | cell(.; $r) ] | join(""))</tr>" ] | join("")) end)
        + "</tbody></table></div></section>" ] | join("\n") as $secs
  | "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    + "<title>PostgreSQL security audit - \($meta.label | esc) - \($meta.generated_utc | esc)</title>\n<style>\n\($css)</style>\n</head>\n<body>\n"
    + "<header>\n  <h1>PostgreSQL security and permissions audit</h1>\n  <p>Generated \($meta.generated_utc | esc)\(if $meta.generated_local != "" then " &middot; " + ($meta.generated_local | esc) else "" end)"
    + " &middot; \($meta.server | esc):\($meta.port | esc) &middot; PostgreSQL \($ver | esc) &middot; \($meta.scope | esc)"
    + " &middot; read-only &middot; hidden roles: \($cfg.hidden_roles | join(", ") | esc)</p>\n</header>\n<main>\n"
    + "  <div class=\"cards\">\($cards)</div>\n"
    + "  <p class=\"hint\">Expected access (the expected_* lists in pg_audit.conf) is still listed, with the same severity, and tagged Expected = yes. Cards jump to the matching section. For per-database checks the expected_* lists are expected_writers and expected_readers.</p>\n"
    + (if ($meta.not_audited | length) > 0 then "  <p class=\"warnbox\">Not audited: \($meta.not_audited | map(esc) | join("; "))</p>\n" else "" end)
    + "  <div class=\"toolbar\"><label for=\"f-sev\">Show</label><select id=\"f-sev\" aria-label=\"Filter findings\">"
    + "<option value=\"\">All rows</option><option value=\"HIGH\">HIGH only</option><option value=\"MEDIUM\">MEDIUM only</option><option value=\"LOW\">LOW only</option><option value=\"UNEXP\">Unexpected only</option></select>"
    + (if ($meta.databases | length) > 1 then "<label for=\"f-db\">Database</label><select id=\"f-db\" aria-label=\"Filter by database\"><option value=\"\">All databases</option>\([ $meta.databases[] | "<option value=\"\(esc)\">\(esc)</option>" ] | join(""))</select>" else "" end)
    + "</div>\n"
    + "  <h2>Findings by check</h2>\n  <div class=\"cards\">\($checkcards)</div>\n\($secs)\n</main>\n"
    + "<script>\n(function () {\n  var s = document.getElementById('f-sev'), d = document.getElementById('f-db');\n  function apply() {\n    var v = s.value, db = d ? d.value : '';\n    document.querySelectorAll('tbody tr[data-sev]').forEach(function (r) {\n      var ok = true;\n      if (v === 'UNEXP') ok = r.dataset.f === '1' && r.dataset.exp !== 'yes'; else if (v) ok = r.dataset.sev === v;\n      if (ok && db) ok = r.dataset.db === db || r.dataset.db === '(server)';\n      r.classList.toggle('hide', !ok);\n    });\n  }\n  s.addEventListener('change', apply);\n  if (d) d.addEventListener('change', apply);\n})();\n</script>\n</body>\n</html>";

# ---------------------------------------------------------------------------- console summary
def cnt($rs; $t): [ findings($rs)[] | select(.check == $t) ] | length;
def dbcnt($rs; $db; $t): [ findings($rs)[] | select(.check == $t and .database == $db) ] | length;
def log($rs):
  (findings($rs) | length) as $n | ([ findings($rs)[] | select(.severity == "HIGH" and .expected == "yes") ] | length) as $eh
  | "server checks: superusers \(cnt($rs; c_super)), createrole/createdb \(cnt($rs; c_crole)), no password expiry \(cnt($rs; c_exp)), settings \(cnt($rs; c_set)) finding(s)",
    ( $meta.databases[] | . as $db
      | "database \($db): write \(dbcnt($rs; $db; c_write)), ddl \(dbcnt($rs; $db; c_ddl)), personal owners \(dbcnt($rs; $db; c_owner)), public grants \(dbcnt($rs; $db; c_public)), default privs \(dbcnt($rs; $db; c_def))" ),
    "findings: \($n) (HIGH \(count($rs; "HIGH")), MEDIUM \(count($rs; "MEDIUM")), LOW \(count($rs; "LOW"))); HIGH includes \($eh) expected, \(count($rs; "HIGH") - $eh) unexpected";


# ---------------------------------------------------------------------------- many servers (--servers-file)
# Input: {generated_utc, generated_local, severity_unreachable, hidden_roles, servers: [bundle]}; a bundle is
# {meta: {server, port, label, version, scope, databases, not_audited, report_html, report_csv, generated_utc},
#  status: ok | partial | unreachable | failed, error, rows: [the rows of that server, as in mode rows]}.
def c_reach: "Servers not reached";
def srv_down: .status | IN("unreachable", "failed");
def srv_status_txt: if .status == "ok" then "OK"
  elif .status == "partial" then "Partial: \(.meta.not_audited | length) database(s) not audited"
  elif .status == "unreachable" then "UNREACHABLE" else "NOT AUDITED" end;
def mrows:
  . as $in | $in.servers[] | . as $s
  | ( $s.rows[] | . + {server: $s.meta.server, collected_at: $s.meta.generated_utc} ),
    ( if $s | srv_down then
        blank + {check: c_reach, severity: $in.severity_unreachable, server: $s.meta.server, status: ($s | srv_status_txt),
                 expected: "no", notes: $s.error, collected_at: $in.generated_utc}
      else empty end );
def msections: sections as $secs
  | [ $secs[] | . + {cols: (["server"] + .cols)} ]
  + [ {id: "reach", title: c_reach, desc: "Servers that could not be reached or audited. The other servers were still audited.",
       cols: ["server", "status", "notes", "severity", "database"]} ];
def sev_counts($rs): {h: count($rs; "HIGH"), m: count($rs; "MEDIUM"), l: count($rs; "LOW"),
  uh: ([ findings($rs)[] | select(.severity == "HIGH" and .expected != "yes") ] | length)};

def multi_log:
  . as $in | [ mrows ] as $rs
  | ( $in.servers[] | . as $s | ([ $s.rows[] ]) as $sr | sev_counts($sr) as $c
      | "server \($s.meta.server):\($s.meta.port): \($s | srv_status_txt)"
        + (if $s | srv_down then " (\($s.error))" else "; \($s.meta.databases | length) database(s); findings \(findings($sr) | length) (HIGH \($c.h), MEDIUM \($c.m), LOW \($c.l))" end) ),
    ( ($in.servers | length) as $n | ([ $in.servers[] | select(.status == "ok") ] | length) as $ok
      | ([ $in.servers[] | select(.status == "partial") ] | length) as $pa | ([ $in.servers[] | select(srv_down) ] | length) as $bad
      | "servers: \($n) (ok \($ok), partial \($pa), not audited \($bad)); findings: \(findings($rs) | length) (HIGH \(count($rs; "HIGH")), MEDIUM \(count($rs; "MEDIUM")), LOW \(count($rs; "LOW")))" );

def multi_csv: [ mrows ] as $rs
  | (csv_cols | @csv), ($rs[] | [ . as $r | csv_cols[] | $r[.] ] | csvrow);

def fname: split("/") | last;
def multi_html:
  . as $in | [ mrows ] as $rs
  | ($in.servers | length) as $ns | ([ $in.servers[] | select(srv_down) ] | length) as $bad
  | ([ $in.servers[] | .meta.databases[] ] | unique) as $dbs_all
  | sev_counts($rs) as $c | (findings($rs) | length) as $n
  | [ card(if $bad > 0 then "c-bad" else "c-tot" end; $ns; "Servers"; (if $bad > 0 then "\($bad) not audited" else "all audited" end); ""),
      card("c-tot"; $n; "Findings"; "\($c.h - $c.uh) HIGH tagged expected"; ""),
      card("c-bad"; $c.h; "HIGH"; "\($c.uh) unexpected, \($c.h - $c.uh) expected"; ""),
      card("c-warn"; $c.m; "MEDIUM"; ""; ""),
      card("c-info"; $c.l; "LOW"; ""; "") ] | join("") as $cards
  | [ msections[] | . as $s | [ $rs[] | select(.check == $s.title) ] as $sr | (findings($sr) | length) as $sn
      | ([ findings($sr)[] | .severity ] | group_by(.) | map("\(length) \(.[0])") | join(", ")) as $sub
      | select($s.id != "reach" or $bad > 0)
      | card((if ([findings($sr)[] | select(.severity == "HIGH")] | length) > 0 then "c-bad" elif $sn > 0 then "c-warn" else "c-ok" end) + " chk";
             $sn; $s.title; (if $s.id == "settings" then "\($sn) finding(s) of \($sr | length) checked" elif $sub == "" then "none" else $sub end); $s.id) ] | join("") as $checkcards
  | ( "<h2>Servers</h2>\n  <div class=\"twrap\"><table><thead><tr>"
      + ([ "Server", "Status", "PostgreSQL", "Databases", "HIGH", "MEDIUM", "LOW", "Unexpected HIGH", "Report" ] | map("<th>\(.)</th>") | join(""))
      + "</tr></thead><tbody>"
      + ([ $in.servers[] | . as $s | [ $s.rows[] ] as $sr | sev_counts($sr) as $k
           | "<tr class=\"\(if $s | srv_down then "sev-high" elif $s.status == "partial" then "sev-medium" else "sev-ok" end)\" data-srv=\"\($s.meta.server | esc)\" data-db=\"(server)\" data-sev=\"\(if $s | srv_down then "HIGH" else "" end)\" data-exp=\"no\" data-f=\"0\">"
           + "<td>\("\($s.meta.server):\($s.meta.port)" | esc)</td><td class=\"\(if $s.status == "ok" then "ok" else "bad" end)\">\($s | srv_status_txt | esc)</td>"
           + "<td>\($s.meta.version | esc)</td><td class=\"wrap\">\(if $s | srv_down then $s.error else ($s.meta.databases | join(", ")) end | esc)</td>"
           + "<td>\($k.h)</td><td>\($k.m)</td><td>\($k.l)</td><td>\($k.uh)</td>"
           + "<td>\(if $s.meta.report_html != "" then "<a href=\"\($s.meta.report_html | fname | esc)\">\($s.meta.report_html | fname | esc)</a>" else "" end)</td></tr>" ] | join(""))
      + "</tbody></table></div>" ) as $summary
  | [ msections[] | . as $s | [ $rs[] | select(.check == $s.title) ] as $sr | (findings($sr) | length) as $sn
      | select($s.id != "reach" or $bad > 0)
      | "<section id=\"\($s.id)\" class=\"sec\"><h2>\($s.title | esc) <span class=\"count\">\($sn) finding\(if $sn == 1 then "" else "s" end)</span></h2>"
        + "<p class=\"desc\">\($s.desc | esc)</p><div class=\"twrap\"><table><thead><tr>"
        + ([ $s.cols[] | "<th>\(colname)</th>" ] | join(""))
        + "</tr></thead><tbody>"
        + (if ($sr | length) == 0 then "<tr><td colspan=\"\($s.cols | length)\">No rows.</td></tr>"
           else ([ $sr[] | . as $r | "<tr class=\"\(rowclass($r))\"\(rowattrs($r))>\([ $s.cols[] | cell(.; $r) ] | join(""))</tr>" ] | join("")) end)
        + "</tbody></table></div></section>" ] | join("\n") as $secs
  | ([ $in.servers[] | select(srv_down) | "\(.meta.server):\(.meta.port) (\(.error))" ]) as $down
  | ([ $in.servers[] | select(.status == "partial") | . as $s | $s.meta.not_audited[] | "\($s.meta.server): \(.)" ]) as $part
  | "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    + "<title>PostgreSQL security audit - \($ns) servers - \($in.generated_utc | esc)</title>\n<style>\n\($css)</style>\n</head>\n<body>\n"
    + "<header>\n  <h1>PostgreSQL security and permissions audit: \($ns) server\(if $ns == 1 then "" else "s" end)</h1>\n  <p>Generated \($in.generated_utc | esc)\(if $in.generated_local != "" then " &middot; " + ($in.generated_local | esc) else "" end)"
    + " &middot; combined report &middot; read-only &middot; hidden roles: \($in.hidden_roles | join(", ") | esc)</p>\n</header>\n<main>\n"
    + "  <div class=\"cards\">\($cards)</div>\n"
    + (if ($down | length) > 0 then "  <p class=\"warnbox\">Servers not audited: \($down | map(esc) | join("; "))</p>\n" else "" end)
    + (if ($part | length) > 0 then "  <p class=\"warnbox\">Databases not audited: \($part | map(esc) | join("; "))</p>\n" else "" end)
    + "  \($summary)\n"
    + "  <p class=\"hint\">One combined report: every row has a Server column. Expected access (the expected_* lists in pg_audit.conf) is still listed and tagged Expected = yes. Each server also has its own report, linked above (same folder).</p>\n"
    + "  <div class=\"toolbar\"><label for=\"f-sev\">Show</label><select id=\"f-sev\" aria-label=\"Filter findings\">"
    + "<option value=\"\">All rows</option><option value=\"HIGH\">HIGH only</option><option value=\"MEDIUM\">MEDIUM only</option><option value=\"LOW\">LOW only</option><option value=\"UNEXP\">Unexpected only</option></select>"
    + "<label for=\"f-srv\">Server</label><select id=\"f-srv\" aria-label=\"Filter by server\"><option value=\"\">All servers</option>\([ $in.servers[] | "<option value=\"\(.meta.server | esc)\">\(.meta.server | esc)</option>" ] | join(""))</select>"
    + (if ($dbs_all | length) > 1 then "<label for=\"f-db\">Database</label><select id=\"f-db\" aria-label=\"Filter by database\"><option value=\"\">All databases</option>\([ $dbs_all[] | "<option value=\"\(esc)\">\(esc)</option>" ] | join(""))</select>" else "" end)
    + "</div>\n"
    + "  <h2>Findings by check</h2>\n  <div class=\"cards\">\($checkcards)</div>\n\($secs)\n</main>\n"
    + "<script>\n(function () {\n  var s = document.getElementById('f-sev'), v = document.getElementById('f-srv'), d = document.getElementById('f-db');\n  function apply() {\n    var sv = s.value, srv = v.value, db = d ? d.value : '';\n    document.querySelectorAll('tbody tr[data-sev]').forEach(function (r) {\n      var ok = true;\n      if (sv === 'UNEXP') ok = r.dataset.f === '1' && r.dataset.exp !== 'yes'; else if (sv) ok = r.dataset.sev === sv;\n      if (ok && srv) ok = r.dataset.srv === srv;\n      if (ok && db) ok = r.dataset.db === db || r.dataset.db === '(server)';\n      r.classList.toggle('hide', !ok);\n    });\n  }\n  s.addEventListener('change', apply);\n  v.addEventListener('change', apply);\n  if (d) d.addEventListener('change', apply);\n})();\n</script>\n</body>\n</html>";

# ---------------------------------------------------------------------------- e-mail bodies
# Mail clients drop <style> rules, CSS variables and scripts, so the e-mail body is the same report written with inline styles only.
def em_color($s): {HIGH: "#b42318", MEDIUM: "#b54708", LOW: "#3538cd"}[$s] // "#475467";
def em_bg($r): if $r.is_finding then ({HIGH: "#fef3f2", MEDIUM: "#fffaeb"}[$r.severity] // "#ffffff") else "#ffffff" end;
def em_badge($r):
  (if $r.is_finding then $r.severity elif $r.status == "OK" then "OK" elif $r.status == "N/A" then "N/A" else "" end) as $l
  | if $l == "" then "" else "<span style=\"display:inline-block;padding:1px 7px;border-radius:9px;background:\(if $l == "OK" then "#067647" elif $l == "N/A" then "#667085" else em_color($l) end);color:#ffffff;font-size:11px;font-weight:700;\">\($l | esc)</span>" end;
def em_td($c; $r):
  "<td style=\"padding:5px 8px;border-bottom:1px solid #eaecf0;font-size:12px;vertical-align:top;\(if $c == "notes" or $c == "object" or $c == "how_granted" then "" else "white-space:nowrap;" end)\(if $c == "expected" and $r.expected == "yes" then "color:#067647;" else "" end)\">"
  + (if $c == "severity" then em_badge($r) else ($r[$c] | esc) end) + "</td>";
def em_table($s; $sr):
  (findings($sr) | length) as $sn
  | "<tr><td style=\"padding:18px 0 4px 0;font-size:16px;font-weight:700;color:#101828;\">\($s.title | esc) <span style=\"font-size:12px;font-weight:400;color:#667085;\">\($sn) finding\(if $sn == 1 then "" else "s" end)</span></td></tr>"
  + "<tr><td style=\"padding:0 0 6px 0;font-size:12px;color:#667085;\">\($s.desc | esc)</td></tr>"
  + "<tr><td><table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border:1px solid #d0d5dd;border-collapse:collapse;\"><tr>"
  + ([ $s.cols[] | "<th align=\"left\" style=\"padding:5px 8px;background:#f2f4f7;border-bottom:1px solid #d0d5dd;font-size:11px;color:#344054;white-space:nowrap;\">\(colname)</th>" ] | join(""))
  + "</tr>"
  + (if ($sr | length) == 0 then "<tr><td colspan=\"\($s.cols | length)\" style=\"padding:6px 8px;font-size:12px;color:#667085;\">No rows.</td></tr>"
     else ([ $sr[] | . as $r | "<tr style=\"background:\(em_bg($r));\">\([ $s.cols[] | em_td(.; $r) ] | join(""))</tr>" ] | join("")) end)
  + "</table></td></tr>";
def em_stat($n; $l; $color): "<td align=\"center\" style=\"padding:8px 14px;border:1px solid #d0d5dd;\"><div style=\"font-size:22px;font-weight:700;color:\($color);\">\($n | esc)</div><div style=\"font-size:11px;color:#475467;\">\($l | esc)</div></td>";
def em_warn($txt): "<tr><td style=\"padding:8px 0;\"><div style=\"padding:8px 12px;border:1px solid #fec84b;background:#fffaeb;color:#93370d;font-size:12px;\">\($txt | esc)</div></td></tr>";
def em_page($title; $sub; $stats; $warns; $summary; $secs):
  "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>\($title | esc)</title></head>\n"
  + "<body style=\"margin:0;padding:0;background:#ffffff;font-family:Arial,Helvetica,sans-serif;color:#1d2939;\">\n"
  + "<table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"max-width:980px;\">\n"
  + "<tr><td style=\"padding:16px 20px;background:#1d2939;color:#ffffff;\"><div style=\"font-size:20px;font-weight:700;\">\($title | esc)</div><div style=\"font-size:12px;margin-top:4px;opacity:.9;\">\($sub | esc)</div></td></tr>\n"
  + "<tr><td style=\"padding:10px 20px;\"><table role=\"presentation\" cellspacing=\"0\" cellpadding=\"0\" width=\"100%\">\n"
  + "<tr><td><table role=\"presentation\" cellspacing=\"6\" cellpadding=\"0\"><tr>\($stats)</tr></table></td></tr>\n"
  + ([ $warns[] | em_warn(.) ] | join(""))
  + $summary + $secs
  + "<tr><td style=\"padding:14px 0;font-size:11px;color:#667085;\">Read-only audit by pg_audit.sh. The attached HTML report (when attached) has filters; the CSV opens in Excel.</td></tr>\n"
  + "</table></td></tr></table></body></html>\n";
def em_stats($rs): sev_counts($rs) as $c
  | em_stat((findings($rs) | length); "Findings"; "#101828") + em_stat($c.h; "HIGH"; em_color("HIGH")) + em_stat($c.m; "MEDIUM"; em_color("MEDIUM")) + em_stat($c.l; "LOW"; em_color("LOW"));

# plain text: counts per check and the first HIGH findings (the number comes from the setting email_text_findings)
def em_text_body($rs; $limit):
  sev_counts($rs) as $c
  | ([ findings($rs)[] | select(.severity == "HIGH") ]) as $hi
  | ( "Findings: \(findings($rs) | length) (HIGH \($c.h), MEDIUM \($c.m), LOW \($c.l)); HIGH includes \($c.h - $c.uh) expected, \($c.uh) unexpected",
      "",
      "Findings by check:",
      ( msections[] | . as $s | select($s.id != "reach" or ([ $rs[] | select(.check == $s.title) ] | length) > 0)
        | "  \($s.title): \([ findings([ $rs[] | select(.check == $s.title) ])[] ] | length)" ),
      "",
      (if ($hi | length) == 0 then "No HIGH findings."
       else "HIGH findings (\([$limit, ($hi | length)] | min) of \($hi | length)):",
            ( $hi[:$limit][] | "- \(.check)" + (if .server != null and .server != "" then " | \(.server)" else "" end)
                + (if .database != "(server)" then " | database \(.database)" else "" end)
                + ([ .role, .setting, .object, .privilege, (if .how_granted != "" then "(\(.how_granted))" else "" end) ] | map(select(. != null and . != "")) | if length > 0 then " | " + join(" ") else "" end)
                + (if .expected == "yes" then " [Expected]" else "" end)
                + (if .notes != "" then " -- " + .notes else "" end) ),
            (if ($hi | length) > $limit then "... and \($hi | length - $limit) more: see the CSV / HTML report" else empty end) end) );

def email_html:
  . as $facts | rows as $rs
  | em_page("PostgreSQL security and permissions audit: \($meta.label)";
            "Generated \($meta.generated_utc)\(if $meta.generated_local != "" then " | " + $meta.generated_local else "" end) | \($meta.server):\($meta.port) | PostgreSQL \($facts.server_version) | \($meta.scope) | read-only";
            em_stats($rs); [ $meta.not_audited[] | "Not audited: \(.)" ]; "";
            [ sections[] | . as $s | em_table($s; [ $rs[] | select(.check == $s.title) ]) ] | join("\n"));
def email_text:
  . as $facts | rows as $rs
  | ( "PostgreSQL security and permissions audit: \($meta.label)",
      "Server: \($meta.server):\($meta.port) | PostgreSQL \($facts.server_version) | \($meta.scope)",
      "Generated: \($meta.generated_utc)\(if $meta.generated_local != "" then " | " + $meta.generated_local else "" end)",
      ( $meta.not_audited[] | "NOT AUDITED: \(.)" ),
      "", em_text_body($rs; $meta.text_findings) );

def multi_email_html:
  . as $in | [ mrows ] as $rs
  | ($in.servers | length) as $ns | ([ $in.servers[] | select(srv_down) ] | length) as $bad
  | ( "<tr><td style=\"padding:18px 0 4px 0;font-size:16px;font-weight:700;color:#101828;\">Servers</td></tr><tr><td><table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"border:1px solid #d0d5dd;border-collapse:collapse;\"><tr>"
      + ([ "Server", "Status", "PostgreSQL", "Databases", "HIGH", "MEDIUM", "LOW", "Unexpected HIGH" ] | map("<th align=\"left\" style=\"padding:5px 8px;background:#f2f4f7;border-bottom:1px solid #d0d5dd;font-size:11px;color:#344054;\">\(.)</th>") | join(""))
      + "</tr>"
      + ([ $in.servers[] | . as $s | [ $s.rows[] ] as $sr | sev_counts($sr) as $k
           | "<tr style=\"background:\(if $s | srv_down then "#fef3f2" elif $s.status == "partial" then "#fffaeb" else "#ffffff" end);\">"
             + ([ "\($s.meta.server):\($s.meta.port)", ($s | srv_status_txt), $s.meta.version, (if $s | srv_down then $s.error else ($s.meta.databases | join(", ")) end), ($k.h | tostring), ($k.m | tostring), ($k.l | tostring), ($k.uh | tostring) ]
                | map("<td style=\"padding:5px 8px;border-bottom:1px solid #eaecf0;font-size:12px;vertical-align:top;\">\(esc)</td>") | join("")) + "</tr>" ] | join(""))
      + "</table></td></tr>" ) as $summary
  | em_page("PostgreSQL security and permissions audit: \($ns) server\(if $ns == 1 then "" else "s" end)";
            "Generated \($in.generated_utc)\(if $in.generated_local != "" then " | " + $in.generated_local else "" end) | combined report | read-only";
            em_stats($rs);
            ([ $in.servers[] | select(srv_down) | "Server not audited: \(.meta.server):\(.meta.port) (\(.error))" ] + [ $in.servers[] | select(.status == "partial") | . as $s | $s.meta.not_audited[] | "Database not audited: \($s.meta.server): \(.)" ]);
            $summary;
            [ msections[] | . as $s | select($s.id != "reach" or $bad > 0) | em_table($s; [ $rs[] | select(.check == $s.title) ]) ] | join("\n"));
def multi_email_text:
  . as $in | [ mrows ] as $rs
  | ( "PostgreSQL security and permissions audit: \($in.servers | length) server(s)",
      "Generated: \($in.generated_utc)\(if $in.generated_local != "" then " | " + $in.generated_local else "" end)",
      "",
      ( multi_log ),
      ( $in.servers[] | select(.status == "partial") | . as $s | $s.meta.not_audited[] | "DATABASE NOT AUDITED: \($s.meta.server): \(.)" ),
      "", em_text_body($rs; $in.text_findings) );

# ---------------------------------------------------------------------------- main
if $mode == "multi_log" then multi_log
elif $mode == "multi_rows" then [ mrows ]
elif $mode == "multi_email_html" then multi_email_html
elif $mode == "multi_email_text" then multi_email_text
elif $mode == "multi_csv" then multi_csv
elif $mode == "multi_html" then multi_html
else
. as $facts | rows as $rs
| if $mode == "rows" then $rs
  elif $mode == "csv" then
    (csv_cols | @csv),
    ($rs[] | . + {server: $meta.server, collected_at: $meta.generated_utc} | [ . as $r | csv_cols[] | $r[.] ] | csvrow)
  elif $mode == "log" then log($rs)
  elif $mode == "html" then ($facts | html($rs))
  elif $mode == "email_html" then ($facts | email_html)
  elif $mode == "email_text" then ($facts | email_text)
  else error("unknown mode \($mode)") end
end
