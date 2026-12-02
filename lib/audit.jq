# lib/audit.jq - evaluates the facts from lib/server_checks.sql and renders one output mode.
#   jq -r --arg mode MODE --argjson cfg CFG --argjson meta META --rawfile css lib/report.css -f lib/audit.jq FACTS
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

# rows: every row of every check, in report order. Passing settings stay in (current conditions); they are not findings.
def rows: [superusers, creators, noexpiry, settings_rows];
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
   cols: ["setting", "current_value", "expected_value", "status", "notes", "severity", "database"]}
];
def colname: {role: "Role", can_login: "Can login", rolsuper: "rolsuper", member_of: "Member of", expected: "Expected", notes: "Notes",
  severity: "Severity", database: "Database", privilege: "Privilege", auth: "Auth", valid_until: "Valid until", setting: "Setting",
  current_value: "Current value", expected_value: "Expected value", status: "Status"}[.];
def esc: (if . == null then "" else tostring end) | @html;
def badge($r):
  if $r.is_finding then "<span class=\"sev \($r.severity | ascii_downcase | if . == "medium" then "med" else . end)\">\($r.severity | esc)</span>"
  elif $r.status == "OK" then "<span class=\"sev ok\">OK</span>"
  elif $r.status == "N/A" then "<span class=\"sev na\">N/A</span>"
  else "" end;
def cell($c; $r):
  if $c == "severity" then "<td class=\"c-sev\">\(badge($r))</td>"
  elif $c == "status" then "<td class=\"\(if $r.status == "OK" then "ok" elif $r.status == "FAIL" then "bad" else "" end)\">\($r.status | esc)</td>"
  elif $c == "expected" then "<td class=\"\(if $r.expected == "yes" then "exp-yes" else "exp-no" end)\">\($r.expected | esc)</td>"
  elif $c == "notes" then "<td class=\"notes\">\($r.notes | esc)</td>"
  else "<td>\($r[$c] | esc)</td>" end;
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
           else ([ $sr[] | . as $r | "<tr class=\"\(rowclass($r))\">\([ $s.cols[] | cell(.; $r) ] | join(""))</tr>" ] | join("")) end)
        + "</tbody></table></div></section>" ] | join("\n") as $secs
  | "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    + "<title>PostgreSQL security audit - \($meta.label | esc) - \($meta.generated_utc | esc)</title>\n<style>\n\($css)</style>\n</head>\n<body>\n"
    + "<header>\n  <h1>PostgreSQL security and permissions audit</h1>\n  <p>Generated \($meta.generated_utc | esc)\(if $meta.generated_local != "" then " &middot; " + ($meta.generated_local | esc) else "" end)"
    + " &middot; \($meta.server | esc):\($meta.port | esc) &middot; PostgreSQL \($ver | esc) &middot; \($meta.scope | esc)"
    + " &middot; read-only &middot; hidden roles: \($cfg.hidden_roles | join(", ") | esc)</p>\n</header>\n<main>\n"
    + "  <div class=\"cards\">\($cards)</div>\n"
    + "  <p class=\"hint\">Expected access (the expected_* lists in pg_audit.conf) is still listed, with the same severity, and tagged Expected = yes. Cards jump to the matching section. Per-database checks are not part of this version.</p>\n"
    + "  <div class=\"toolbar\"><label for=\"f-sev\">Show</label><select id=\"f-sev\" aria-label=\"Filter findings\">"
    + "<option value=\"\">All rows</option><option value=\"HIGH\">HIGH only</option><option value=\"MEDIUM\">MEDIUM only</option><option value=\"LOW\">LOW only</option><option value=\"UNEXP\">Unexpected only</option></select></div>\n"
    + "  <h2>Findings by check</h2>\n  <div class=\"cards\">\($checkcards)</div>\n\($secs)\n</main>\n"
    + "<script>\n(function () {\n  var sel = document.getElementById('f-sev');\n  sel.addEventListener('change', function () { document.body.className = sel.value ? ('filter-' + sel.value) : ''; });\n})();\n</script>\n</body>\n</html>";

# ---------------------------------------------------------------------------- console summary
def cnt($rs; $t): [ findings($rs)[] | select(.check == $t) ] | length;
def log($rs):
  (findings($rs) | length) as $n | ([ findings($rs)[] | select(.severity == "HIGH" and .expected == "yes") ] | length) as $eh
  | "server checks: superusers \(cnt($rs; c_super)), createrole/createdb \(cnt($rs; c_crole)), no password expiry \(cnt($rs; c_exp)), settings \(cnt($rs; c_set)) finding(s)",
    "findings: \($n) (HIGH \(count($rs; "HIGH")), MEDIUM \(count($rs; "MEDIUM")), LOW \(count($rs; "LOW"))); HIGH includes \($eh) expected, \(count($rs; "HIGH") - $eh) unexpected";

# ---------------------------------------------------------------------------- main
. as $facts | rows as $rs
| if $mode == "rows" then $rs
  elif $mode == "csv" then
    (csv_cols | @csv),
    ($rs[] | . + {server: $meta.server, collected_at: $meta.generated_utc} | [ . as $r | csv_cols[] | $r[.] ] | csvrow)
  elif $mode == "log" then log($rs)
  elif $mode == "html" then ($facts | html($rs))
  else error("unknown mode \($mode)") end
