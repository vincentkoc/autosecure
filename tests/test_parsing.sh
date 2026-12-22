#!/usr/bin/env bash
set -euo pipefail

WORKDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$WORKDIR/autosecure.sh"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

assert_eq() {
  local expected="$1"
  local got="$2"
  local name="$3"
  if [ "$expected" != "$got" ]; then
    printf 'FAIL: %s\nExpected:\n%s\nGot:\n%s\n' "$name" "$expected" "$got"
    exit 1
  fi
  printf 'PASS: %s\n' "$name"
}

cat > "$tmpdir/static.txt" <<'DATA'
# comment
; semi-comment

1.2.3.4 note
5.6.7.8
1.2.3.4 duplicate
DATA

cat > "$tmpdir/dshield.txt" <<'DATA'
# header
1.2.3.0 x 24
9.9.9.0 y 24
1.2.3.0 z 24
bad line
DATA

static_got="$(_parse_static_blocklist_file "$tmpdir/static.txt")"
static_expected=$'1.2.3.4\n5.6.7.8'
assert_eq "$static_expected" "$static_got" "static blocklist parsing"

dshield_got="$(_parse_dshield_file "$tmpdir/dshield.txt")"
dshield_expected=$'1.2.3.0/24\n9.9.9.0/24'
assert_eq "$dshield_expected" "$dshield_got" "dshield range parsing"

cat > "$tmpdir/dropv6.txt" <<'DATA'
; Spamhaus IPv6 DROP List
  ; indented comment
2001:678:254::/48 ; SBL697648
2001:678:6c0::/48 ; SBL624855
2001:678:254::/48 ; SBL697648
DATA

dropv6_got="$(_parse_static_blocklist_file "$tmpdir/dropv6.txt")"
dropv6_expected=$'2001:678:254::/48\n2001:678:6c0::/48'
assert_eq "$dropv6_expected" "$dropv6_got" "spamhaus dropv6 parsing"

printf '  # indented hash comment\r\n198.51.100.10\r\n   \r\n203.0.113.20\r\n' > "$tmpdir/crlf_feed.txt"
crlf_got="$(_parse_static_blocklist_file "$tmpdir/crlf_feed.txt")"
crlf_expected=$'198.51.100.10\n203.0.113.20'
assert_eq "$crlf_expected" "$crlf_got" "crlf and indented comment parsing"


if _is_valid_ip_or_cidr "1.2.3.4"; then
  printf 'PASS: ipv4 validation\n'
else
  printf 'FAIL: ipv4 validation\n'
  exit 1
fi

if _is_valid_ip_or_cidr "2001:db8::1/64"; then
  printf 'PASS: ipv6 validation\n'
else
  printf 'FAIL: ipv6 validation\n'
  exit 1
fi

if _is_valid_ip_or_cidr "not-an-ip"; then
  printf 'FAIL: invalid ip rejection\n'
  exit 1
else
  printf 'PASS: invalid ip rejection\n'
fi

if _ip_matches_family v4 "1.2.3.4" && ! _ip_matches_family v4 "2001:db8::1"; then
  printf 'PASS: family match v4\n'
else
  printf 'FAIL: family match v4\n'
  exit 1
fi

if _ip_matches_family v6 "2001:db8::1" && ! _ip_matches_family v6 "1.2.3.4"; then
  printf 'PASS: family match v6\n'
else
  printf 'FAIL: family match v6\n'
  exit 1
fi

ipset_v4_name="$(_ipset_set_name v4)"
assert_eq "AutosecureV4" "$ipset_v4_name" "ipset v4 name"

ipset_v6_name="$(_ipset_set_name v6)"
assert_eq "AutosecureV6" "$ipset_v6_name" "ipset v6 name"

AUTOSECURE_EXTRA_FEEDS="https://one.test/list.txt,https://two.test/list.txt"
extra_feeds="$(_parse_extra_feeds)"
extra_expected=$'https://one.test/list.txt\nhttps://two.test/list.txt'
assert_eq "$extra_expected" "$extra_feeds" "extra feeds parsing"

help_output="$(_print_help)"
if printf '%s' "$help_output" | grep -q -- "--dry-run"; then
  printf 'PASS: help contains dry-run option\n'
else
  printf 'FAIL: help contains dry-run option\n'
  exit 1
fi

cat > "$tmpdir/dryrun_list.txt" <<'DATA'
1.2.3.4
2001:db8::1/64
DATA

TMP_DIR="$tmpdir"
DRY_RUN_OUTPUT="$tmpdir/dryrun_report.txt"
FIREWALL_BACKEND="iptables"
IPV6_ENABLE=1
IPSET_ENABLE=0
IPTABLES_BIN="iptables"
IP6TABLES_BIN="ip6tables"
IPSET_BIN="ipset"
XTABLES_WAIT=5
RULE_POSITION="append"
EGF=1

dryrun_report="$(_write_dry_run_report "$tmpdir/dryrun_list.txt")"
assert_eq "$tmpdir/dryrun_report.txt" "$dryrun_report" "dry-run report path"

if grep -q "AUTOSECURE DRY RUN" "$dryrun_report"; then
  printf 'PASS: dry-run report header\n'
else
  printf 'FAIL: dry-run report header\n'
  exit 1
fi

if grep -q "iptables -w 5 -A Autosecure -s 1.2.3.4 -j AutosecureAct" "$dryrun_report"; then
  printf 'PASS: dry-run includes iptables rule preview\n'
else
  printf 'FAIL: dry-run includes iptables rule preview\n'
  exit 1
fi

FIREWALL_BACKEND="firewalld"
DRY_RUN_OUTPUT="$tmpdir/dryrun_firewalld.txt"
_write_dry_run_report "$tmpdir/dryrun_list.txt" >/dev/null
if grep -q "firewall-cmd --zone=public --add-rich-rule='rule family=ipv4 source address=1.2.3.4 reject' --permanent" "$DRY_RUN_OUTPUT"; then
  printf 'PASS: dry-run includes firewalld rule preview\n'
else
  printf 'FAIL: dry-run includes firewalld rule preview\n'
  exit 1
fi

FIREWALL_BACKEND="ufw"
DRY_RUN_OUTPUT="$tmpdir/dryrun_ufw.txt"
_write_dry_run_report "$tmpdir/dryrun_list.txt" >/dev/null
if grep -q "ufw deny from 1.2.3.4 to any" "$DRY_RUN_OUTPUT"; then
  printf 'PASS: dry-run includes ufw rule preview\n'
else
  printf 'FAIL: dry-run includes ufw rule preview\n'
  exit 1
fi

FIREWALL_BACKEND="csf"
CSF_BIN="csf"
CSF_DENY_FILE="$tmpdir/csf.deny"
DRY_RUN_OUTPUT="$tmpdir/dryrun_csf.txt"
_write_dry_run_report "$tmpdir/dryrun_list.txt" >/dev/null
if grep -q "1.2.3.4 # autosecure" "$DRY_RUN_OUTPUT" && grep -q "would run: csf -r" "$DRY_RUN_OUTPUT"; then
  printf 'PASS: dry-run includes csf preview\n'
else
  printf 'FAIL: dry-run includes csf preview\n'
  exit 1
fi

FIREWALL_BACKEND="ipfw"
IPFW_BIN="ipfw"
IPFW_TABLE="autosecure"
IPFW_RULE_NUM="100"
DRY_RUN_OUTPUT="$tmpdir/dryrun_ipfw.txt"
_write_dry_run_report "$tmpdir/dryrun_list.txt" >/dev/null
if grep -q "ipfw table autosecure add 1.2.3.4" "$DRY_RUN_OUTPUT" && grep -q "ipfw -q add 100 deny ip from table(autosecure) to any in" "$DRY_RUN_OUTPUT"; then
  printf 'PASS: dry-run includes ipfw preview\n'
else
  printf 'FAIL: dry-run includes ipfw preview\n'
  exit 1
fi

mock_csf_log="$tmpdir/mock_csf.log"
cat > "$tmpdir/mock_csf" <<MOCK
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$mock_csf_log"
MOCK
chmod +x "$tmpdir/mock_csf"

cat > "$tmpdir/csf.deny" <<'DATA'
9.8.7.6 # manual user rule
# BEGIN AUTOSECURE
192.0.2.99 # autosecure
# END AUTOSECURE
DATA

QUIET=1
CSF_BIN="$tmpdir/mock_csf"
CSF_DENY_FILE="$tmpdir/csf.deny"
IPV6_ENABLE=1
_apply_with_csf "$tmpdir/dryrun_list.txt"

if grep -q "^9.8.7.6 # manual user rule$" "$CSF_DENY_FILE" && \
   grep -q "^1.2.3.4 # autosecure$" "$CSF_DENY_FILE" && \
   grep -q "^2001:db8::1/64 # autosecure$" "$CSF_DENY_FILE" && \
   ! grep -q "192.0.2.99" "$CSF_DENY_FILE" && \
   grep -q "^-r$" "$mock_csf_log"; then
  printf 'PASS: csf apply preserves user entries, replaces managed block, and reloads\n'
else
  printf 'FAIL: csf apply behavior\n'
  cat "$CSF_DENY_FILE"
  exit 1
fi

mock_ipfw_log="$tmpdir/mock_ipfw.log"
cat > "$tmpdir/mock_ipfw" <<MOCK
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$mock_ipfw_log"
MOCK
chmod +x "$tmpdir/mock_ipfw"

IPFW_BIN="$tmpdir/mock_ipfw"
IPFW_TABLE="autosecure"
IPFW_RULE_NUM="100"
EGF=1
_apply_with_ipfw "$tmpdir/dryrun_list.txt"

if grep -q "^table autosecure create type addr$" "$mock_ipfw_log" && \
   grep -q "^table autosecure flush$" "$mock_ipfw_log" && \
   grep -q "^table autosecure add 1.2.3.4$" "$mock_ipfw_log" && \
   grep -q "^table autosecure add 2001:db8::1/64$" "$mock_ipfw_log" && \
   grep -q "^-q add 100 deny ip from table(autosecure) to any in$" "$mock_ipfw_log" && \
   grep -q "^-q add 100 deny ip from any to table(autosecure) out$" "$mock_ipfw_log"; then
  printf 'PASS: ipfw apply creates/flushes/populates table and adds in/out deny rules\n'
else
  printf 'FAIL: ipfw apply behavior\n'
  cat "$mock_ipfw_log"
  exit 1
fi

FIREWALL_BACKEND="csf"
_validate_settings
FIREWALL_BACKEND="ipfw"
_validate_settings
printf 'PASS: validate_settings accepts csf and ipfw\n'

printf 'All tests passed.\n'
