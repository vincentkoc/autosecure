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

printf 'All tests passed.\n'
