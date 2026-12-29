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


printf '%s\n' '1.2.3.4' '2001:db8::1/64' 'not-an-ip' '1234::abcd::1234' '1.2.3.4/33' \
  '256.1.1.1' '::/0' '0.0.0.0/0' '::1/129' '0:0:0:0:0:0:0:0:1' '::1;' > "$tmpdir/check"
assert_eq $'1.2.3.4\n2001:db8::1/64' "$(_parse_static_blocklist_file "$tmpdir/check")" 'literal addresses and CIDR bounds'
IPV6_ENABLE=0
assert_eq '1.2.3.4' "$(_parse_static_blocklist_file "$tmpdir/check" | filter_family -)" 'v4 only'
IPV6_ENABLE=1
assert_eq $'1.2.3.4\n2001:db8::1/64' "$(_parse_static_blocklist_file "$tmpdir/check" | filter_family -)" 'dual stack'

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

work=$tmpdir
DRY_RUN=1
check_preview() {
    FIREWALL_BACKEND=$1
    DRY_RUN_OUTPUT="$tmpdir/$1.preview"
    assert_eq "$DRY_RUN_OUTPUT" "$(preview "$tmpdir/dryrun_list.txt")" "$1 preview path"
    grep -Fq 'AUTOSECURE DRY RUN' "$DRY_RUN_OUTPUT"
    shift
    for rule in "$@"; do grep -Fq -- "$rule" "$DRY_RUN_OUTPUT" || { echo "missing: $rule"; exit 1; }; done
}
check_preview iptables 'iptables-restore --noflush -w 5' '-A Autosecure -s 1.2.3.4 -j AutosecureAct'
IPSET_ENABLE=1
check_preview iptables 'ipset swap' 'AutosecureV4 src' 'AutosecureV6 dst'
check_preview firewalld '--zone=public' 'source ipset=' 'destination ipset='
check_preview ufw 'ufw prepend deny in from 1.2.3.4' 'ufw prepend deny out to 2001:db8::/64'
check_preview pf 'autosecure_bad_hosts' '1.2.3.4'
check_preview csf '1.2.3.4 # autosecure' 'would run: csf -r'
check_preview ipfw 'swap autosecure' 'add 1.2.3.4' 'ipfw -q add 100 deny ip from table(autosecure) to any in'
check_preview nft 'as_src4' 'as_dst6' '2001:db8::1/64'
DRY_RUN=0
CSF_DENY_FILE=$tmpdir/csf.deny
csf() { echo "$*" >> "$tmpdir/mock_csf.log"; }
mock_csf_log=$tmpdir/mock_csf.log
cat > "$tmpdir/csf.deny" <<'DATA'
9.8.7.6 # manual user rule
# BEGIN AUTOSECURE
192.0.2.99 # autosecure
# END AUTOSECURE
DATA

QUIET=1
CSF_DENY_FILE="$tmpdir/csf.deny"
IPV6_ENABLE=1
csf_sync "$tmpdir/dryrun_list.txt"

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

echo '# BEGIN AUTOSECURE' >> "$CSF_DENY_FILE"
echo '198.51.100.30 # manual' >> "$CSF_DENY_FILE"
cp "$CSF_DENY_FILE" "$tmpdir/broken"
if (csf_sync "$tmpdir/dryrun_list.txt") 2>/dev/null; then exit 1; fi
cmp "$CSF_DENY_FILE" "$tmpdir/broken"

ipfw() {
    echo "$*" >> "$tmpdir/ipfw.log"
    case $* in
        list) cat "$tmpdir/rules" ;;
        'table autosecure info') [[ -s $tmpdir/rules ]] ;;
    esac
}
: > "$tmpdir/rules"
ipfw_sync "$tmpdir/dryrun_list.txt"
grep -q '^table autosecure create type addr$' "$tmpdir/ipfw.log"
grep -Eq '^table as_[0-9_]+ add 1.2.3.4$' "$tmpdir/ipfw.log"
grep -Eq '^table as_[0-9_]+ add 2001:db8::1/64$' "$tmpdir/ipfw.log"
grep -Eq '^table as_[0-9_]+ swap autosecure$' "$tmpdir/ipfw.log"
grep -Fxq -- '-q add 100 deny ip from table(autosecure) to any in' "$tmpdir/ipfw.log"
grep -Fxq -- '-q add 100 deny ip from any to table(autosecure) out' "$tmpdir/ipfw.log"
echo '00100 allow ip from any to any' > "$tmpdir/rules"
if (ipfw_sync "$tmpdir/dryrun_list.txt") 2>/dev/null; then exit 1; fi
if grep -Eq 'delete|flush|table autosecure destroy' "$tmpdir/ipfw.log"; then exit 1; fi
for FIREWALL_BACKEND in csf ipfw; do _validate_settings; done
FIREWALLD_ZONE=external _validate_settings
if (FIREWALLD_ZONE='bad zone'; _validate_settings) 2>/dev/null; then exit 1; fi
bash -s -- --version < "$WORKDIR/autosecure.sh" | grep -Fq 'autosecure '
printf 'PASS: malformed CSF blocks, occupied ipfw slots, zone validation and stdin execution\n'
