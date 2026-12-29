#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source ./autosecure.sh
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
STATE_DIR=$root/state
work=$root/work
mkdir "$work" "$STATE_DIR"
DRY_RUN=1 QUIET=1 FIREWALL_BACKEND=nft IPV6_ENABLE=1 EGF=1
OPTIONAL_FEEDS='' AUTOSECURE_EXTRA_FEEDS=''
feed_sources > "$root/defaults"
[[ $(wc -l < "$root/defaults") == 5 ]]
if grep -E 'dshield|binarydefense|greensnow|apache|ssh|cins' "$root/defaults"; then exit 1; fi
OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense,ssh
feed_sources > "$root/all"
[[ $(wc -l < "$root/all") == 10 ]]
AUTOSECURE_EXTRA_FEEDS=https://example.test/private
mode=ok
fetch_feed() {
    [[ $mode != offline ]] || return 1
    case $1 in
        */drop_v4.json)
            echo '{"cidr":"192.0.2.0/24"}' > "$2"
            if [[ $mode == ok ]]; then echo '{"type":"metadata","records":1,"copyright":"test"}' >> "$2"; fi ;;
        */drop_v6.json) printf '%s\n' '{"cidr":"2001:db8::/48"}' '{"type":"metadata","records":1}' > "$2" ;;
        */ssh.txt) echo 198.51.100.22 > "$2" ;;
        */apache.txt) echo 198.51.100.80 > "$2" ;;
        */ci-badguys.txt) echo 198.51.100.99 > "$2" ;;
        */strongips.txt) [[ $mode == ok ]] || return 1; echo 198.51.100.111 > "$2" ;;
        */private) echo 198.51.100.200 > "$2" ;;
        */different) return 1 ;;
        */block.txt) echo '203.0.113.0 unused 24' > "$2" ;;
        *) echo 198.51.100.44 > "$2" ;;
    esac
}
collect
[[ ! -e $STATE_DIR/feeds ]]
printf '%s\n' 192.0.2.0/24 2001:db8::/48 | cmp - "$work/outbound"
grep -Fxq 198.51.100.200 "$work/list"
grep -Fxq 198.51.100.22 "$work/ssh"
grep -Fxq 198.51.100.80 "$work/web"
grep -Fxq 198.51.100.99 "$work/cins"
if grep -Ex '198\.51\.100\.(22|80|99)' "$work/list"; then exit 1; fi
if (FIREWALL_BACKEND=ufw; collect) 2>/dev/null; then exit 1; fi
if (OPTIONAL_FEEDS=bogus; feed_sources) >/dev/null 2>&1; then exit 1; fi
if (CACHE_HOURS=0; _validate_settings) 2>/dev/null; then exit 1; fi
# Stage data in temporary state, never invoke the system firewall or root logger.
notice() { :; }
DRY_RUN=0
collect; publish_cache
cp "$STATE_DIR/feeds/strong" "$root/saved"
grep -q copyright "$STATE_DIR/feeds/drop4"
next_run() { work=$(mktemp -d "$root/work.XXXXXX"); collect; publish_cache; }
mode=partial OPTIONAL_FEEDS='' AUTOSECURE_EXTRA_FEEDS=https://example.test/different
next_run
cmp "$root/saved" "$STATE_DIR/feeds/strong"
grep -Fxq 198.51.100.111 "$work/list"
grep -Fxq 192.0.2.0/24 "$work/outbound"
if grep -Eq '198\.51\.100\.200|203\.0\.113\.0' "$work/list"; then exit 1; fi
[[ ! -s $work/ssh && ! -s $work/web && ! -s $work/cins ]]
printf '1000000000\n198.51.100.111\n' > "$STATE_DIR/feeds/strong"
printf '9999999999\n198.51.100.112\n' > "$STATE_DIR/feeds/et"
mode=offline IPV6_ENABLE=0
next_run
if grep -Eq ':|198\.51\.100\.11[12]' "$work/list"; then exit 1; fi
printf '192.0.2.0/24\n' > "$root/range"
if parse_source ssh "$root/range"; then exit 1; fi
(FIREWALL_BACKEND=csf; collect; cmp "$work/list" "$work/outbound")
mv "$STATE_DIR/feeds/drop4" "$root/drop4"
if (FIREWALL_BACKEND=csf; collect) 2>/dev/null; then exit 1; fi
mv "$root/drop4" "$STATE_DIR/feeds/drop4"
EGF=0; next_run; [[ ! -s $work/outbound ]]
for f in "$STATE_DIR"/feeds/*; do printf '1\n198.51.100.111\n' > "$f"; done
if (collect) 2>/dev/null; then exit 1; fi
# IPv4-only mode skips downloading drop6 altogether.
rm -rf "$STATE_DIR/feeds"
mode=ok IPV6_ENABLE=0 DRY_RUN=1 OPTIONAL_FEEDS='' AUTOSECURE_EXTRA_FEEDS=''
fetch_feed() {
    case $1 in
        */drop_v6.json) die 'should not fetch drop6 when IPV6_ENABLE=0' ;;
        */drop_v4.json) printf '%s\n' '{"cidr":"192.0.2.0/24"}' '{"type":"metadata","records":1}' > "$2" ;;
        *) echo 198.51.100.44 > "$2" ;;
    esac
}
work=$(mktemp -d "$root/v4only.XXXXXX")
collect
if grep -q '^drop6 ' "$work/origins"; then exit 1; fi
echo 'PASS: defaults, JSON integrity, directional isolation, service scope, custom cache identity, partial failures and expiry'
