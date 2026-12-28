#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source ./autosecure.sh
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
STATE_DIR=$root/state
mkdir "$STATE_DIR"
IPV6_ENABLE=1 FIREWALL_BACKEND=nft EGF=1 DRY_RUN=0
AUTOSECURE_EXCEPTIONS_FILE=$root/allow
notice() { :; }
feed_sources() { printf '%s\n' 'https://example.org/feed' 'ssh https://example.org/ssh'; }
fetch_feed() {
    case $1 in
        */ssh) printf '%s\n' 192.0.2.1 192.0.2.20 > "$2" ;;
        *) cp "$root/feed" "$2" ;;
    esac
}
plan() { work=$(mktemp -d "$root/work.XXXXXX"); collect; }
printf '%s\n' 192.0.2.0/25 192.0.2.5 192.0.2.128/25 2001:db8::/124 2001:db8::1 > "$root/feed"
printf '%s\n' '192.0.2.0/28 # admin' '2001:db8::1' > "$root/allow"
plan
printf '%s\n' 192.0.2.16/28 192.0.2.32/27 192.0.2.64/26 192.0.2.128/25 2001:db8:: 2001:db8::2/127 2001:db8::4/126 2001:db8::8/125 | cmp - "$work/list"
[[ ! -s $work/outbound && $(cat "$work/ssh") == 192.0.2.20 ]]
publish_cache
cp "$STATE_DIR"/feeds/custom-* "$root/good"
: > "$root/allow"
for net in 10.0.0.0/8 2000::/12 198.51.0.0/16 192.0.2.4; do
    echo "$net" > "$root/feed"
    plan
    printf '%s\n' 192.0.2.0/24 2001:db8::/124 | cmp - "$work/list"
    publish_cache
    cmp "$STATE_DIR"/feeds/custom-* "$root/good"
done
printf '1\n192.0.2.0/24\n' > "$(echo "$STATE_DIR"/feeds/custom-*)"
echo 10.0.0.0/8 > "$root/feed"
if (plan) 2>/dev/null; then exit 1; fi
echo 192.0.2.3 > "$root/feed"
for bad in not-an-ip 0.0.0.0/0 198.51.100.1/24; do
    echo "$bad" > "$root/allow"
    if (plan) 2>/dev/null; then exit 1; fi
done
rm "$root/allow"
if (plan) 2>/dev/null; then exit 1; fi
echo 'PASS: scoped IPv4/IPv6 exceptions, overlap, coverage rejection, fallback and expiry'
