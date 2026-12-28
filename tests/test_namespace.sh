#!/usr/bin/env bash
# This script must run inside a fresh, isolated CI network namespace.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]] || exit 1
source ./autosecure.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
NFT_TABLE=autosecure_ci
nft create table inet "$NFT_TABLE"
nft "create set inet $NFT_TABLE other_service { type ipv4_addr; }"
nft "add element inet $NFT_TABLE other_service { 203.0.113.88 }"
nft add chain inet "$NFT_TABLE" sentinel
nft add rule inet "$NFT_TABLE" sentinel counter accept
nft -s list chain inet "$NFT_TABLE" sentinel > "$work/before"
printf '192.0.2.1\n192.0.2.0/24\n2001:db8::/48\n' > "$work/feed"
nft_sync "$work/feed"
echo '198.51.100.1' > "$work/feed"
EGF=0
nft_sync "$work/feed"
nft_sync "$work/feed"
nft list table inet "$NFT_TABLE" > "$work/after"
grep -Fq '203.0.113.88' "$work/after"
grep -Fq 'chain sentinel' "$work/after"
nft -s list chain inet "$NFT_TABLE" sentinel | cmp - "$work/before"
[[ $(grep -c 'drop comment "autosecure:feed:v1"' "$work/after") == 6 ]]
[[ $(grep -c '198.51.100.1' "$work/after") == 1 ]]
if grep -Eq '192\.0\.2\.|2001:db8:' "$work/after"; then exit 1; fi
# Deliberately fail the final command in the batch; the previous feed survives.
echo 192.0.2.4 > "$work/feed"
nft_plan "$work/feed" refresh > "$work/failed"
echo "flush set inet $NFT_TABLE missing" >> "$work/failed"
if nft -f "$work/failed"; then exit 1; fi
nft list table inet "$NFT_TABLE" | cmp - "$work/after"
echo 'PASS: kernel retained unrelated objects and rolled back failed refresh'
