#!/usr/bin/env bash
# Manual only: see docs/manual-tests.md for the required isolation.
set -euo pipefail
cd "$(dirname "$0")/.."
source tests/test_namespace_common.sh
root=$work
STATE_DIR=$root/state
FIREWALL_BACKEND=nft NFT_TABLE=as_history_test IPV6_ENABLE=1 EGF=1
AUTOSECURE_EXCEPTIONS_FILE=$root/exceptions
printf '192.0.2.7\n' > "$root/exceptions"
notice() { :; }
feed_sources() { printf '%s\n' 'drop4 https://example.org/drop' 'ssh https://example.org/ssh' 'cins https://example.org/report' 'https://example.org/feed'; }
fetch_feed() {
    case $1 in
        */drop) printf '%s\n' '{"cidr":"192.0.2.0/24"}' '{"type":"metadata","records":1}' > "$2" ;;
        */report) echo 203.0.113.91 > "$2" ;;
        */ssh) echo "198.51.100.$rev" > "$2" ;;
        *) echo "2001:db8::$rev" > "$2" ;;
    esac
}
cli() ( run "$@"; )
rev=1; cli
cli status --json | jq -e '.live=="matches" and .previous_at==null'
cli why 192.0.2.7 | grep -F 'Managed matches: none'
cli why 192.0.2.8 | grep -F 'Managed matches: inbound, outbound'
cli why 198.51.100.1 | grep -F 'Managed matches: tcp/22'
nft add chain inet "$NFT_TABLE" sentinel
nft add rule inet "$NFT_TABLE" sentinel counter accept
nft -s list table inet "$NFT_TABLE" > "$root/before"
rev=2; cli --dry-run --diff -o "$root/plan"
grep -Fx '# - tcp/22 198.51.100.1' "$root/plan"
grep -Fx '# + inbound 2001:db8::2' "$root/plan"
nft -s list table inet "$NFT_TABLE" | cmp - "$root/before"
cli
feed_sources() { die 'unexpected download'; }
echo '192.0.2.9' >> "$root/exceptions"
if cli rollback 2>/dev/null; then exit 1; fi
printf '192.0.2.7\n' > "$root/exceptions"
# Old report-only data never enters a firewall set or vetoes an otherwise valid restore.
jq '(.previous.feeds[] | select(.name=="cins") | .fetched_at)=1' "$STATE_DIR/history.json" > "$root/aged"
mv "$root/aged" "$STATE_DIR/history.json"
cli rollback
nft -s list table inet "$NFT_TABLE" | cmp - "$root/before"
cli status --json | jq -e '.live=="matches" and .operation=="rollback"'
nft "add element inet $NFT_TABLE as_src4 { 203.0.113.99 }"
cli status --json | jq -e '.live=="drift"'
if cli rollback 2>/dev/null; then exit 1; fi
nft -s list set inet "$NFT_TABLE" as_src4 | grep -F 203.0.113.99
echo 'PASS: nft history, dry-run diff, rollback, exception guard, unrelated rules and drift refusal'
