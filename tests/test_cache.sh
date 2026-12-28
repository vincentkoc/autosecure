#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source ./autosecure.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
STATE_DIR=$work/state
mkdir "$STATE_DIR"
DRY_RUN=1 QUIET=1 IPV6_ENABLE=0
feed_sources() { echo https://example.org/block; }
fetch_feed() { cp "$work/stub" "$2"; }
printf '198.51.100.1\n2001:db8::1\n198.51.100.1\n' > "$work/stub"
collect
[[ $(cat "$work/list") == 198.51.100.1 && ! -e $STATE_DIR/blocked_ips.txt ]]
echo '192.0.2.1' > "$STATE_DIR/blocked_ips.txt"
echo 'garbage' > "$work/stub"
collect
[[ ! -s $work/fresh && $(cat "$work/list") == 192.0.2.1 ]]
echo 'garbage' > "$STATE_DIR/blocked_ips.txt"
if (collect) 2>/dev/null; then exit 1; fi
echo 'PASS: valid family selection, read-only preview, cache fallback and invalid cache refusal'
