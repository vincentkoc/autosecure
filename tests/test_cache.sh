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

# Keep status on stderr so shell users can capture just the preview path.
_print_help > "$work/help"
[[ $(sed -n '4p' "$work/help") == 'Automatically block malicious IPs using public threat feeds' ]]
[[ $(sed -n '5p' "$work/help") == '🔑 made with love by Vincent Koc' ]]
if grep -Fq $'\033' "$work/help"; then exit 1; fi
grep -Fq 'AUTOSECURE_FIREWALL_BACKEND=' "$work/help"
FIREWALL_BACKEND=nft DRY_RUN_OUTPUT=$work/report IPV6_ENABLE=1
printf '# comment\n192.0.2.3\n192.0.2.3\n2001:db8::1\ninvalid\n' > "$work/stub"
{ collect; preview "$work/list"; } > "$work/stdout" 2> "$work/stderr"
[[ ! -s $work/stderr && $(cat "$work/stdout") == "$DRY_RUN_OUTPUT" ]]
grep -Fxq 'entries_total: 2' "$DRY_RUN_OUTPUT"
grep -Fxq 'entries_v4: 1' "$DRY_RUN_OUTPUT"
grep -Fxq 'entries_v6: 1' "$DRY_RUN_OUTPUT"
QUIET=0
{ collect; preview "$work/list"; } > "$work/stdout" 2> "$work/stderr"
[[ $(cat "$work/stdout") == "$DRY_RUN_OUTPUT" ]]
grep -Fq '[1] Stats: parsed=4, valid=3, invalid=1' "$work/stderr"
grep -Fq 'Completed using backend: nft (dry-run).' "$work/stderr"
echo 'PASS: CLI identity, per-feed counts, quiet mode and scriptable preview output'
