#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source ./autosecure.sh
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
STATE_DIR=$root/state
mkdir "$STATE_DIR"
FIREWALL_BACKEND=pf IPV6_ENABLE=1 EGF=1
AUTOSECURE_EXCEPTIONS_FILE=$root/allow
echo '192.0.2.7 # local comment' > "$root/allow"
notice() { :; }
refresh() { [[ $mode != failed ]] || die 'mock failure'; }
feed_sources() { printf '%s\n' 'https://example.org/private-token' 'strong https://example.org/strong' 'et https://example.org/offline'; }
fetch_feed() {
    case $1 in
        */private-token) printf '%s\n' 192.0.2.0/24 2001:db8::/64 > "$2" ;;
        */strong) [[ $mode == fresh ]] || return 1; echo 198.51.100.2 > "$2" ;;
        *) return 1 ;;
    esac
}
apply() { work=$(mktemp -d "$root/session.XXXXXX"); collect; apply_policy; }
if (run status --json) 2> "$root/missing"; then exit 1; fi
grep -Fq 'no recorded update' "$root/missing"
mode=fresh; apply
if (PF_ANCHOR=other; history_command diff) 2>/dev/null; then exit 1; fi
mode=cached; apply
(run status --json) > "$root/status"
jq -e '.backend=="pf" and .live=="unchecked" and .previous_at!=null and .feeds[1].source=="cache" and .feeds[2].source=="skipped"' "$root/status"
if grep -E 'private-token|local comment' "$STATE_DIR/history.json"; then exit 1; fi
run why 192.0.2.7 > "$root/why"
grep -F 'Excluded by: 192.0.2.7' "$root/why"
grep -F 'Managed matches: none' "$root/why"
run why 2001:db8::ab > "$root/why"
grep -F '2001:db8::/64 [inbound]' "$root/why"
grep -F 'Managed matches: inbound' "$root/why"
run why 127.0.0.1 > "$root/why-local"
grep -F 'Excluded by: built-in reserved range 127.0.0.0/8' "$root/why-local"
grep -F 'Managed matches: none' "$root/why-local"
if (run why invalid) 2>/dev/null; then exit 1; fi
cp "$STATE_DIR/history.json" "$root/last"
IPV6_ENABLE=0 mode=fresh apply
run why 2001:db8::ab > "$root/why-v6off"
grep -F '(IPv6 disabled)' "$root/why-v6off"
grep -F 'Managed matches: none' "$root/why-v6off"
cp "$root/last" "$STATE_DIR/history.json"
IPV6_ENABLE=1
mode=failed
if (apply) 2>/dev/null; then exit 1; fi
cmp "$root/last" "$STATE_DIR/history.json"
(run status --json) | jq -e '.unconfirmed'
if (history_command restore) 2>/dev/null; then exit 1; fi
if (run --diff) 2>/dev/null; then exit 1; fi
echo 'PASS: private two-generation history, cache attribution, explanations and failed apply'
