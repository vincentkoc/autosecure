#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source ./autosecure.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
feed=$work/list
printf '198.51.100.7\n2001:db8::/48\n' > "$feed"
mode=new
nft() {
    echo "$*" >> "$work/log"
    case "$*" in
        'list tables') echo 'table inet autosecure' ;;
        '-t list table inet autosecure')
            echo ' set other_service {'
            case $mode in
                new) return 0 ;;
                dormant) echo ' flags dormant' ;;
                legacy) echo ' set bad_ipv4 {' ;;
                *) echo ' set as_src4 {' ;;
            esac ;;
        '-t list set inet autosecure as_'*)
            if [[ $mode != foreign ]]; then echo ' comment "autosecure:feed:v1"'; fi ;;
        'list chain inet autosecure as_'*)
            local hook=${5#as_} dir=src field=saddr
            if [[ $hook == output ]]; then dir=dst; field=daddr; fi
            echo "type filter hook $hook priority filter; policy accept;"
            echo "ip $field @as_${dir}4 counter packets 0 bytes 0 drop comment \"autosecure:feed:v1\""
            echo "ip6 $field @as_${dir}6 counter packets 0 bytes 0 drop comment \"autosecure:feed:v1\"" ;;
        '-f '*) cat "$2" >> "$work/applied"; [[ $mode != fail ]] ;;
        *) die "unexpected nft operation: $*" ;;
    esac
}
nft_sync "$feed"
if grep -Eq '^(create|add) table' "$work/applied"; then exit 1; fi
[[ $(grep -c '^create set ' "$work/applied") == 4 ]]
[[ $(grep -c '^add rule ' "$work/applied") == 6 ]]
grep -q 'as_dst6 { 2001:db8::/48 }' "$work/applied"
mode=existing EGF=0
: > "$work/applied"
echo 192.0.2.3 > "$feed"
nft_sync "$feed"
[[ $(grep -c '^flush set inet autosecure as_' "$work/applied") == 4 ]]
[[ $(grep -c '^add element ' "$work/applied") == 1 ]]
grep -q 'as_src4 { 192.0.2.3 }' "$work/applied"
if grep -Eq 'delete|flush (chain|table|ruleset)|other_service|add rule' "$work/applied" "$work/log"; then exit 1; fi
for mode in foreign legacy dormant fail; do
    : > "$work/applied"
    if (nft_sync "$feed") 2> "$work/error"; then die "unexpected success for $mode"; fi
    if [[ $mode != fail ]]; then [[ ! -s $work/applied ]]; fi
done
[[ $(grep -c '^-f ' "$work/log") == 3 ]]
echo 'PASS: nft installation, set-only refresh, scoped failure and collision checks'
