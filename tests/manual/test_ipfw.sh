#!/usr/bin/env bash
# Disposable FreeBSD guest only. See docs/manual-tests.md before running.
set -euo pipefail
cd "$(dirname "$0")/../.."
source ./autosecure.sh
export LC_ALL=C
[[ ${AUTOSECURE_DISPOSABLE_VM:-} == freebsd-ipfw && $EUID == 0 && $(uname -s) == FreeBSD ]] ||
    die 'requires explicit opt-in inside a disposable FreeBSD VM'
guest=$(sysctl -n kern.vm_guest)
[[ -n $guest && $guest != none && $(sysctl -n security.jail.jailed) == 0 ]] || die 'expected a VM, not a jail'
[[ $(sysctl -n net.inet.ip.fw.enable) == 1 ]] || die 'ipfw must already be enabled'

umask 077
work=$(mktemp -d /tmp/as-ipfw.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
IPFW_TABLE=as_manual IPFW_RULE_NUM=61234 EGF=1
ipfw list > "$work/before"
awk -v slot="$IPFW_RULE_NUM" '$1+0==slot {exit 1}' "$work/before" || die 'occupied ipfw slot'
existing=$(ipfw table all info)
[[ -z $existing ]] || die 'expected a clean guest with no ipfw tables'

check_table() {
    ipfw table "$1" list | awk 'NF {sub(/\/(32|128)$/, "", $1); print $1}' | sort > "$work/actual"
    cmp "$work/actual" "$2"
}
check_ipfw() {
    ipfw_sync "$work/in" "$work/out"
    ipfw list > "$work/after"
    awk -v slot="$IPFW_RULE_NUM" '$1+0!=slot' "$work/after" | cmp - "$work/before"
    awk -v slot="$IPFW_RULE_NUM" '$1+0==slot {$1=""; print substr($0,2)}' "$work/after" | sort > "$work/rules"
    cmp "$work/rules" "$work/expected"
    check_table "$IPFW_TABLE" "$work/in"
    check_table "${IPFW_TABLE}_out" "$work/out"
}
printf '%s\n' "deny ip from any to table(${IPFW_TABLE}_out) out" \
    "deny ip from table($IPFW_TABLE) to any in" > "$work/expected"
printf '%s\n' 192.0.2.1 2001:db8::1 > "$work/in"
echo 198.51.100.1 > "$work/out"
check_ipfw
echo 192.0.2.2 > "$work/in"
: > "$work/out"
check_ipfw
echo 'PASS: ipfw swaps, destination withdrawal and unchanged unrelated rules; discard guest'
