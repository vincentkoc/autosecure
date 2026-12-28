#!/usr/bin/env bash
# Disposable macOS guest only. See docs/manual-tests.md before running.
set -euo pipefail
cd "$(dirname "$0")/../.."
source ./autosecure.sh
export LC_ALL=C
[[ ${AUTOSECURE_DISPOSABLE_VM:-} == macos-pf && $EUID == 0 && $(uname -s) == Darwin ]] ||
    die 'requires explicit opt-in inside a disposable macOS VM'
model=$(sysctl -n hw.model)
[[ $model == VirtualMac* ]] || die 'expected an Apple Virtualization guest'

umask 077
work=$(mktemp -d /tmp/as-pf.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
PF_ANCHOR=autosecure_manual
EGF=1
# The VM image must already have a reachable, empty, dedicated anchor.
pfctl -sr > "$work/global"
grep -Fq "anchor \"$PF_ANCHOR\"" "$work/global" || die 'missing manual PF anchor'
for view in rules Tables Anchors; do
    objects=$(pfctl -a "$PF_ANCHOR" -s "$view")
    [[ -z $objects ]] || die 'manual anchor must be empty'
done
global_tables=$(pfctl -s Tables)
[[ $global_tables != *autosecure_bad_* ]] || die 'unexpected global Autosecure table'

check_table() {
    pfctl -a "$PF_ANCHOR" -t "$1" -T show | awk 'NF {print $1}' | sort > "$work/actual"
    cmp "$work/actual" "$2"
}
check_pf() {
    pf_sync "$work/in" "$work/out"
    pfctl -sr | cmp - "$work/global"
    pfctl -a "$PF_ANCHOR" -sr > "$work/rules"
    [[ $(wc -l < "$work/rules") -eq 2 ]]
    grep -E '^block .*in quick from <autosecure_bad_hosts> to any' "$work/rules" >/dev/null
    grep -E '^block .*out quick from any to <autosecure_bad_dst>' "$work/rules" >/dev/null
    check_table autosecure_bad_hosts "$work/in"
    check_table autosecure_bad_dst "$work/out"
}
printf '%s\n' 192.0.2.1 2001:db8::1 > "$work/in"
echo 198.51.100.1 > "$work/out"
check_pf
echo 192.0.2.2 > "$work/in"
: > "$work/out"
check_pf
echo 'PASS: PF anchor refresh, destination withdrawal and unchanged global rules; discard guest'
