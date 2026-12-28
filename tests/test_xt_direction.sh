#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd -- "$(dirname -- "$0")"
# shellcheck source=autosecure.sh
source ../autosecure.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/xt-direction.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
for tool in awk cat; do ln -s "$(command -v "$tool")" "$work/$tool"; done
log=$work/log feed=$work/in outbound=$work/out fail=''
DRY_RUN=0 EGF=1 RULE_POSITION=append XTABLES_WAIT=5 IPSET_ENABLE=0 IPV6_ENABLE=1
printf '%s\n' 192.0.2.1 198.51.100.0/24 2001:db8::1 2001:db8:1::/48 > "$feed"
printf '%s\n' 198.51.100.0/24 2001:db8:1::/48 > "$outbound"
printf '%s\n' '-A OUTPUT -j ACCEPT' '-A OUTPUT -j Autosecure' '-A OUTPUT -p tcp -j Autosecure' \
    '-A OUTPUT -j AutosecureOut' '-A OUTPUT -j Autosecure' '-A OUTPUT -j AutosecureAct' > "$work/OUTPUT"
iptables() { if [[ $4 == OUTPUT ]]; then cat "$work/OUTPUT"; fi; }
ip6tables() { iptables "$@"; }
iptables-restore() { cat >> "$log"; [[ $fail != restore && $fail != rollback ]]; }
ip6tables-restore() { iptables-restore "$@"; }
ipset() {
    printf 'ipset %s\n' "$*" >> "$log"
    if [[ $* == '-exist restore' ]]; then cat >> "$log"; fi
    case "$fail:$1:$2" in
        create:create:AutosecureOutV4_*|swap:swap:AutosecureOutV4_*) return 1 ;;
        rollback:swap:AutosecureOutV4_*) [[ ! -e $work/swapped ]] || return 1; : > "$work/swapped" ;;
    esac
}
run() { : > "$log"; PATH=$work xt_sync "$feed" "$outbound" > "$work/preview"; }
reject() { fail=$1; if (run) 2> "$work/error"; then die "Expected failure: $fail"; fi; fail=''; }
check() { grep -Fxq -- "$1" "$log" || die "Missing line: $1"; }
absent() { if grep -Eq -- "$1" "$log"; then die "Unexpected pattern: $1"; fi; }

run
check '-A INPUT -j Autosecure'; check '-A FORWARD -j Autosecure'
check '-I OUTPUT 2 -j AutosecureOut'; check ':AutosecureOut - [0:0]'
[[ $(grep -c '^-D OUTPUT -j Autosecure$' "$log") == 4 ]]
[[ $(grep -c '^-D OUTPUT -j AutosecureOut$' "$log") == 2 ]]
check '-A Autosecure -s 192.0.2.1 -j AutosecureAct'
check '-A Autosecure -s 2001:db8::1 -j AutosecureAct'
check '-A AutosecureOut -d 198.51.100.0/24 -j AutosecureAct'
check '-A AutosecureOut -d 2001:db8:1::/48 -j AutosecureAct'
absent 'ACCEPT|tcp|OUTPUT -j AutosecureAct|Autosecure -d |AutosecureOut -s | -d (192|2001:db8::)'

printf '%s\n' '-A OUTPUT -j AutosecureOut' > "$work/OUTPUT"
IPSET_ENABLE=1; run
absent ' OUTPUT |ipset swap .* AutosecureV|^add AutosecureOutV._.* (192|2001:db8::)|^add .*V4_.*:|^add .*V6_.*\.'
for v in 4 6; do
    check "-A Autosecure -m set --match-set AutosecureInV$v src -j AutosecureAct"
    check "-A AutosecureOut -m set --match-set AutosecureOutV$v dst -j AutosecureAct"
done
[[ $(grep -c '^add AutosecureInV' "$log") == 4 && $(grep -c '^add AutosecureOutV' "$log") == 2 ]]
[[ $(grep -c '^ipset swap ' "$log") == 4 && $(grep -c '^ipset destroy ' "$log") == 4 ]]
DRY_RUN=1; run; [[ ! -s $log ]]
grep -Eq '^add AutosecureOutV4_[0-9_]+ 198.51.100.0/24$' "$work/preview"
grep -Eq '^add AutosecureOutV6_[0-9_]+ 2001:db8:1::/48$' "$work/preview"
DRY_RUN=0 IPV6_ENABLE=0
: > "$outbound"; run
absent '^add AutosecureOutV'; grep -q '^ipset swap .* AutosecureOutV4$' "$log"
IPSET_ENABLE=0; run; check ':AutosecureOut - [0:0]'; absent ' -d '
EGF=0 IPSET_ENABLE=1; run
check '-D OUTPUT -j AutosecureOut'; absent 'AutosecureOutV|^-A AutosecureOut |^-[IA] OUTPUT '

EGF=1
reject create; absent '^ipset (swap|destroy AutosecureOut)|^COMMIT'; grep -q '^ipset destroy AutosecureIn' "$log"
reject swap; absent '^COMMIT'
[[ $(grep -c '^ipset swap .* AutosecureInV4$' "$log") == 2 && $(grep -c '^ipset destroy ' "$log") == 2 ]]
reject restore
[[ $(grep -c '^ipset swap ' "$log") == 4 && $(grep -c '^ipset destroy ' "$log") == 2 ]]
reject rollback
absent '^ipset destroy AutosecureOut'; grep -q 'retained as AutosecureOutV4_' "$work/error"
[[ $(grep -c '^ipset swap .* AutosecureInV4$' "$log") == 2 ]]
grep -q '^ipset destroy AutosecureIn' "$log"
printf 'xt directional mock tests passed\n'
