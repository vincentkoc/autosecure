#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd -- "$(dirname -- "$0")"
# shellcheck source=autosecure.sh
source ../autosecure.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/xt-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
# Only mock functions and explicitly allowed text tools can run during sync.
for tool in awk cat; do ln -s "$(command -v "$tool")" "$work/$tool"; done
die() { printf '%s\n' "$*" >&2; exit 1; }
DRY_RUN=1 EGF=1 RULE_POSITION=top XTABLES_WAIT=5 IPSET_ENABLE=1 IPV6_ENABLE=1
log=$work/log fail='' feed=$work/feed
printf '%s\n' '192.0.2.1' '198.51.100.0/24' '2001:db8::/32' > "$feed"
: > "$work/FORWARD"; : > "$work/INPUT"; : > "$work/OUTPUT"
probe() {
    printf 'probe %s\n' "$*" >> "$log"
    [[ $fail != probe && $1 == -w && $2 == 5 && $3 == -S ]] || return 1
    cat "$work/$4"
}
iptables() { probe "$@"; }
ip6tables() { probe "$@"; }
restore() {
    printf 'restore %s\n' "$*" >> "$log"
    cat >> "$log"
    [[ $fail != restore && $* == '--noflush -w 5' ]]
}
iptables-restore() { restore "$@"; }
ip6tables-restore() { restore "$@"; }
ipset() {
    printf 'ipset %s\n' "$*" >> "$log"
    if [[ $* == '-exist restore' ]]; then cat >> "$log"; fi
    [[ -z $fail || $fail != "ipset:$1" && $fail != "ipset:$*" ]]
}
run() { : > "$log"; PATH=$work xt_sync "$feed" > "$work/preview"; }
reject() { fail=$1; if (run) 2> "$work/error"; then die "Expected failure: $fail"; fi; fail=; }
check() { grep -Fxq -- "$1" "$log" || die "Missing line: $1"; }
absent() { if grep -Eq -- "$1" "$log"; then die "Unexpected pattern: $1"; fi; }
run
[[ ! -s $log ]]
grep -Fq 'ip6tables-restore --noflush -w 5' "$work/preview"
grep -Eq '^add AutosecureV4_[0-9_]+ 192.0.2.1$' "$work/preview"
IPSET_ENABLE=0; run
[[ ! -s $log ]]
grep -Fxq -- '-A Autosecure -d 2001:db8::/32 -j AutosecureAct' "$work/preview"
DRY_RUN=0; run
check '-I FORWARD 1 -j Autosecure'; check '-I INPUT 1 -j Autosecure'; check '-I OUTPUT 1 -j Autosecure'
check '-A Autosecure -s 198.51.100.0/24 -j AutosecureAct'
check '-A Autosecure -d 2001:db8::/32 -j AutosecureAct'
[[ $(grep -c '^COMMIT$' "$log") == 2 ]]
absent 'ipset|^-(F|X|P|D) '
IPV6_ENABLE=0 RULE_POSITION=append EGF=0
printf '%s\n' '-A INPUT -j ACCEPT' '-A INPUT -j Autosecure' > "$work/INPUT"
printf '%s\n' '-A OUTPUT -j ACCEPT' '-A OUTPUT -j Autosecure' '-A OUTPUT -p tcp -j Autosecure' '-A OUTPUT -j Autosecure' > "$work/OUTPUT"
run
[[ $(grep -c '^-D OUTPUT -j Autosecure$' "$log") == 2 ]]
absent '^-.* INPUT |^-A Autosecure -d |2001:|ACCEPT|tcp|^-[IA] OUTPUT '
printf '%s\n' '-A INPUT -j AutosecureAct' '-A INPUT -j Autosecure' >> "$work/INPUT"
: > "$work/OUTPUT"; EGF=1; run
check '-I INPUT 2 -j Autosecure'; check '-A OUTPUT -j Autosecure'
[[ $(grep -c '^-D INPUT -j Autosecure$' "$log") == 2 ]]
IPSET_ENABLE=1 IPV6_ENABLE=1
run
check '-A Autosecure -m set --match-set AutosecureV4 src -j AutosecureAct'
check '-A Autosecure -m set --match-set AutosecureV6 dst -j AutosecureAct'
[[ $(grep -c '^ipset swap ' "$log") == 2 ]]
absent '^add AutosecureV4_.*:|^add AutosecureV6_.*\.|^ipset destroy AutosecureV[46]$'
reject probe; absent '^ipset|^restore'
reject ipset:create; absent '^ipset (destroy|swap)|^restore'
reject 'ipset:-exist restore'; absent '^ipset swap|^restore'; grep -q '^ipset destroy ' "$log"
reject ipset:swap; absent '^restore'
reject restore
[[ $(grep -c '^ipset swap ' "$log") == 2 && $(grep '^ipset swap ' "$log" | sort -u | wc -l) -eq 1 ]]
grep -q '^ipset destroy ' "$log"
: > "$feed"; run; absent '^add '; [[ $(grep -c '^COMMIT$' "$log") == 2 ]]
printf 'xt mock tests passed\n'
