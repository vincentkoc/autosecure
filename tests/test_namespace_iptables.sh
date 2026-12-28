#!/usr/bin/env bash
# Manual only: see docs/manual-tests.md for the required isolation.
set -euo pipefail
cd "$(dirname "$0")/.."
source tests/test_namespace_common.sh
IPV6_ENABLE=1 IPSET_ENABLE=0 XTABLES_WAIT=5 RULE_POSITION=append

# Check both filter tables before writing to either. The shared guard also
# rejects an existing nft ruleset, including tables outside the filter family.
for xt in iptables ip6tables; do
    command -v "$xt-restore" >/dev/null
    rules=$("$xt" -S)
    [[ $rules == $'-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT' ]] || die "nonempty $xt filter"
done
for xt in iptables ip6tables; do
    "$xt" -N Sentinel
    "$xt" -A Sentinel -j RETURN
    "$xt" -A INPUT -j Sentinel
    "$xt" -A OUTPUT -j Sentinel
done
printf '%s\n' 192.0.2.1 2001:db8::1 > "$work/in"
xt_sync "$work/in"
for xt in iptables ip6tables; do
    # Preserve a conditional jump, deduplicate exact jumps, and migrate the
    # legacy output hook in place, not past the trailing sentinel rule.
    "$xt" -A INPUT -p tcp -j Autosecure
    "$xt" -A INPUT -j Autosecure
    "$xt" -A OUTPUT -j Sentinel
done

check_rules() {
    local xt=$1 src=$2 dst=$3
    "$xt" -C Sentinel -j RETURN
    "$xt" -C AutosecureAct -j DROP
    "$xt" -C Autosecure -s "$src" -j AutosecureAct
    "$xt" -S Autosecure > "$work/chain"
    [[ $(grep -c '^-A ' "$work/chain") == 1 ]]
    "$xt" -S AutosecureOut > "$work/chain"
    [[ $(grep -c '^-A ' "$work/chain") == "$EGF" ]]
    if (( EGF )); then "$xt" -C AutosecureOut -d "$dst" -j AutosecureAct; fi
    "$xt" -S | grep -E '^-A (INPUT|FORWARD|OUTPUT) ' > "$work/hooks"
    cmp "$work/hooks" "$work/expected"
}
cat > "$work/expected" <<'RULES'
-A INPUT -j Sentinel
-A INPUT -j Autosecure
-A INPUT -p tcp -j Autosecure
-A FORWARD -j Autosecure
-A OUTPUT -j Sentinel
-A OUTPUT -j AutosecureOut
-A OUTPUT -j Sentinel
RULES
printf '%s\n' 192.0.2.2 2001:db8::2 > "$work/in"
printf '%s\n' 198.51.100.3 2001:db8::3 > "$work/out"
for EGF in 1 1 0; do
    if (( ! EGF )); then sed -i '/-j AutosecureOut$/d' "$work/expected"; fi
    xt_sync "$work/in" "$work/out"
    check_rules iptables 192.0.2.2 198.51.100.3
    check_rules ip6tables 2001:db8::2 2001:db8::3
done
echo 'PASS: isolated iptables/ip6tables refresh, ownership, hook migration and opt-out'
