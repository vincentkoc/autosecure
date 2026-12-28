#!/usr/bin/env bash
set -euo pipefail

WORKDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$WORKDIR/autosecure.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export EGF=1 PF_ANCHOR=mine IPFW_TABLE=mine IPFW_RULE_NUM=129
CSF_DENY_FILE=$work/csf.deny
src=$work/input dst=$work/outbound empty=$work/empty
printf '%s\n' 192.0.2.1 2001:db8::/48 > "$src"
echo '2001:db8::/48' > "$dst"
: > "$empty"

absent() { if grep -Fq -- "$1" "$2"; then echo "unexpected $1 in $2"; exit 1; fi; }
pfctl() {
    echo "$*" >> "$work/pf.log"
    case $* in
        '-s info') echo 'Status: Enabled' ;;
        '-sr') echo "anchor \"${active_anchor:-mine}\"" ;;
        "-a mine -nf $work/anchor"|"-a mine -f $work/anchor") ;;
        '-a mine -t autosecure_bad_'*' -T replace -f '*) cp "$8" "$work/$4" ;;
        *) die "unexpected pfctl: $*" ;;
    esac
}
csf() { [[ $* == -r && ${reload:-ok} == ok ]]; }
ipfw() {
    echo "$*" >> "$work/ipfw.log"
    case $* in
        list) cat "$work/rules" ;;
        'table '*\ info) [[ -f $work/$2.info ]] && cat "$work/$2.info" ;;
        'table '*\ create\ type\ addr) : > "$work/$2.entries" ;;
        'table as_'*\ add\ *) echo "$4" >> "$work/$2.entries" ;;
        'table as_'*\ swap\ *) cp "$work/$2.entries" "$work/$4.entries" ;;
        'table as_'*\ destroy|'-q add '*) ;;
        *) die "unexpected ipfw: $*" ;;
    esac
}

export DRY_RUN=1
pf_sync "$src" "$dst" > "$work/pf.preview"
grep -Fxq 'block out quick from any to <autosecure_bad_dst>' "$work/pf.preview"
csf_sync "$src" "$dst" > "$work/csf.preview" 2> "$work/warning"
grep -Fq 'inbound-only feeds are skipped' "$work/warning"
absent 192.0.2.1 "$work/csf.preview"
ipfw_sync "$src" "$dst" > "$work/ipfw.preview"
grep -Fq 'swap mine_out' "$work/ipfw.preview"
for backend in pf csf ipfw; do
    EGF=0 "${backend}_sync" "$src" "$dst" > "$work/disabled" 2> "$work/warning"
    absent 'block out' "$work/disabled"
    absent 'mine_out' "$work/disabled"
    absent '# autosecure' "$work/disabled"
done
[[ ! -e $work/pf.log && ! -e $work/ipfw.log ]]
DRY_RUN=0
if (active_anchor=other pf_sync "$src" "$dst") 2>/dev/null; then exit 1; fi
absent '-a mine' "$work/pf.log"
pf_sync "$src" "$dst"
cmp "$src" "$work/autosecure_bad_hosts"
cmp "$dst" "$work/autosecure_bad_dst"
grep -Fxq 'block in quick from <autosecure_bad_hosts> to any' "$work/anchor"
absent 'block out quick from any to <autosecure_bad_hosts>' "$work/anchor"
pf_sync "$src" "$empty"
cmp "$empty" "$work/autosecure_bad_dst"
pf_sync "$src"
cmp "$src" "$work/autosecure_bad_dst"
: > "$work/pf.log"
EGF=0 pf_sync "$src" "$dst"
absent 'bad_dst' "$work/pf.log"
absent 'block out' "$work/anchor"
echo 'PASS: PF anchor isolation and split tables'

echo '198.51.100.5 # manual' > "$CSF_DENY_FILE"
csf_sync "$src" "$dst" 2> "$work/warning"
absent 192.0.2.1 "$CSF_DENY_FILE"
grep -Fxq '2001:db8::/48 # autosecure' "$CSF_DENY_FILE"
cp "$CSF_DENY_FILE" "$work/before"
if (reload=fail csf_sync "$src" "$empty") 2>/dev/null; then exit 1; fi
cmp "$CSF_DENY_FILE" "$work/before"
csf_sync "$src" "$empty" 2> "$work/warning"
absent '# autosecure' "$CSF_DENY_FILE"
csf_sync "$src"
EGF=0 csf_sync "$src" "$dst" 2> "$work/warning"
grep -Fq 'EGF=0' "$work/warning"
absent '# autosecure' "$CSF_DENY_FILE"
grep -Fxq '198.51.100.5 # manual' "$CSF_DENY_FILE"
echo 'PASS: CSF bidirectional subset, withdrawal, warnings and rollback'

in_rule='deny ip from table(mine) to any in'
out_rule='deny ip from any to table(mine_out) out'
old_rule='deny ip from any to table(mine) out'
: > "$work/rules"
ipfw_sync "$src" "$dst"
cmp "$src" "$work/mine.entries"
cmp "$dst" "$work/mine_out.entries"
grep -Fxq -- "-q add 129 $in_rule" "$work/ipfw.log"
grep -Fxq -- "-q add 129 $out_rule" "$work/ipfw.log"
printf '00129 %s\n' "$in_rule" "$out_rule" > "$work/rules"
echo ' references: 1, valtype: legacy' > "$work/mine.info"
cp "$work/mine.info" "$work/mine_out.info"
: > "$work/ipfw.log"
ipfw_sync "$src" "$empty"
cmp "$empty" "$work/mine_out.entries"
absent '-q add' "$work/ipfw.log"
refuse() {
    : > "$work/ipfw.log"
    if (ipfw_sync "$src" "$dst") 2> "$work/error"; then echo "expected refusal: $1"; exit 1; fi
    grep -Fq "$1" "$work/error"
    if grep -Eq 'create|swap|destroy|flush|add|delete' "$work/ipfw.log"; then exit 1; fi
}
EGF=0 refuse 'outbound rule'
echo ' references: 2, valtype: legacy' > "$work/mine_out.info"
refuse 'other references'
echo "00129 $in_rule" > "$work/rules"
refuse 'without matching'
echo "00129 $old_rule" >> "$work/rules"
refuse 'old ipfw outbound rule'
echo ' references: 2, valtype: legacy' > "$work/mine.info"
ipfw_sync "$src"
for other in "00129 $in_rule" '00129 allow ip from any to any' "00130 $old_rule" '00130 deny ip from any to table(mine_out,1)'; do
    printf '00129 %s\n%s\n' "$in_rule" "$other" > "$work/rules"
    refuse 'already in use'
done
IPFW_TABLE=all refuse 'invalid'
IPFW_TABLE=aaaaaaaaaabbbbbbbbbbccccccccccddddddddddeeeeeeeeeeffffffffff refuse 'oversized'
echo 'PASS: ipfw directional swaps, legacy refusal and table/slot ownership'
