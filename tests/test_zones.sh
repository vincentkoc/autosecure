#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=autosecure.sh
source ../autosecure.sh
root=$(mktemp -d "${TMPDIR:-/tmp}/mock-zones.XXXXXXXX")
trap 'rm -rf -- "$root"' EXIT
work=$root/work; STATE_DIR=$root/state; mock=$root/mock; feed=$root/feed
mkdir "$work" "$mock" "$mock/permanent" "$mock/runtime"
die() { echo "$*" >&2; exit 1; }
ufw() {
    echo "ufw $*" >> "$mock/log"
    case $* in
        'status numbered')
            if [[ -f $mock/race && -f $mock/seen ]]; then sed 's/# as/# changed/' "$mock/ufw"; else cat "$mock/ufw"; fi
            : > "$mock/seen" ;;
        'prepend deny '*|'--force delete '*) echo "$*" >> "$mock/changes" ;;
        *) die "Unexpected UFW call: $*" ;;
    esac
}
firewall-cmd() {
    local dir=$mock/runtime f k
    echo "firewall-cmd $*" >> "$mock/log"
    if [[ $1 == --permanent ]]; then dir=$mock/permanent; shift; fi
    case $1 in
        --get-ipsets) for f in "$dir"/*.set; do if [[ -f $f ]]; then k=${f##*/}; printf '%s ' "${k%.set}"; fi; done; return 0 ;;
        --get-policies) if [[ -f $dir/policy ]]; then cat "$dir/policy"; fi; return 0 ;;
        --new-policy=*) [[ $dir == "$mock/permanent" ]]; echo "${1#*=}" > "$dir/policy"; return 0 ;;
        --new-ipset=*) [[ $dir == "$mock/permanent" ]]; : > "$dir/${1#*=}.set"; return 0 ;;
        --ipset=*) f=$dir/${1#*=}.set; [[ -f $f ]] || die 'missing mock set' ;;
        --policy=*) [[ -f $dir/policy ]] || die 'missing mock policy' ;;
        --zone=public|--zone=external) : ;;
        *) die "Unexpected firewall command: $*" ;;
    esac
    case $2 in
        --add-ingress-zone=*|--add-egress-zone=*) : ;;
        --list-ingress-zones) echo HOST ;;
        --list-egress-zones) echo "${FIREWALLD_ZONE:-public}" ;;
        --get-entries) cat "$f" ;;
        --add-entries-from-file=*) cat "${2#*=}" >> "$f" ;;
        --remove-entries-from-file=*) comm -23 "$f" "${2#*=}" > "$f.new"; mv "$f.new" "$f" ;;
        --query-rich-rule=*) [[ -f $dir/rules ]] && grep -Fqx -- "$1 ${2#*=}" "$dir/rules" ;;
        --add-rich-rule=*) echo "$1 ${2#*=}" >> "$dir/rules" ;;
        *) die "Unexpected firewall option: $*" ;;
    esac
}
EGF=1; DRY_RUN=1
printf '%s\n' 192.0.2.1 2001:db8::/32 > "$feed"
zone_sync "$feed" > "$work/dry"; ufw_sync "$feed" >> "$work/dry"
[[ ! -e $mock/log && ! -e $STATE_DIR ]]
grep -q 'destination ipset=' "$work/dry"; grep -q 'deny out to 2001:db8::/32' "$work/dry"
echo 'PASS dry-run, no firewall/state calls'
DRY_RUN=0; mkdir "$STATE_DIR"
if (zone_sync "$feed") 2> "$work/error"; then die 'expected pending activation'; fi
grep -q 'operator reload' "$work/error"
id=as$(cat "$STATE_DIR/firewalld.id")
[[ $(wc -l < "$mock/permanent/rules") == 4 ]]
grep -Fqx -- "--policy=$id rule family=\"ipv6\" destination ipset=\"${id}o6\" drop" "$mock/permanent/rules"
cp "$mock/permanent/"* "$mock/runtime/"
: > "$mock/log"; zone_sync "$feed"
if grep -Eq -- '--(add-|remove-|new-)' "$mock/log"; then die 'non-idempotent firewalld'; fi
echo 192.0.2.1 > "$work/dst"
zone_sync "$feed" "$work/dst"
for mode in runtime permanent; do
    cmp "$work/dst" "$mock/$mode/${id}o4.set"
    [[ -s $mock/$mode/${id}i6.set && ! -s $mock/$mode/${id}o6.set ]]
done
EGF=0; echo 198.51.100.0/24 > "$feed"; zone_sync "$feed"
for mode in runtime permanent; do
    cmp "$feed" "$mock/$mode/${id}i4.set"
    for label in i6 o4 o6; do [[ ! -s $mock/$mode/$id$label.set ]]; done
done
echo 203.0.113.1 >> "$mock/runtime/${id}i4.set"
: > "$mock/log"
if (zone_sync "$feed") 2> "$work/error"; then die 'expected foreign set rejection'; fi
grep -q 'Untracked entries' "$work/error"
if grep -Eq -- '--(add-|remove-|new-)' "$mock/log"; then die 'altered foreign set'; fi
echo 'PASS staged activation, idempotent sync, dual-view expiration, egress off, foreign entry refusal'
EGF=1; echo 0123456789abcd > "$STATE_DIR/ufw.id"; tag=as0123456789abcd
printf '%s\n' 192.0.2.1/32 2001:db8::/32 > "$feed"
cat > "$mock/ufw" <<EOF
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] Anywhere                   DENY IN     192.0.2.1 # manual
[ 2] 198.51.100.1               DENY OUT    Anywhere # $tag
[ 3] Anywhere                   DENY IN     198.51.100.1 # manual # $tag
[ 4] Anywhere (v6)              DENY IN     2001:db8::/32 # $tag
[ 5] Anywhere (v6)              DENY IN     2001:db8::2 # $tag
[ 6] 2001:db8::/32              DENY OUT    Anywhere (v6)
EOF
ufw_sync "$feed"
printf '%s\n' '--force delete 5' '--force delete 2' "prepend deny out to 192.0.2.1 comment $tag" | cmp - "$mock/changes"
: > "$mock/changes"; : > "$mock/race"; rm "$mock/seen"
if (ufw_sync "$feed") 2> "$work/error"; then die 'expected numbering guard'; fi
grep -q 'numbering changed' "$work/error"; [[ ! -s $mock/changes ]]
echo 'PASS tagged-only UFW expiration, IPv6 /32 preservation, duplicate/manual protection and numbering guard'

rm "$mock/race"
: > "$mock/changes"
ufw_sync "$feed" "$work/dst"
if grep -q 'deny out to 2001:' "$mock/changes"; then exit 1; fi
: > "$work/dst"
: > "$mock/changes"
ufw_sync "$feed" "$work/dst"
if grep -q 'deny out to' "$mock/changes"; then exit 1; fi
FIREWALLD_ZONE=external DRY_RUN=1 zone_sync "$feed" > "$work/ext.dry"
grep -Fq -- '--zone=external' "$work/ext.dry"
grep -Fq -- '--add-egress-zone=external' "$work/ext.dry"
echo 'PASS separate ingress and egress for UFW and firewalld (including custom zone)'
