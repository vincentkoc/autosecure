#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source ./autosecure.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
NFT_TABLE=autosecure EGF=1
printf '%s\n' 192.0.2.1 2001:db8::1 > "$work/in"
printf '%s\n' 192.0.2.2 2001:db8::2 > "$work/out"
printf '%s\n' 192.0.2.22 2001:db8::22 > "$work/ssh"
printf '%s\n' 192.0.2.80 2001:db8::80 > "$work/web"
mode=new
chain() {
    local hook=$1 field=saddr dir=src v proto=ip port='tcp dport 22'
    local drop='counter packets 1 bytes 35 drop comment "autosecure:feed:v1"'
    if [[ $hook == output ]]; then dir=dst; field=daddr; fi
    if [[ $mode == wrongport ]]; then port='tcp dport 23'; fi
    if [[ $mode == wronghook && $hook == input ]]; then hook=forward; fi
    echo "type filter hook $hook priority filter; policy accept;"
    for v in 4 6; do
        if [[ $v == 6 ]]; then proto=ip6; fi
        echo "$proto $field @as_$dir$v $drop"
        if [[ $hook == input && $mode != base ]]; then
            echo "$proto saddr @as_ssh$v $port $drop"
            echo "$proto saddr @as_web$v tcp dport { 80, 443 } $drop"
        fi
    done
}
nft() {
    echo "$*" >> "$work/log"
    case "$*" in
        'list tables') if [[ $mode != new ]]; then echo 'table inet autosecure'; fi ;;
        '-t list table inet autosecure')
            echo ' set as_src4 {'
            if [[ $mode != base ]]; then
                printf ' set %s {\n' as_ssh4 as_ssh6 as_web4 as_web6
                if [[ $mode == extra ]]; then echo ' ip saddr @as_web4 drop'; fi
            fi
            chain input ;;
        '-t list set inet autosecure as_'*)
            if [[ $mode == partial && $6 == as_ssh6 ]]; then return 1; fi
            if [[ $mode != foreign || $6 != as_web4 ]]; then echo ' comment "autosecure:feed:v1"'; fi ;;
        'list chain inet autosecure as_'*) chain "${5#as_}" ;;
        '-f '*) cat "$2" >> "$work/batch" ;;
        *) die "unexpected nft operation: $*" ;;
    esac
}
apply() {
    : > "$work/log"; : > "$work/batch"
    nft_sync "$work/in" "$work/out"
    [[ $(grep -c '^-f ' "$work/log") == 1 ]]
    if grep -Eq 'delete|flush (chain|table|ruleset)' "$work/batch"; then exit 1; fi
}
DRY_RUN=1
nft_sync "$work/in" "$work/out" > "$work/preview"
[[ ! -e $work/log ]]
grep -Fq 'as_dst4 { 192.0.2.2 }' "$work/preview"
grep -Fq 'as_input ip6 saddr @as_web6 tcp dport { 80, 443 }' "$work/preview"
DRY_RUN=0
apply
[[ $(grep -c '^create set ' "$work/batch") == 8 ]]
[[ $(grep -c '^add rule ' "$work/batch") == 10 ]]
[[ $(grep -c '^add element ' "$work/batch") == 8 ]]
for v in 4 6; do
    proto=ip prefix=192.0.2.
    if [[ $v == 6 ]]; then proto=ip6 prefix=2001:db8::; fi
    grep -Fq "as_input $proto saddr @as_ssh$v tcp dport 22 counter drop" "$work/batch"
    grep -Fq "as_input $proto saddr @as_web$v tcp dport { 80, 443 } counter drop" "$work/batch"
    for pair in src:1 dst:2 ssh:22 web:80; do
        grep -Fxq "add element inet autosecure as_${pair%:*}$v { $prefix${pair#*:} }" "$work/batch"
    done
done
mode=base
apply
[[ $(grep -c '^create set ' "$work/batch") == 4 ]]
[[ $(grep -c '^add rule ' "$work/batch") == 4 ]]
[[ $(grep -c '^flush set ' "$work/batch") == 4 ]]
if grep -Eq 'create chain|add rule .* as_(forward|output)' "$work/batch"; then exit 1; fi
mode=existing EGF=0
apply
[[ $(grep -c '^flush set ' "$work/batch") == 8 ]]
if grep -Eq '^create|^add rule|^add element .* as_dst' "$work/batch"; then exit 1; fi
EGF=1
: > "$work/out"; : > "$work/ssh"; rm "$work/web"
apply
[[ $(grep -c '^flush set ' "$work/batch") == 8 ]]
[[ $(grep -c '^add element .* as_src' "$work/batch") == 2 ]]
[[ $(grep -c '^add element ' "$work/batch") == 2 ]]
for mode in foreign partial wrongport wronghook extra; do
    : > "$work/batch"
    if (nft_sync "$work/in" "$work/out") 2> "$work/error"; then die "unexpected success for $mode"; fi
    [[ ! -s $work/batch ]]
done
echo 'PASS: nft direction, service scope, opt-in, opt-out and ownership checks'
