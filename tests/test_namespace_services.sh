#!/usr/bin/env bash
# Run ONLY in a fresh network namespace, never against the host firewall.
set -euo pipefail
cd "$(dirname "$0")/.."
self=$(readlink /proc/self/ns/net)
if init=$(readlink /proc/1/ns/net); then
    [[ -n $self && -n $init && $self != "$init" ]] || exit 1
fi
# Rootless Podman may not read PID 1's namespace symlink. Linux exposes
# the same proc net/dev inode to all processes in a given net namespace.
self_dev=$(stat -Lc '%d:%i' /proc/self/net/dev)
init_dev=$(stat -Lc '%d:%i' /proc/1/net/dev)
[[ -n $self_dev && -n $init_dev && $self_dev != "$init_dev" ]] || exit 1
[[ $(awk 'NR>2 {print $1}' /proc/self/net/dev) == lo: ]] || exit 1
tables=$(nft list tables)
[[ -z $tables ]] || exit 1
source ./autosecure.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
NFT_TABLE=autosecure_services_ci
EGF=1
nft create table inet "$NFT_TABLE"
nft "create set inet $NFT_TABLE unrelated { type ipv4_addr; }"
nft "add element inet $NFT_TABLE unrelated { 203.0.113.88 }"
nft add chain inet "$NFT_TABLE" sentinel
nft add rule inet "$NFT_TABLE" sentinel ip saddr @unrelated counter accept
nft -s list chain inet "$NFT_TABLE" sentinel > "$work/before"

printf '%s\n' 192.0.2.1 192.0.2.2 2001:db8::1 > "$work/in"
printf '%s\n' 192.0.2.2 2001:db8::1 > "$work/out"
sync_feeds() { nft_sync "$work/in" "$work/out"; }
dump() { nft -s list table inet "$NFT_TABLE"; }
sync_feeds
dump > "$work/base"
[[ $(grep -c 'set as_' "$work/base") == 4 ]]
[[ $(grep -c 'drop comment' "$work/base") == 6 ]]
[[ $(grep -Fc '192.0.2.1' "$work/base") == 1 ]]
[[ $(grep -Fc '192.0.2.2' "$work/base") == 2 ]]

printf '%s\n' 198.51.100.22 2001:db8::22 > "$work/ssh"
sync_feeds
dump > "$work/only-ssh"
[[ $(grep -c 'set as_' "$work/only-ssh") == 6 ]]
printf '%s\n' 198.51.100.80 2001:db8::80 > "$work/web"
sync_feeds
sync_feeds
dump > "$work/active"
[[ $(grep -c 'drop comment' "$work/active") == 10 ]]
nft -s list chain inet "$NFT_TABLE" as_input > "$work/input"
for family in 4 6; do
    grep -Fq "saddr @as_ssh$family tcp dport 22 counter drop" "$work/input"
    grep -Fq "saddr @as_web$family tcp dport { 80, 443 } counter drop" "$work/input"
done
for addr in 198.51.100.22 198.51.100.80 2001:db8::22 2001:db8::80; do
    [[ $(grep -Fc "$addr" "$work/active") == 1 ]]
done

# A failure at the end must not clear any sets, including optional pairs.
: > "$work/ssh"
: > "$work/out"
nft_plan "$work/in" refresh "$work/out" 'ssh web' > "$work/bad"
echo "flush set inet $NFT_TABLE missing" >> "$work/bad"
if nft -f "$work/bad" 2> "$work/error"; then exit 1; fi
dump | cmp - "$work/active"
sync_feeds
dump > "$work/web-only"
if grep -Eq '198\.51\.100\.22|2001:db8::22' "$work/web-only"; then exit 1; fi
grep -Fq '198.51.100.80' "$work/web-only"
[[ $(grep -Fc '192.0.2.2' "$work/web-only") == 1 ]]
rm "$work/web"
sync_feeds
dump > "$work/off"
if grep -Eq '198\.51\.100\.|2001:db8::80' "$work/off"; then exit 1; fi
[[ $(grep -c 'drop comment' "$work/off") == 10 ]]
grep -Fq 203.0.113.88 "$work/off"
nft -s list chain inet "$NFT_TABLE" sentinel | cmp - "$work/before"
echo 'PASS: isolated nft direction, independent service upgrades, rollback and opt-out'
