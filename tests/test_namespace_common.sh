#!/usr/bin/env bash
# Shared by tests/test_namespace*.sh, not an entry point.
set -euo pipefail
export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin"
source ./autosecure.sh

# Podman may not allow readlink on PID 1's namespace. The net/dev inode
# identifies the network namespace even in a rootless user namespace.
[[ $(uname -s) == Linux && $EUID == 0 ]] || die 'run in a fresh Linux network namespace'
self_ns=$(readlink /proc/self/ns/net)
if init_ns=$(readlink /proc/1/ns/net); then
    [[ -n $init_ns && $self_ns != "$init_ns" ]] || die 'shared network namespace'
fi
self_dev=$(stat -Lc '%d:%i' /proc/self/net/dev)
init_dev=$(stat -Lc '%d:%i' /proc/1/net/dev)
[[ -n $self_dev && -n $init_dev && $self_dev != "$init_dev" ]] || die 'shared network namespace'
interfaces=$(awk 'NR>2 {print $1}' /proc/self/net/dev)
[[ $interfaces == lo: ]] || die 'expected only loopback'
nft_tables=$(nft list tables)
[[ -z $nft_tables ]] || die 'expected an empty firewall'

umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export XTABLES_LOCKFILE="$work/xtables.lock"
EGF=1

reject_batch() {
    # Check the plan first. Exclusive creation of our existing table then
    # reaches the kernel (EEXIST), unlike a reference to an unknown set.
    nft -c -f "$1"
    echo "create table inet $NFT_TABLE" >> "$1"
    if nft -f "$1" 2> "$work/error"; then die 'expected transaction rejection'; fi
    grep -Fq 'Could not process rule: File exists' "$work/error" || {
        cat "$work/error" >&2
        die 'expected kernel EEXIST'
    }
}
