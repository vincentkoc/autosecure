#!/usr/bin/env bash
# Check the publisher contract with the same parser and coverage limits as refresh.
set -euo pipefail
# shellcheck source=autosecure.sh
source "$(dirname "$0")/../autosecure.sh"
[[ $# == 1 || $# == 2 ]] || die 'usage: bash scripts/check-feed.sh CANDIDATE [PREVIOUS]'
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/autosecure-check.XXXXXXXX")
trap cleanup EXIT

check_file() {
    [[ -f $1 && -r $1 ]] || die 'expected a readable local file'
    cat < "$1" > "$work/input"
    # The consumer accepts the first field and skips bad rows. Publishers
    # must not silently lose an address or widen a host into a network.
    python3 -I - "$work/input" <<'PY'
import ipaddress
import sys

with open(sys.argv[1], 'rb') as rows:
    for number, row in enumerate(rows, 1):
        value = row.strip(b' \t\r\n')
        if not value or value.startswith((b'#', b';')):
            continue
        try:
            if b'%' in value:
                raise ValueError
            ipaddress.ip_network(value.decode('ascii'), strict=True)
        except ValueError:
            sys.exit(f'line {number}: expected one IP or network-aligned CIDR')
PY
    parse_source custom "$work/input" || die 'empty or unsupported list'
    grep -Eq ' invalid=0$' "$work/stats" || die 'unsupported address syntax'
    networks check "$work" "${@:2}"
}

if [[ $# == 2 ]]; then
    mkdir "$work/baseline"
    work=$work/baseline check_file "$2"
    check_file "$1" compare
else
    check_file "$1"
fi
cat "$work/stats"
