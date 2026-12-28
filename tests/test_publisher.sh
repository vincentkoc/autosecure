#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
check() { bash scripts/check-feed.sh "$root/candidate" "$@"; }
reject() {
    if check "$@" > "$root/log" 2>&1; then echo 'Accepted invalid feed' >&2; exit 1; fi
}
printf '# exported\r\n; comment\r\n192.0.2.0/24\r\n2001:db8::7\r\n' > "$root/candidate"
check | grep -Fx 'parsed=2, valid=2, invalid=0'
cp "$root/candidate" "$root/old"
check "$root/old"
for row in '198.51.100.1 198.51.100.2' '192.0.2.3/24' '::/0' '10.0.0.0/8' 'invalid' 'fe80::1%eth0' '192.0.2.1/032'; do
    printf '192.0.2.1\n%s\n' "$row" > "$root/candidate"
    reject
done
printf '# empty\n' > "$root/candidate"
reject
printf '198.51.0.0/16\n' > "$root/candidate"
check
reject "$root/old"
grep -F 'unexpected IPv4 coverage change' "$root/log"
echo 'PASS: offline publisher checks'
