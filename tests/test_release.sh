#!/usr/bin/env bash
# Check the local build before signing. No downloads or installation required.
set -euo pipefail
tag=${1:?usage: bash tests/test_release.sh vX.Y.Z [output-directory]}
version=${tag#v}
# The tap and signed Alpine repository use separate templates, not the nFPM packages.
root=$(dirname "$0")/..
grep -Eq '^[[:space:]]*depends_on "python3"$' "$root/.github/workflows/homebrew-tap.yml"
grep -Eq '^depends="([^" ]+ )*python3( |")' "$root/packaging/alpine/APKBUILD.in"
cd "${2:-dist}"
sha256sum -c sha256sums.txt
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive=autosecure-$tag.tar.gz
tar -tzf "$archive" | grep -Fx "autosecure-$tag/man/autosecure.8"
tar -xzf "$archive" -C "$work"
test "$(bash "$work/autosecure-$tag/autosecure.sh" --version)" = "autosecure $version"
for file in "autosecure_${version}_"{amd64,arm64}.deb "autosecure-$version-1."{x86_64,aarch64}.rpm; do
    test -s "$file"
    if [[ $file == *.deb ]]; then
        deps=$(dpkg-deb -f "$file" Depends)
        grep -Eq '(^|, *)python3(,|$)' <<< "$deps"
        grep -Eq '(^|, *)ca-certificates(,|$)' <<< "$deps"
        if grep -Eq '(^|, *)iptables(,|$)' <<< "$deps"; then echo 'unexpected hard iptables dependency' >&2; exit 1; fi
        debdir=$work/deb-${file%.deb}
        dpkg-deb -x "$file" "$debdir"
        test "$(bash "$debdir/usr/local/bin/autosecure" --version)" = "autosecure $version"
    elif command -v rpm >/dev/null; then
        rpm -qp --requires "$file" | grep -Fx python3
    fi
done
if [[ $version == *-* ]]; then
    test "$(wc -l < sha256sums.txt)" -eq 5
    exit 0
fi

test "$(wc -l < sha256sums.txt)" -eq 7
hash=$(sha256sum "$archive" | cut -d ' ' -f1)
size=$(wc -c < "$archive" | tr -d ' ')
grep -Fq "sha256 = \"$hash\";" autosecure.nix
grep -Fq "version = \"$version\";" autosecure.nix
grep -Eq 'lib\.makeBinPath \[[^]]* python3 ' autosecure.nix
port=freebsd-port-$tag.tar.gz
tar -xOzf "$port" autosecure/Makefile | grep -Fw 'python3:lang/python3'
tar -xOzf "$port" autosecure/distinfo | grep -Fx "SHA256 ($archive) = $hash"
tar -xOzf "$port" autosecure/distinfo | grep -Fx "SIZE ($archive) = $size"
