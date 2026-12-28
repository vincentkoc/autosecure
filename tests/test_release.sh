#!/usr/bin/env bash
# Check the local build before signing. No downloads or installation required.
set -euo pipefail
tag=${1:?usage: bash tests/test_release.sh vX.Y.Z [output-directory]}
version=${tag#v}
cd "${2:-dist}"
sha256sum -c sha256sums.txt
archive=autosecure-$tag.tar.gz
tar -tzf "$archive" | grep -Fx "autosecure-$tag/man/autosecure.8"
for file in "autosecure_${version}_"{amd64,arm64}.deb "autosecure-$version-1."{x86_64,aarch64}.rpm; do
    test -s "$file"
done
if [[ $version == *-* ]]; then
    test "$(wc -l < sha256sums.txt)" -eq 5
    exit 0
fi

test "$(wc -l < sha256sums.txt)" -eq 8
hash=$(sha256sum "$archive" | cut -d ' ' -f1)
grep -Fq "sha256 = \"$hash\";" autosecure.nix
grep -Fq "version = \"$version\";" autosecure.nix
port=freebsd-port-$tag.tar.gz
tar -xOzf "$port" autosecure/distinfo | grep -Fx "SHA256 ($archive) = $hash"
tar -xOzf "$port" autosecure/distinfo | grep -Fx "SIZE ($archive) = $(stat -c %s "$archive")"

a=autosecure-$version-r0.apk
info=$(tar --warning=no-unknown-keyword --ignore-zeros -xOzf "$a" .PKGINFO)
grep -Fx 'arch = noarch' <<< "$info"
grep -Fx "pkgver = $version-r0" <<< "$info"
grep -Fx 'depend = nftables' <<< "$info"
tar --warning=no-unknown-keyword --ignore-zeros -tzf "$a" | grep -Fx 'usr/bin/autosecure'
