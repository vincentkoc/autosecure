#!/usr/bin/env bash
# Run from the repository root. Only writes local artifacts; never signs or publishes.
set -euo pipefail

tag=${1:?usage: bash scripts/build-release.sh vX.Y.Z [output-directory]}
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]] || { echo "Invalid release tag: $tag" >&2; exit 1; }
version=${tag#v}
dist=${2:-dist}
mkdir -p "$dist"
if [[ -n $(ls -A "$dist") ]]; then echo 'Use an empty output directory' >&2; exit 1; fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
name=autosecure-$tag
mkdir -p "$work/$name/man"
cp autosecure.sh README.md LICENSE.md "$work/$name/"
cp man/autosecure.8 "$work/$name/man/"
tar --owner=0 --group=0 --numeric-owner -czf "$dist/$name.tar.gz" -C "$work" "$name"

package() {
    local format=$1 arch=$2 filename=$3 bindir=/usr/local/bin
    if [[ $format == apk ]]; then bindir=/usr/bin; fi
    sed -e "s/__VERSION__/$version/g" -e "s/__ARCH__/$arch/g" -e "s|__BINDIR__|$bindir|g" \
        packaging/nfpm.yaml > "$work/nfpm.yaml"
    if [[ $format == apk ]]; then echo 'release: "0"' >> "$work/nfpm.yaml"; fi
    nfpm package --config "$work/nfpm.yaml" --packager "$format" --target "$dist/$filename"
}
for deb in amd64 arm64; do
    case $deb in
        amd64) rpm=x86_64 ;;
        arm64) rpm=aarch64 ;;
    esac
    package deb "$deb" "autosecure_${version}_${deb}.deb"
    package rpm "$rpm" "autosecure-$version-1.$rpm.rpm"
done

# Use stable tags for the native version conventions in apk and Ports.
if [[ $version != *-* ]]; then
    package apk noarch "autosecure-$version-r0.apk"
    archive=$dist/$name.tar.gz
    hash=$(sha256sum "$archive" | cut -d ' ' -f1)
    sed -e "s/@VERSION@/$version/g" -e "s/@SHA256@/$hash/g" packaging/autosecure.nix.in > "$dist/autosecure.nix"
    port=$work/autosecure
    mkdir "$port"
    sed "s/@VERSION@/$version/g" packaging/freebsd/Makefile.in > "$port/Makefile"
    cp packaging/freebsd/pkg-descr "$port/"
    {
        echo "TIMESTAMP = $(date +%s)"
        echo "SHA256 ($name.tar.gz) = $hash"
        echo "SIZE ($name.tar.gz) = $(stat -c %s "$archive")"
    } > "$port/distinfo"
    tar --owner=0 --group=0 --numeric-owner -czf "$dist/freebsd-port-$tag.tar.gz" -C "$work" autosecure
fi

# Only release downloads are in this fresh directory. Sign the manifest in CI.
(cd "$dist" && sha256sum -- * > sha256sums.txt)
