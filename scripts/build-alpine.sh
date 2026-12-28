#!/bin/sh
# Run in a disposable Alpine build root. Only the signed files and public key leave it.
set -eu
version=${1:?usage: build-alpine.sh VERSION REVISION SOURCE OUTPUT}
revision=${2:?missing APK revision}
source_file=${3:?missing verified source archive}
out=${4:?use a new output directory}
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || exit 1
case "$version$revision" in *[!0-9.]*) exit 1 ;; esac
case "$revision" in *[!0-9]*) exit 1 ;; esac
mkdir "$out"
out=$(realpath "$out")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
key=autosecure-$version-r$revision.rsa
pkg=autosecure-$version-r$revision.apk
export PACKAGER_PRIVKEY="$work/$key" PACKAGER_PUBKEY="$work/$key.pub"
export PACKAGER='Vincent Koc <vincentkoc@ieee.org>'
export REPODEST="$work/packages" sigtype=RSA256
openssl genrsa -out "$PACKAGER_PRIVKEY" 3072
openssl rsa -in "$PACKAGER_PRIVKEY" -pubout -out "$PACKAGER_PUBKEY"
mkdir -p "$work/release/autosecure" "$work/keys"
cp "$PACKAGER_PUBKEY" "$work/keys/"
cp "$source_file" "$work/release/autosecure/autosecure-v$version.tar.gz"
digest=$(sha512sum "$work/release/autosecure/autosecure-v$version.tar.gz" | cut -d' ' -f1)
sed -e "s/@VERSION@/$version/g" -e "s/@REVISION@/$revision/g" -e "s/@SHA512@/$digest/g" \
    "$(dirname "$0")/../packaging/alpine/APKBUILD.in" > "$work/release/autosecure/APKBUILD"
cd "$work/release/autosecure"
TAR_OPTIONS=--no-same-owner abuild -F -d clean fetch verify unpack
abuild -F -d prepare build rootpkg
cd "$REPODEST/release/$(apk --print-arch)"
apk --keys-dir "$work/keys" verify "$pkg"
apk --keys-dir "$work/keys" index --no-warnings -o APKINDEX.tar.gz "$pkg"
abuild-sign -t RSA256 -k "$PACKAGER_PRIVKEY" -p "$PACKAGER_PUBKEY" APKINDEX.tar.gz
apk --keys-dir "$work/keys" verify APKINDEX.tar.gz
cp "$pkg" APKINDEX.tar.gz "$PACKAGER_PUBKEY" "$out/"
