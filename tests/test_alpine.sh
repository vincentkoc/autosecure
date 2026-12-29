#!/bin/sh
# Explicit network/install test. Run only inside an empty disposable Alpine root.
set -eu
[ "${AUTOSECURE_ALPINE_TEST:-}" = 1 ] || { echo 'Set AUTOSECURE_ALPINE_TEST=1 in a disposable Alpine root' >&2; exit 1; }
test -f /etc/alpine-release
if apk info -e autosecure >/dev/null; then echo 'Expected a clean root' >&2; exit 1; fi
doc="$(dirname "$0")/../docs/cloudsmith.md"
version="${AUTOSECURE_ALPINE_VERSION:-$(awk '/^## Alpine Linux [0-9]+\.[0-9]+\.[0-9]+$/ { print $4; exit }' "$doc")}"
revision="${AUTOSECURE_ALPINE_REVISION:-1}"
[ -n "$version" ] || { echo 'Could not locate Alpine Linux release heading in docs/cloudsmith.md' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sha256sum /etc/apk/repositories /etc/apk/keys/*.pub > "$work/before"
awk -v heading="## Alpine Linux $version" '
    $0 == heading { alpine=1; next }
    /^```sh$/ && alpine { block=1; next }
    /^```$/ && block { exit }
    block
' "$doc" > "$work/install.sh"
test -s "$work/install.sh"
sh -e "$work/install.sh"
test "$(autosecure --version)" = "autosecure $version"
apk info -e "autosecure=${version}-r${revision}"
sha256sum /etc/apk/repositories /etc/apk/keys/*.pub > "$work/after"
cmp "$work/before" "$work/after"
