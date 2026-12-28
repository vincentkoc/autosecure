#!/bin/sh
# Explicit network/install test. Run only inside an empty disposable Alpine root.
set -eu
[ "${AUTOSECURE_ALPINE_TEST:-}" = 1 ] || { echo 'Set AUTOSECURE_ALPINE_TEST=1 in a disposable Alpine root' >&2; exit 1; }
test -f /etc/alpine-release
if apk info -e autosecure >/dev/null; then echo 'Expected a clean root' >&2; exit 1; fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sha256sum /etc/apk/repositories /etc/apk/keys/*.pub > "$work/before"
awk '/^## Alpine Linux$/ { alpine=1; next } /^```sh$/ && alpine { block=1; next } /^```$/ && block { exit } block' \
    "$(dirname "$0")/../docs/cloudsmith.md" > "$work/install.sh"
sh -e "$work/install.sh"
test "$(autosecure --version)" = 'autosecure 3.0.0'
apk info -e 'autosecure=3.0.0-r1'
sha256sum /etc/apk/repositories /etc/apk/keys/*.pub > "$work/after"
cmp "$work/before" "$work/after"
