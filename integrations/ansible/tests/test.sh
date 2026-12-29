#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export ANSIBLE_ROLES_PATH="$PWD/roles" ANSIBLE_HOME="$root/home" ANSIBLE_REMOTE_TEMP="$root/remote"
export ANSIBLE_LOCAL_TEMP="$root/local" ANSIBLE_NOCOLOR=1
printf '192.0.2.10 # management\n' > "$root/exceptions"
chmod 0600 "$root/exceptions"
# Run the real CLI with synthetic feeds. Never allow a non-preview invocation.
{
    printf '#!/usr/bin/env bash\nsource %q\n' "$PWD/../../autosecure.sh"
    printf 'STATE_DIR=%q\n' "$root/state"
    cat <<'SH'
[[ $* == '--dry-run -o /dev/null' && $AUTOSECURE_FIREWALL_BACKEND == nft ]] || exit 42
feed_sources() { echo 'et https://example.org/test'; }
fetch_feed() { echo '192.0.2.0/24' > "$2"; }
run "$@"
SH
} > "$root/fixture.sh"
chmod 0755 "$root/fixture.sh"
cat > "$root/play.yml" <<'YAML'
---
- hosts: localhost
  gather_facts: false
  become: false
  vars:
    ansible_facts:
      distribution: Debian
      service_mgr: systemd
    autosecure_source: '{{ playbook_dir }}/fixture.sh'
    autosecure_exceptions_file: '{{ playbook_dir }}/exceptions'
    autosecure_backend: nft
  roles:
    - autosecure
YAML
play() {
    ansible-playbook -i 'localhost,' -c local "$root/play.yml" "$@" > "$root/log" 2>&1
}
fail() { cat "$root/log"; exit 1; }
reject() {
    local reason=$1
    shift
    if play "$@"; then fail; fi
    grep -Fq "$reason" "$root/log" || fail
}
play || fail
grep -q 'changed=0' "$root/log" || fail
! grep -q 'Feed summary:' "$root/log" || fail
on='{"autosecure_enabled":true}'
apply='{"autosecure_enabled":true,"autosecure_apply":true}'
for flags in "-e $on" "--check -e $apply"; do
    read -ra args <<< "$flags"
    play "${args[@]}" || fail
    grep -q 'changed=0' "$root/log" || fail
    grep -q 'Feed summary: collected=1' "$root/log" || fail
    if grep -q 'Require the selected firewall tooling' "$root/log"; then fail; fi
done
reject 'autosecure_apply is boolean' -e "$on" -e autosecure_apply=true
reject 'autosecure_backend in' -e "$on" -e autosecure_backend=auto
reject 'service_mgr' -e "$on" -e '{"ansible_facts":{"distribution":"Ubuntu","service_mgr":"openrc"}}'
reject 'autosecure_exceptions_file is match' -e "$on" -e autosecure_exceptions_file=/tmp/%x
reject "'..' not in autosecure_exceptions_file" -e "$on" -e autosecure_exceptions_file=/etc/../tmp/x
printf 'bad-address\n' > "$root/exceptions"
reject 'cannot prepare networks' -e "$apply"
printf '192.0.2.10 # management\n' > "$root/exceptions"

# Exercise apply.yml (tooling check, root-owned mode check, copy, and unit templates)
# in a temporary directory without touching /etc/systemd/system or running systemd.
mkdir -p "$root/bin" "$root/install" "$root/systemd"
printf '#!/bin/sh\nexit 0\n' > "$root/bin/nft"
chmod 0755 "$root/bin/nft"
apply_extra=$(cat <<JSON
{"autosecure_enabled":true,"autosecure_apply":true,"autosecure_ipv6_enable":true,"autosecure_egf":false,"autosecure_optional_feeds":"ssh,cins","autosecure_firewalld_zone":"external","autosecure_install_path":"$root/install/autosecure-ansible","autosecure_systemd_dir":"$root/systemd","autosecure_manage_systemd":false}
JSON
)
if [[ $EUID == 0 ]]; then
    PATH="$root/bin:$PATH" play -e "$apply_extra" || fail
else
    podman unshare env PATH="$root/bin:$PATH" ANSIBLE_ROLES_PATH="$ANSIBLE_ROLES_PATH" \
        ANSIBLE_HOME="$ANSIBLE_HOME" ANSIBLE_REMOTE_TEMP="$ANSIBLE_REMOTE_TEMP" \
        ANSIBLE_LOCAL_TEMP="$ANSIBLE_LOCAL_TEMP" ANSIBLE_NOCOLOR=1 \
        ansible-playbook -i 'localhost,' -c local "$root/play.yml" -e "$apply_extra" > "$root/log" 2>&1 || fail
fi
test -x "$root/install/autosecure-ansible"
grep -Fxq 'Environment=AUTOSECURE_IPV6_ENABLE=1' "$root/systemd/autosecure-refresh.service"
grep -Fxq 'Environment=AUTOSECURE_EGF=0' "$root/systemd/autosecure-refresh.service"
grep -Fxq 'Environment=AUTOSECURE_OPTIONAL_FEEDS=ssh,cins' "$root/systemd/autosecure-refresh.service"
grep -Fxq "ExecStart=$root/install/autosecure-ansible -q" "$root/systemd/autosecure-refresh.service"
grep -Fxq 'OnUnitActiveSec=12h' "$root/systemd/autosecure-refresh.timer"
echo 'Ansible offline checks passed'
