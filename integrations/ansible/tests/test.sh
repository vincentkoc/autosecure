#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export ANSIBLE_ROLES_PATH="$PWD/roles" ANSIBLE_HOME="$root/home" ANSIBLE_REMOTE_TEMP="$root/remote"
export ANSIBLE_LOCAL_TEMP="$root/local" ANSIBLE_NOCOLOR=1
printf '192.0.2.10 # management\n' > "$root/exceptions"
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
printf 'bad-address\n' > "$root/exceptions"
reject 'cannot prepare networks' -e "$apply"
echo 'Ansible offline checks passed'
