# AutoSecure for Ansible

Use `roles/autosecure` on Debian or Ubuntu with systemd **after** configuring
one firewall. The role is off by default. It does not install a firewall,
change default policies, manage accounts or enable any other hardening role.
It runs the [CLI from this checkout](../../autosecure.sh), not a remote
installer or a potentially older package. Use a reviewed, pinned checkout.

## Prepare one host

- Use Ansible Core 2.19 or newer with gathered facts and privilege escalation.
  The host needs Bash, Python 3, jq, curl or wget, CA certificates and an
  existing active backend: `ufw`, `nft`, `iptables` or `firewalld`.
  Specify its **owner** (e.g. `ufw` for UFW, not its underlying nftables).
  There is no auto-detection. The role checks CLI availability on apply, not
  whether a firewall is active or its rules are suitable.
- Optional role variables mirror the CLI environment: `autosecure_ipv6_enable`
  (`false`), `autosecure_egf` (`true`), `autosecure_ipset_enable` (`false`),
  `autosecure_optional_feeds` (`''`), `autosecure_extra_feeds` (`''`), and
  `autosecure_firewalld_zone` (`public`).
- Keep console access. Put your actual SSH, bastion, VPN and recovery source
  addresses or networks in `/etc/autosecure/exceptions`, one IP or canonical
  CIDR per line. `#` comments are allowed. Use a root-owned regular file
  (mode `0600`) in a protected directory. Set `autosecure_exceptions_file`
  to use another absolute path. Exceptions subtract addresses from feeds;
  they do not grant access. The role never overwrites this file.
- Avoid competing refresh jobs. The CLI shares `/var/lib/autosecure` with
  manual and packaged runs. Review the [feed defaults](../../README.md),
  including outbound DROP rules and IPv4-only enforcement by default.

## Preview, then opt in

Run from this directory. In your own inventory, put the canary in
`autosecure_hosts` and set the following host variables (example only):

```yaml
autosecure_enabled: true
autosecure_backend: ufw
```

```sh
ansible-playbook -i inventory.yml example.yml --limit canary --check
```

With `autosecure_enabled: true`, both check mode and a normal run without
apply execute `--dry-run -o /dev/null`. This fetches feeds and validates
exceptions, shows diagnostics and discards the full rule plan. No persistent
files or units are installed. For full review, run the same CLI on the host
with `AUTOSECURE_FIREWALL_BACKEND=ufw ./autosecure.sh --dry-run`; specify
`AUTOSECURE_EXCEPTIONS_FILE` if overridden. Use `--diff` only after a successful
apply. A preview is not a frozen snapshot; future refreshes fetch again.

Only after review, explicitly authorize recurring live changes:

```sh
ansible-playbook -i inventory.yml example.yml --limit canary -e '{"autosecure_apply":true}'
```

Use real booleans, not strings. This reruns preview, requires a nonempty
validated exception list, installs `/usr/local/sbin/autosecure-ansible` and
starts `autosecure-refresh.timer`. The first apply occurs 5–10 minutes after
timer activation, then roughly every 12 hours. Repeating the play leaves
unchanged files and an active timer alone; it does not force an update.
Monitor `systemctl list-timers autosecure-refresh.timer`,
`sudo journalctl -u autosecure-refresh.service` and, after the first success,
`sudo /usr/local/sbin/autosecure-ansible status --json`.

## With DevSec

[example.yml](example.yml) can also run
[devsec.hardening.os_hardening](https://github.com/dev-sec/ansible-collection-hardening/tree/11.0.0/roles/os_hardening)
first. Install it with `ansible-galaxy collection install -r requirements.yml`
only if needed. Review your baseline separately: it can change accounts,
SSH access and kernel settings. The example opts out of DevSec's UFW defaults
and skips the entire baseline unless `devsec_baseline_approved: true` is set
outside check mode. That approval is independent of AutoSecure. For an
existing play, include `autosecure` alone after your baseline; if vendoring
the role separately set `autosecure_source` to the trusted controller-side
absolute path of this revision's `autosecure.sh`.

## Disable

Remove apply approval and set `autosecure_enabled: false`, then run
`sudo systemctl disable --now autosecure-refresh.timer` on the host.
A disabled role or preview is a no-op for existing schedules. Allow any
in-progress service to finish. Stopping the timer does **not** remove live
rules or restore prior policy. Review the managed objects with the firewall
owner before removal. Only nftables supports [CLI rollback](../../README.md),
and that restores the preceding confirmed feed, not an empty policy.

## Offline checks

Run `bash tests/test.sh` from this directory with Ansible Core and the CLI
prerequisites. It uses synthetic feeds, local test facts and no privilege
escalation. It neither starts systemd nor performs a live firewall update.
