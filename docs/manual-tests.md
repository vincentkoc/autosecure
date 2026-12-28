# Manual firewall regression tests

These scripts **write real firewall state**. They are not part of `make test`,
`make validate` or CI. They source the checkout's backend functions and use
local documentation addresses, not remote feeds. Review the checkout first.
Never run against a host firewall, a shared namespace or a persistent guest.

## Linux: one fresh network namespace per command

From the repository root, use an unprivileged account with working rootless
Podman, `unshare`, `nft`, and (for the third test) `iptables`, `ip6tables`
and both restore commands. For the history test install Python 3, jq and curl or wget. No running firewall service is needed.

```sh
podman unshare unshare -n -- bash tests/test_namespace.sh
podman unshare unshare -n -- bash tests/test_namespace_services.sh
podman unshare unshare -n -- bash tests/test_namespace_iptables.sh
podman unshare unshare -n -- bash tests/test_namespace_history.sh
```

Podman supplies a user namespace; **the second `unshare -n` is essential**.
The common guard compares network namespaces with PID 1 (including procfs
`net/dev` inodes when PID 1's namespace symlink is unreadable), requires only
loopback and rejects existing nft tables. The xtables test also checks both
filter tables and uses a private lock file. These checks cannot prove exclusive
use of an arbitrary namespace. Never reuse one or bypass a failed guard.
The kernel discards the test firewall when the namespace exits.

- The first two nft tests validate the refresh plan, append an exclusive create of an
  existing table, require a kernel `EEXIST` diagnostic and compare the previous
  ruleset after rejection. They also check unrelated objects, direction and
  optional SSH/web set upgrades and withdrawal.
- The xtables test checks IPv4 and IPv6 restore without ipset, legacy hook
  migration, exact jump deduplication, preservation of conditional jumps and
  unrelated chains, a repeated refresh, and disabling egress.

- The history test applies two fixture generations, explains addresses, compares
  a read-only preview and verifies rollback, exception changes and live drift.

## Native guests: snapshot, test, discard

Use a **disposable, offline VM** with console access and a private copy of the
reviewed checkout. Start from a clean snapshot with the firewall already
configured, no other firewall writers and no shared service dependencies.
Use Bash and the native tools inside the guest. Run the relevant command from
the repository root in a guest root shell only. The explicit opt-in and VM
checks are safeguards, not proof that the VM is disposable.

### macOS PF

Use an Apple Virtualization guest (`hw.model` starts with `VirtualMac`). PF
must already be enabled. The active main ruleset must reference a dedicated,
empty `anchor "autosecure_manual"` with no child anchors, rules or tables.
Reserve `autosecure_bad_hosts` and `autosecure_bad_dst` for this anchor alone.
The script never enables PF or reloads the main ruleset.

```sh
AUTOSECURE_DISPOSABLE_VM=macos-pf bash tests/manual/test_pf.sh
```

### FreeBSD ipfw

Use a detected VM (`kern.vm_guest` is not `none`), not a jail. Require active
ipfw, no existing tables, and an unused rule number `61234`. Reserve that slot,
`as_manual`, `as_manual_out` and the backend's temporary `as_*` staging names.

```sh
AUTOSECURE_DISPOSABLE_VM=freebsd-ipfw bash tests/manual/test_ipfw.sh
```

Each native check installs distinct inbound and outbound entries, refreshes
with a new inbound address and an empty outbound list, and compares the
resulting tables, directional rules and unrelated rules. These are state
checks, not packet delivery tests. Updates are not atomic across both tables.
**Discard or revert the whole guest after success, failure or interruption.**
The tests remove only scratch files; they deliberately leave test rules and
tables in the guest rather than risk deleting unrelated objects. Do not flush
a firewall or remove a rule number to retry.
