# NixOS: AutoSecure with nftables

Import this directory from a pinned **full checkout**. Importing alone does
nothing. Enabling the module installs the checkout's `autosecure` CLI and
schedules live firewall changes. It does not enable nftables for you.

Use a host already running the NixOS nftables backend. Check `sudo nft list
tables` first: reserve `inet autosecure` exclusively for this CLI. Do not use
another updater, a cron job or a second firewall manager for that table.
The module rejects conflicting NixOS table declarations, global flushes,
raw `ruleset`/`rulesetFile` and `extraDeletions`. Use `networking.nftables.tables`
for other tables. Check external reload scripts separately.

```nix
# configuration.nix, with the repository checked out at ./autosecure
{
  imports = [ ./autosecure/integrations/nixos ];
  networking.nftables.enable = true;
  networking.nftables.flushRuleset = false;
  services.autosecure = {
    enable = true;
    enableIPv6 = true; # optional; defaults to IPv4 only
    exceptions = [ "192.0.2.10" "2001:db8::/48" ]; # replace with management addresses
  };
}
```

Review the [feed policy and preview instructions](../../README.md) before
switching. Include management networks and keep console access. Exceptions
are removed from feeds, not accepted by a separate firewall rule. They are
public in the Nix store. The service passes a regular store file directly
(the CLI rejects symlinks), **not** `/etc/autosecure/exceptions`. Manual
previews and rollback must use the same settings as the service.

The timer runs about 1–6 minutes after boot and daily with up to five minutes
of jitter. A missed run can trigger on activation. The oneshot waits for
`network-online.target` and `nftables.service`; feed filtering is not in
place at boot until a successful refresh. To apply changed exceptions now,
run `sudo systemctl start autosecure.service` after switching. Inspect with
`journalctl -u autosecure.service` and `sudo autosecure status --json`.

**Disable:** set `services.autosecure.enable = false;` and switch. This stops
future updates; it does not flush live rules or remove `/var/lib/autosecure`.
Reboot to clear the runtime table, or inspect `sudo nft list table inet
autosecure` and, **only if exclusively owned by AutoSecure**, run
`sudo nft delete table inet autosecure`. Never flush the entire ruleset.

**Test** from the repository root with `<nixpkgs>` configured (evaluated on
NixOS 26.05 modules; no deployment or live firewall access):

```sh
nix-instantiate --eval --strict integrations/nixos/test.nix
```
