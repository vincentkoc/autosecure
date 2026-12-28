<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Public threat-feed and blocklists to automatic IP blocking for Linux and macOS firewalls.</strong>
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/actions/workflows/validation.yml"><img src="https://github.com/vincentkoc/autosecure/actions/workflows/validation.yml/badge.svg" alt="Validation"></a>
  <a href="https://github.com/vincentkoc/autosecure/releases"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure" alt="Release"></a>
  <a href="https://github.com/vincentkoc/autosecure/blob/master/LICENSE.md"><img src="https://img.shields.io/github/license/vincentkoc/autosecure" alt="License"></a>
  <img src="https://img.shields.io/badge/platform-linux%20%7C%20macOS-blue" alt="Platform">
</p>

<p align="center">
  <img src="screenshot.png" alt="Autosecure Demo"/>
</p>

AutoSecure is a standalone Bash script. It downloads public blocklists, checks IP addresses and CIDRs, and refreshes the feed objects for one firewall. Run it manually or from cron. No background service is required.

**Upgrading?** Read [ownership and migration](#ownership-and-migration) before the first apply. The script will not erase a table to take it over. Older releases and distribution packages may still use the earlier runtime.

## Install Autosecure Package

<details>
<summary>Homebrew (macOS)</summary>

```bash
brew tap vincentkoc/tap
brew install autosecure
```

</details>

<details>
<summary>APT (Debian/Ubuntu)</summary>

```bash
curl -1sLf 'https://dl.cloudsmith.io/public/vincentkoc/autosecure/setup.deb.sh' | sudo -E bash
sudo apt-get update
sudo apt-get install autosecure
```

</details>

<details>
<summary>RPM (RHEL/Fedora)</summary>

```bash
curl -1sLf 'https://dl.cloudsmith.io/public/vincentkoc/autosecure/setup.rpm.sh' | sudo -E bash
sudo dnf install autosecure
```

</details>

<details>
<summary>Script only</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

## Current Feed Sources

- `https://www.spamhaus.org/drop/drop.txt` (Spamhaus DROP; now includes former EDROP entries)
- `https://www.spamhaus.org/drop/dropv6.txt` (Spamhaus IPv6 DROP)
- `https://feeds.dshield.org/block.txt` (SANS ISC / DShield Top Attackers)
- `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` (Emerging Threats Compromised IPs)
- `https://lists.blocklist.de/lists/strongips.txt` (Blocklist.de Strong IPs — repeat attackers)
- `https://www.binarydefense.com/banlist.txt` (Binary Defense Systems Artillery Banlist)
- `https://blocklist.greensnow.co/greensnow.txt` (GreenSnow Attack Blocklist)
- `https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt` (IPsum Level 5 — 5+ feed consensus)

Additional URLs to parse can be passed in using the environment variable `AUTOSECURE_EXTRA_FEEDS` as comma-separated strings. Deprecated or frozen feeds (`Spamhaus EDROP`, `Feodo Tracker`, `AlienVault`, and `ZeusTracker`) have been removed.

If you want to discover more sources, see: [threatfeeds.io](https://threatfeeds.io/)

## Preview and refresh

Use Bash, awk, a current curl or wget, and the CLI for your selected firewall. Firewalld and UFW also use the Python 3 standard library to combine overlapping networks. Use trusted HTTPS feeds only. Read each provider's terms before redistributing its data.

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

A preview does not probe existing firewall objects, modify the cache or run firewall commands. It illustrates initial setup and refresh, not an executable script. Without `-o`, the command prints a private temporary report path. To schedule a daily refresh after a successful manual run, add this to root's crontab (adjust the executable and PATH for your installation):

```cron
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

A successful apply publishes `/var/lib/autosecure/blocked_ips.txt`. Partial downloads use the valid sources that responded. With no usable entries, the last cache is revalidated; without a valid cache the command stops before changing rules. Preserve the state directory, including ownership records. Serialize firewall writers. If interrupted, confirm no job is active before removing a stale empty `refresh.lock` directory.

## Configuration

### Environment variables

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (default: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (default: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (default: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (default: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (default: `0`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>`
- `AUTOSECURE_EGF=0|1` (default: `1`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (default: `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (default: `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (default: `100`)

Pin a backend on machines with multiple firewall managers. `auto` prefers pf on Darwin/OpenBSD, ipfw on FreeBSD if available, and nft on Linux. `AUTOSECURE_EGF=1` enables destination filtering where supported. IPv6 is opt-in; explicitly retire old ip6tables hooks before disabling IPv6 management.

## Ownership and migration

Reserve the names below. Do not store manual bans or third-party decisions in feed sets. Check your administrative access path and have a recovery console before applying firewall changes.

- **nftables**: requires named set comments and interval auto-merge. In `inet autosecure`, the `as_input`, `as_forward` and `as_output` hooks reference `as_src4`, `as_src6`, `as_dst4` and `as_dst6`. Initial creation uses exclusive object creation. Refresh checks the ownership comments and hooks, then replaces only set elements in one `nft -f` transaction. No table or chain is flushed. Dormant tables are refused. Empty destination sets disable egress. A rejected batch leaves the previous kernel state intact.
- **iptables**: reserve `Autosecure`, `AutosecureAct`, their unconditional jumps, and optionally `AutosecureV4` / `AutosecureV6` ipsets. Uses `iptables-restore --noflush` and a staging swap for ipset; IPv4 and IPv6 commit separately. Existing jumps keep their positions. Verify ordering against any terminal accept rules.
- **firewalld**: reserve the generated `as…` sets in the public zone and the HOST-to-public egress policy. Initial permanent configuration requires operator activation: the script exits nonzero instead of reloading the entire firewall. Review pending changes, arrange a controlled reload and rerun. It then reconciles runtime and permanent entries. Inspect unexpected entries or an interrupted sync manually.
- **UFW**: requires active UFW with numbered status, prepend and comment support. Existing addresses, including manual allows, take precedence. Only exact rules with the installation's own tag are eligible for expiration. Neither UFW nor firewalld updates are atomic. Older untagged rules are not adopted. Audit those separately. Prefer nft or ipset for large feeds.
- **pf**: enable PF and configure a dedicated `anchor "autosecure"` in the active ruleset first. The script loads only this anchor and replaces `autosecure_bad_hosts`; it never edits or reloads the global configuration. See `pfctl -a autosecure -s rules`.
- **CSF**: reserve the `# BEGIN AUTOSECURE` / `# END AUTOSECURE` block of the existing deny file. CSF reloads its configuration with `csf -r`. CSF controls filtering direction.
- **FreeBSD ipfw**: reserve the configured table and rule slot. A staging table is swapped into place. Unknown slot occupants stop setup. No rule number is deleted; explicitly retire an old outbound rule before disabling egress.

### Existing nftables installations

1. Stop only the old AutoSecure cron job during migration. Inspect `sudo nft -a list table inet autosecure`. If `bad_ipv4` or `bad_ipv6` exist, the script stops instead of guessing who owns them.
2. To stage a replacement alongside old rules, use a distinct unused name, e.g. `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`. Verify its hooks and contents with `sudo nft list table inet autosecure_feeds` and repeat the refresh.
3. Keep that same `NFT_TABLE` setting in cron. Retire only verified legacy rules and sets through your firewall manager. Old rules remain effective until retired. Do not delete a shared table or flush the ruleset.

## Optional: run alongside CrowdSec

AutoSecure refreshes public IP feeds on a schedule. [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) can act between refreshes using local logs and time-limited decisions. **Neither product needs write access to the other's lists.** AutoSecure does not install, query or configure CrowdSec, and needs no API key.

1. Pin `AUTOSECURE_FIREWALL_BACKEND=nft` for the feed job. Keep the `inet autosecure` feed sets reserved for AutoSecure.
2. If you already run the CrowdSec firewall bouncer, leave it in managed mode with its own tables (typically `ip crowdsec` and `ip6 crowdsec6`). If using [set-only mode](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables), provision separate timeout sets and hooks using CrowdSec's instructions. Never point the bouncer at `as_src4`, `as_dst4`, `as_src6` or `as_dst6`.
3. Check `sudo cscli decisions list`, `sudo nft list tables` and `sudo nft list table inet autosecure` before and after a normal refresh. The bouncer's tables and timeouts should remain independent. A shared address stays blocked until **both** sources clear it. Do not append expiring decisions to the feed cache.

For example, a web-log scenario can issue a temporary decision for activity not seen on yesterday's lists. Behind a CDN, enforce verified client decisions at a compatible reverse proxy rather than blocking the shared proxy IP at the origin. An IP feed does not identify an AI framework or stop misuse of a valid account.

## License and history

The replacement runtime and project-owned material in this revision use the [MIT license](LICENSE.md). Earlier releases retain their original licenses, including [the previous GPLv3 source](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). The project grew from [David Cowgill's spamhaus script](https://github.com/cowgill/spamhaus); historical contributors include David Cowgill, Volkan, Anasxrt and 0xh3xa. This release replaces the historical implementation rather than granting new rights to their contributions. External feed data, tools and the attributed Contributor Covenant retain their own terms.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). `make test` uses mocks. `make validate` also runs ShellCheck and checks network feeds. CI runs the kernel test only in a disposable network namespace.
