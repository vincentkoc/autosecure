<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Automatic IP blocking from public threat feeds and blocklists for Linux, macOS and BSD.</strong>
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

## Why Autosecure?

Threat feeds and blocklists are useful, but manually translating them into firewall rules is repetitive and fragile. Autosecure handles downloading, parsing, validation and rule refreshes in one script. It supports `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD and FreeBSD) and `ipfw` (FreeBSD).

I started with [David Cowgill’s Spamhaus script](https://github.com/cowgill/spamhaus) and the work of its contributors. The original script hasn’t had a commit in over 10 years. I’ve since extended Autosecure beyond that first script and rewritten it to support more feeds and firewalls.

I wanted something lightweight I could set up once and let cron run every day. Autosecure manages its own blocklist, so it’s designed to leave your existing firewall rules alone. Preview the rules, check the first run, then set it and forget it.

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
<summary>Alpine Linux, Nix and FreeBSD (stable release downloads)</summary>

Look for these files on the [release page](https://github.com/vincentkoc/autosecure/releases). Older releases don’t have them. Installing a package doesn’t schedule a job or apply any rules.

**Verify before installing.** Download the files you need along with `sha256sums.txt`, `sha256sums.txt.sig` and `sha256sums.txt.pem` into an empty directory. For a tag build, set `TAG` to the release tag and run:

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Only continue if the signature is valid. Use `sha256sum` (`sha256 -q` on FreeBSD) on each package or recipe and compare its hash and filename with the signed manifest. For manual builds verify the actual workflow ref instead of assuming a tag build.

**Alpine:** the `noarch` APK uses Bash, curl and nftables. This is a local package, not an Alpine repository package. After verifying the signed checksums above, install just that file as root (`--allow-untrusted` applies to this command because there’s no Alpine repository signature):

```sh
apk add --allow-untrusted "./autosecure-${TAG#v}-r0.apk"
```

**Nix on Linux:** download `autosecure.nix`. It fetches the exact release archive by SHA-256 and includes the tools for nftables. With `<nixpkgs>` configured:

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** download `freebsd-port-${TAG}.tar.gz`. This is a local port, not a prebuilt `pkg`. With an up-to-date Ports tree, extract it in an empty directory and build the package:

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

Use `pkg add` on the resulting package. Choose `ipfw` or set up a `pf` anchor before your first run.

</details>

<details>
<summary>Script only</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

## What You Get

- Eight public feeds, plus your own HTTPS lists
- IPv4 and optional IPv6 filtering, with `ipset` support for larger lists
- A dry run to see what would change before applying anything
- Quiet cron runs and a cached list if all downloads fail

<details>
<summary>Current feed sources</summary>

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

</details>

## Preview and refresh

Use Bash, awk, a current curl or wget, and the CLI for your selected firewall. Firewalld and UFW also use the Python 3 standard library to combine overlapping networks. Use trusted HTTPS feeds only. Read each provider's terms before redistributing its data.

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

A preview does not probe existing firewall objects, modify the cache or run firewall commands. It illustrates initial setup and refresh, not an executable script. Without `-o`, the command prints a private temporary report path.

## Configuration

Pin a backend on machines with multiple firewall managers. `auto` prefers pf on Darwin/OpenBSD, ipfw on FreeBSD if available, and nft on Linux. `AUTOSECURE_EGF=1` enables destination filtering where supported. IPv6 is opt-in; explicitly retire old ip6tables hooks before disabling IPv6 management.

<details>
<summary>Environment variables</summary>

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

</details>

<details>
<summary>Choose a firewall backend</summary>

Use `AUTOSECURE_FIREWALL_BACKEND` to override automatic selection. For example:

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### Scheduled Updates via Cron

After a successful manual run, use `sudo crontab -e` and pick the example for your installation. These run at 3 am each day. Keep any custom table name you used during migration.

<details>
<summary>Linux (APT/RPM/package install)</summary>

Replace `nft` with the backend you tested.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS (Homebrew install)</summary>

On Intel Macs, replace `/opt/homebrew` with `/usr/local`. Configure your pf anchor first.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /opt/homebrew/bin/autosecure -q
```

</details>

<details>
<summary>Script-only install (any OS)</summary>

Use the full path to your script and make sure Bash is on cron’s PATH.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

## Ownership and migration

Reserve the names below. Do not store manual bans or third-party decisions in feed sets. Check your administrative access path and have a recovery console before applying firewall changes.

### Existing nftables installations

1. Stop only the old Autosecure cron job during migration. Inspect `sudo nft -a list table inet autosecure`. If `bad_ipv4` or `bad_ipv6` exist, the script stops instead of guessing who owns them.
2. To stage a replacement alongside old rules, use a distinct unused name, e.g. `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`. Verify its hooks and contents with `sudo nft list table inet autosecure_feeds` and repeat the refresh.
3. Keep that same `NFT_TABLE` setting in cron. Retire only verified legacy rules and sets through your firewall manager. Old rules remain effective until retired. Do not delete a shared table or flush the ruleset.

## Troubleshooting

<details>
<summary>Downloads, cache and overlapping cron jobs</summary>

A successful apply publishes `/var/lib/autosecure/blocked_ips.txt`. Partial downloads use the valid sources that responded. With no usable entries, the last cache is revalidated; without a valid cache the command stops before changing rules. Preserve the state directory, including ownership records. Serialize firewall writers. If interrupted, confirm no job is active before removing a stale empty `refresh.lock` directory.

</details>

<details>
<summary>nftables (Linux)</summary>

Requires named set comments and interval auto-merge. In `inet autosecure`, the `as_input`, `as_forward` and `as_output` hooks reference `as_src4`, `as_src6`, `as_dst4` and `as_dst6`. Initial creation uses exclusive object creation. Refresh checks the ownership comments and hooks, then replaces only set elements in one `nft -f` transaction. No table or chain is flushed. Dormant tables are refused. Empty destination sets disable egress. A rejected batch leaves the previous kernel state intact.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) and ip6tables (IPv6)</summary>

Reserve `Autosecure`, `AutosecureAct`, their unconditional jumps, and optionally `AutosecureV4` / `AutosecureV6` ipsets. Uses `iptables-restore --noflush` and a staging swap for ipset; IPv4 and IPv6 commit separately. Existing jumps keep their positions. Verify ordering against any terminal accept rules.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Reserve the generated `as…` sets in the public zone and the HOST-to-public egress policy. Initial permanent configuration requires operator activation: the script exits nonzero instead of reloading the entire firewall. Review pending changes, arrange a controlled reload and rerun. It then reconciles runtime and permanent entries. Inspect unexpected entries or an interrupted sync manually.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

Requires active UFW with numbered status, prepend and comment support. Existing addresses, including manual allows, take precedence. Only exact rules with the installation's own tag are eligible for expiration. Neither UFW nor firewalld updates are atomic. Older untagged rules are not adopted. Audit those separately. Prefer nft or ipset for large feeds.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD and FreeBSD)</summary>

Enable PF and configure a dedicated `anchor "autosecure"` in the active ruleset first. The script loads only this anchor and replaces `autosecure_bad_hosts`; it never edits or reloads the global configuration. See `pfctl -a autosecure -s rules`.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

Reserve the `# BEGIN AUTOSECURE` / `# END AUTOSECURE` block of the existing deny file. CSF reloads its configuration with `csf -r`. CSF controls filtering direction.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Reserve the configured table and rule slot. A staging table is swapped into place. Unknown slot occupants stop setup. No rule number is deleted; explicitly retire an old outbound rule before disabling egress.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## Optional: run alongside CrowdSec

Autosecure refreshes public IP feeds on a schedule. [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) can act between refreshes using local logs and time-limited decisions. **Neither product needs write access to the other's lists.** Autosecure does not install, query or configure CrowdSec, and needs no API key.

<details>
<summary>Running both on the same machine</summary>

1. Pin `AUTOSECURE_FIREWALL_BACKEND=nft` for the feed job. Keep the `inet autosecure` feed sets reserved for Autosecure.
2. If you already run the CrowdSec firewall bouncer, leave it in managed mode with its own tables (typically `ip crowdsec` and `ip6 crowdsec6`). If using [set-only mode](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables), provision separate timeout sets and hooks using CrowdSec's instructions. Never point the bouncer at `as_src4`, `as_dst4`, `as_src6` or `as_dst6`.
3. Check `sudo cscli decisions list`, `sudo nft list tables` and `sudo nft list table inet autosecure` before and after a normal refresh. The bouncer's tables and timeouts should remain independent. A shared address stays blocked until **both** sources clear it. Do not append expiring decisions to the feed cache.

For example, a web-log scenario can issue a temporary decision for activity not seen on yesterday's lists. Behind a CDN, enforce verified client decisions at a compatible reverse proxy rather than blocking the shared proxy IP at the origin. An IP feed does not identify an AI framework or stop misuse of a valid account.

</details>

## License and history

<details>
<summary>MIT, previous releases and contributors</summary>

The replacement runtime and project-owned material in this revision use the [MIT license](LICENSE.md). Earlier releases retain their original licenses, including [the previous GPLv3 source](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). The project grew from [David Cowgill's spamhaus script](https://github.com/cowgill/spamhaus); historical contributors include David Cowgill, Volkan, Anasxrt and 0xh3xa. This release replaces the historical implementation rather than granting new rights to their contributions. External feed data, tools and the attributed Contributor Covenant retain their own terms.

</details>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). `make test` uses mocks. `make validate` also runs ShellCheck and checks network feeds. CI runs the kernel test only in a disposable network namespace.

---

Made with 💙 by <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="LICENSE.md">MIT</a>
