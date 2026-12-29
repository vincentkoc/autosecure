<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Automatically block malicious IPs using public threat feeds</strong><br>
  Linux · macOS · BSD
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="Latest release"></a>
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="License: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux, macOS and BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="5 default feeds"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 firewall backends"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="Sponsor Vincent Koc on GitHub"></a>
</p>

<div align="center">

**English** · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="screenshot.png" alt="Autosecure Demo"/>
</p>

## Why Autosecure?

Threat feeds and blocklists are useful, but manually translating them into firewall rules is repetitive and fragile. Autosecure handles downloading, parsing, validation and rule refreshes in one script. It supports `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD and FreeBSD) and `ipfw` (FreeBSD).

I include five feeds from some of the world’s most popular IP blocklists, including Spamhaus DROP, Blocklist.de and IPsum. You can also add your own HTTPS lists with `AUTOSECURE_EXTRA_FEEDS`.

I wanted something lightweight I could set up once and let cron run every day. Autosecure manages its own blocklist, so it’s designed to leave your existing firewall rules alone. Preview the rules, check the first run, then set it and forget it.

**Upgrading?** Read [ownership and migration](#ownership-and-migration) before the first apply. The script will not erase a table to take it over. Older releases and distribution packages may still use the earlier runtime.

## Install Autosecure Package

[Signed Cloudsmith packages and verification](docs/cloudsmith.md) · [GitHub release downloads](https://github.com/vincentkoc/autosecure/releases/latest). Check the version in your package manager: a GitHub release does not mean the same version has reached every registry.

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

**Verify before installing.** For [v3.2.0](https://github.com/vincentkoc/autosecure/releases/tag/v3.2.0), download the files from GitHub or use the [signed Cloudsmith instructions](docs/cloudsmith.md). This manual release has no Actions/Sigstore certificate. For GitHub downloads, open the [checksum commit](https://github.com/vincentkoc/autosecure/commit/4285940b816c60bf79c39aa2de96a6c274d7b87e), check GitHub’s **Verified** signature and confirm its parent is the tagged commit. Compare `sha256sums.txt` byte for byte with that commit’s manifest. Run `sha256sum -c --ignore-missing sha256sums.txt` on Linux and check that **each** file you need is listed and passes. On FreeBSD, compare `sha256 -q filename` with the manifest.

**For releases signed by GitHub Actions:** Download the files you need along with `sha256sums.txt`, `sha256sums.txt.sig` and `sha256sums.txt.pem` into an empty directory. For a tag build, set `TAG` to the release tag and run:

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Only continue if the signature is valid. Use `sha256sum` (`sha256 -q` on FreeBSD) on each package or recipe and compare its hash and filename with the signed manifest. For manual builds verify the actual workflow ref instead of assuming a tag build.

**Alpine:** [install the signed Alpine package](docs/cloudsmith.md#alpine-linux-320). The APK and index are both signed and served from the versioned Cloudsmith repository.

**Nix on Linux:** [use the signed x86_64 cache](docs/cloudsmith.md#nix-on-linux) or download `autosecure.nix` to build locally. It fetches the exact release archive by SHA-256 and includes the tools for nftables. With `<nixpkgs>` configured:

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** [verify the port and source archive](docs/cloudsmith.md#freebsd-and-other-source-downloads). This is a local port, not a prebuilt `pkg`. With an up-to-date Ports tree, extract `freebsd-port-${TAG}.tar.gz` in an empty directory and build the package:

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

- Five default feeds, five optional sources and your own HTTPS lists
- IPv4 and optional IPv6 filtering, with `ipset` support for larger lists
- A dry run to see what would change before applying anything
- Quiet cron runs and an expiring cache for each feed

<details>
<summary>Current feed sources</summary>

**On by default**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) and [DROPv6](https://www.spamhaus.org/drop/drop_v6.json): inbound and outbound. IPv6 filtering requires `AUTOSECURE_IPV6_ENABLE=1`.
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt) and [IPsum level 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt): inbound only. IPsum requires five or more sources.

**Optional** — set `AUTOSECURE_OPTIONAL_FEEDS` to a comma-separated selection:

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), local TCP port 22 only.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), local TCP ports 80 and 443 only. Use this where you see the client IP, not a CDN address.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt), report only. See the count in the log and commented addresses in the preview. No firewall rules come from this source.
- `dshield` — [DShield](https://feeds.dshield.org/block.txt), inbound networks, not individual hosts. Check the noncommercial terms first.
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt), inbound only. Check the paid-service restrictions first.

`ssh` and `web` require nftables. Other backends refuse that configuration rather than blocking every port. An address independently listed by a default feed still follows that feed’s rules. GreenSnow is no longer included due to intermittent availability.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

If you want to discover more sources, see: [threatfeeds.io](https://threatfeeds.io/)

</details>

## Exceptions and feed safety

Put one IP or network per line in `/etc/autosecure/exceptions` (optional), or set `AUTOSECURE_EXCEPTIONS_FILE` to a trusted regular file. Keep it writable only by the administrator. Use the same configuration for cron and previews.

```text
192.0.2.7              # admin IP
2001:db8:12::/48       # VPN
```

The next refresh subtracts these addresses even inside larger blocks. Autosecure also always excludes built-in reserved, loopback, link-local, metadata, multicast, and private ranges (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`) so a bad feed cannot lock out localhost or internal addresses. This never inserts an allow rule or changes another firewall policy. Invalid entries, host bits on a CIDR, default routes and missing explicitly configured files stop the update. Networks are combined separately for inbound, outbound, SSH and web. Report-only CINS stays unchanged.

<details>
<summary>When is a feed rejected?</summary>

After merging overlaps, each source must have no network wider than IPv4 `/10` or IPv6 `/20` and cover at most the equivalent of a `/6` or `/16` respectively. Against an unexpired cache, IPv4 growth beyond eight times the previous address count (floor 256) or a drop below one eighth of at least 256 addresses is rejected; IPv6 compares collapsed prefix counts (floor 32) so adding or removing a wider prefix does not cause false rejections. Downloads are capped at 25 MiB per feed. A rejected update uses the validated, unexpired copy without extending its lifetime; otherwise that source is skipped. Review the log before relying on a changed custom feed.

</details>

## Preview and refresh

Use Bash, awk, jq for Spamhaus JSON, a current curl or wget, and the CLI for your selected firewall. All backends require Python 3 (standard library only) to check and combine networks. Use trusted HTTPS feeds only. Read each provider's terms before redistributing its data.

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

A preview does not probe existing firewall objects, modify the cache or run firewall commands. It illustrates initial setup and refresh, not an executable script. Without `-o`, the command prints a private temporary report path.

## Why was an IP blocked?

For a read-only agent workflow, see the [Autosecure skill](skills/autosecure/SKILL.md). It explains feed matches and refresh health without applying rules. These inspection commands require v3.1.0 or later.

After a successful refresh, use the same account and configuration that run your scheduled job:

```sh
sudo autosecure why 192.0.2.7
sudo autosecure status --json
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run --diff -o ./next.txt
```

`why` shows each matching original range, source, fetch time, scope and exception, then the effective matches in the last applied lists. It's not a live packet verdict. `--diff` adds per-scope changes to the preview. Counts are normalized entries, not individual addresses. `status` lists fresh, cached and skipped feeds. Times are Unix seconds. Custom feeds are identified by a URL digest, not by their private URLs.

<details>
<summary>Live checks and rollback</summary>

- On nftables, `status --json` compares managed sets and checks the expected hooks and ownership. `live` is `matches`, `drift` (different set contents) or `unverified` (for example, missing permissions or hooks). Other backends return `unchecked`. These checks cannot establish what another rule or an existing connection will do.
- `sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure rollback` swaps back to the previous successful policy without fetching feeds. Pass the same table, IPv6, egress and exceptions settings. Both versions must be for the same target with unchanged exceptions, the previous enforcement feeds must be within their cache lifetime and the live sets must match the latest record. This restores **all** recorded scopes, including earlier optional service lists. It does not change cron, the feed cache or future refresh settings.
- Only nftables supports rollback: its managed sets can be restored together in one transaction. A normal refresh can replace the restored policy. Review your configuration before the next scheduled run.
- `/var/lib/autosecure/history.json` keeps two generations, published only after successful application. Treat it as private state. `unconfirmed: true` means an apply started without a confirmed finish; inspect the firewall and complete a normal refresh before rollback. Older releases have no history; run one successful update for comparisons and two for rollback.

</details>

## Configuration

Pin a backend on machines with multiple firewall managers. `auto` prefers pf on Darwin/OpenBSD, ipfw on FreeBSD if available, and nft on Linux. `AUTOSECURE_EGF=1` enables destination filtering for Spamhaus DROP only. IPv6 is opt-in; explicitly retire old ip6tables hooks before disabling IPv6 management.

<details>
<summary>Environment variables</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (default: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (default: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (default: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (default: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (default: `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (choose any subset; default: none)
- `AUTOSECURE_CACHE_HOURS=1..168` (default: `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (inbound only) — [publish and validate a list](docs/publishing-feeds.md)
- `AUTOSECURE_EGF=0|1` (default: `1`)
- `AUTOSECURE_FIREWALLD_ZONE=<zone>` (default: `public`)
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

### Managed servers

Use **one** refresh schedule per machine. Use the full [v3.1.0 checkout](https://github.com/vincentkoc/autosecure/tree/v3.2.0) for these integrations.

- [NixOS with nftables](integrations/nixos/README.md): import `services.autosecure` and opt in to boot and daily updates. The module rejects full ruleset flushes.
- [Ansible on Debian and Ubuntu](integrations/ansible/README.md): preview against an existing firewall, then opt in to a timer. Includes an optional DevSec hardening example.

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

After a successful apply, Autosecure saves each valid download separately in `/var/lib/autosecure/feeds/` and prunes expired custom feed caches. When `AUTOSECURE_IPV6_ENABLE=0`, `drop_v6.json` is skipped. If a feed fails, its last good copy is revalidated and used for up to 48 hours from download, even if other feeds succeed. Expired or disabled feeds are skipped. If no usable general blocklist remains, the firewall is left unchanged. `/var/lib/autosecure/blocked_ips.txt` is a snapshot, not an apply fallback. Preserve the state directory, including ownership records. Serialize firewall writers. On Linux, locking uses `flock` (`refresh.lockfile`) so killed jobs do not leave stale locks; on systems without `flock`, confirm no job is active before removing a stale `refresh.lock` directory (check `refresh.lock/pid`).

</details>

<details>
<summary>nftables (Linux)</summary>

Requires named set comments and interval auto-merge. In `inet autosecure`, the `as_input`, `as_forward` and `as_output` hooks reference `as_src4`, `as_src6`, `as_dst4` and `as_dst6`. Optional service sets `as_ssh4`, `as_ssh6`, `as_web4` and `as_web6` attach only to `as_input`. Disabling a service empties its sets. Initial creation uses exclusive object creation. Refresh checks the ownership comments and hooks, then replaces only set elements in one `nft -f` transaction. No table or chain is flushed. Dormant tables are refused. Empty destination sets disable egress. A rejected batch leaves the previous kernel state intact.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) and ip6tables (IPv6)</summary>

Reserve `Autosecure`, `AutosecureAct`, `AutosecureOut`, their unconditional jumps, and optionally `AutosecureInV4`, `AutosecureInV6`, `AutosecureOutV4` and `AutosecureOutV6` ipsets. Uses `iptables-restore --noflush` and a staging swap for ipset; IPv4 and IPv6 commit separately. Existing jumps keep their positions. Verify ordering against any terminal accept rules.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Reserve the generated `as…` sets in the configured zone (`AUTOSECURE_FIREWALLD_ZONE`, default `public`) and the HOST-to-zone egress policy. If your active interface uses another zone (such as `external`, `dmz`, or `FedoraServer`), set `AUTOSECURE_FIREWALLD_ZONE` to match. Initial permanent configuration requires operator activation: the script exits nonzero instead of reloading the entire firewall. Review pending changes, arrange a controlled reload and rerun. It then reconciles runtime and permanent entries. Inspect unexpected entries or an interrupted sync manually.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

Requires active UFW with numbered status, prepend and comment support. `ufw prepend` inserts feed rules at the top of the ruleset and only skips **exact** matching addresses — a feed CIDR containing a manually allowed IP will still be prepended above your allow rule. Put trusted admin IPs and networks in `/etc/autosecure/exceptions` rather than relying on UFW allow rules. Only exact rules with the installation's own tag are eligible for expiration. Neither UFW nor firewalld updates are atomic. Older untagged rules are not adopted. Audit those separately. Prefer nft or ipset for large feeds.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD and FreeBSD)</summary>

Enable PF and configure a dedicated `anchor "autosecure"` in the active ruleset first. The script loads only this anchor and updates `autosecure_bad_hosts` and `autosecure_bad_dst` separately; it never edits or reloads the global configuration. See `pfctl -a autosecure -s rules`.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

Reserve the `# BEGIN AUTOSECURE` / `# END AUTOSECURE` block of the existing deny file. CSF reloads its configuration with `csf -r`. Plain CSF entries can block both directions, so only DROP is applied. **Setting `AUTOSECURE_EGF=0` clears the managed CSF block.** Use another backend for inbound-only filtering.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Reserve the configured table, its `_out` companion and the rule slot. Retire a verified legacy outbound rule referencing the inbound table before upgrading. Each table swaps separately. Unknown slot occupants stop setup. No rule number is deleted; explicitly retire an old outbound rule before disabling egress.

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
2. If you already run the CrowdSec firewall bouncer, leave it in managed mode with its own tables (typically `ip crowdsec` and `ip6 crowdsec6`). If using [set-only mode](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables), provision separate timeout sets and hooks using CrowdSec's instructions. Never point the bouncer at Autosecure’s feed or service sets.
3. Check `sudo cscli decisions list`, `sudo nft list tables` and `sudo nft list table inet autosecure` before and after a normal refresh. The bouncer's tables and timeouts should remain independent. A shared address stays blocked until **both** sources clear it. Do not append expiring decisions to the feed cache.

For example, a web-log scenario can issue a temporary decision for activity not seen on yesterday's lists. Behind a CDN, enforce verified client decisions at a compatible reverse proxy rather than blocking the shared proxy IP at the origin. An IP feed does not identify an AI framework or stop misuse of a valid account.

</details>

## License and history

<details>
<summary>MIT, previous releases and contributors</summary>

The replacement runtime and project-owned material in this revision use the [MIT license](LICENSE.md). Earlier releases retain their original licenses, including [the previous GPLv3 source](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). The project grew from [David Cowgill's spamhaus script](https://github.com/cowgill/spamhaus); historical contributors include David Cowgill, Volkan, Anasxrt and 0xh3xa. This release replaces the historical implementation rather than granting new rights to their contributions. External feed data, tools and the attributed Contributor Covenant retain their own terms.

</details>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). `make test` uses mocks. `make validate` also runs ShellCheck and checks network feeds. [Real firewall tests](docs/manual-tests.md) are manual only. Use a fresh Linux network namespace or a disposable BSD or macOS VM, never a host firewall.

---

Made with 💙 by <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="LICENSE.md">MIT</a>
