<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Schädliche IP-Adressen automatisch über öffentliche Threat-Feeds blockieren</strong><br>
  Linux · macOS · BSD
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="Aktuelle Version"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="Lizenz: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux, macOS und BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="5 Standard-Feeds"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 Firewall-Backends"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="Vincent Koc auf GitHub unterstützen"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · **Deutsch** · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Autosecure Demo"/>
</p>

## Warum Autosecure?

Threat-Feeds und Blocklisten sind hilfreich, aber das manuelle Übersetzen in Firewall-Regeln ist fehleranfällig. Autosecure übernimmt Download, Parsing, Validierung und Regel-Aktualisierung in einem einzigen Skript für `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD, FreeBSD) und `ipfw` (FreeBSD).

Enthalten sind fünf verbreitete IP-Blocklisten wie Spamhaus DROP, Blocklist.de und IPsum; eigene HTTPS-Listen lassen sich über `AUTOSECURE_EXTRA_FEEDS` ergänzen.

Autosecure ist leichtgewichtig für tägliche Cron-Läufe ausgelegt und verwaltet ausschließlich eigene Sets, ohne bestehende Firewall-Regeln anzutasten.

**Upgrade?** Lies vor der ersten Ausführung [Zuständigkeit und Migration](#ownership-and-migration).

<a id="install-autosecure-package"></a>

## Autosecure-Paket installieren

[Signierte Cloudsmith-Pakete und Prüfung](../cloudsmith.md) · [GitHub-Release-Downloads](https://github.com/vincentkoc/autosecure/releases/latest). Prüfe vorab die Version in deiner Paketquelle.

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
<summary>Alpine Linux, Nix und FreeBSD (stabile Downloads)</summary>

Die Dateien liegen auf der [Release-Seite](https://github.com/vincentkoc/autosecure/releases). Die Installation legt weder Cron-Jobs noch Firewall-Regeln an.

**Vor der Installation prüfen.** Nutze GitHub oder die [signierte Cloudsmith-Anleitung](../cloudsmith.md). Bei manuellen Releases ohne Actions/Sigstore-Zertifikat prüfe die **Verified**-Signatur des [Prüfsummen-Commits](https://github.com/vincentkoc/autosecure/commit/4285940b816c60bf79c39aa2de96a6c274d7b87e), bestätige den getaggten Eltern-Commit und verifiziere `sha256sums.txt` mit `sha256sum -c --ignore-missing sha256sums.txt` (`sha256 -q` unter FreeBSD).

**Von GitHub Actions signierte Releases:**

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Alpine:** [signiertes Alpine-Paket installieren](../cloudsmith.md#alpine-linux-320). APK und Index sind im versionierten Cloudsmith-Repository signiert.

**Nix unter Linux:** [signierten x86_64-Cache nutzen](../cloudsmith.md#nix-on-linux) oder `autosecure.nix` lokal bauen:

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** [Port und Quellarchiv prüfen](../cloudsmith.md#freebsd-and-other-source-downloads) und im aktuellen Ports-Baum bauen:

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

</details>

<details>
<summary>Nur Skript</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## Funktionsumfang

- Fünf Standard-Feeds, fünf optionale Quellen und eigene HTTPS-Listen
- IPv4- sowie optional IPv6-Filterung mit `ipset`-Unterstützung
- Probelauf (`--dry-run`) zur Vorabprüfung ohne Firewall-Änderungen
- Ruhiger Cron-Modus und getrennter Cache mit Ablaufzeit je Feed

<details>
<summary>Aktuelle Feed-Quellen</summary>

**Standardmäßig aktiv**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) & [DROPv6](https://www.spamhaus.org/drop/drop_v6.json): ein- und ausgehend (`AUTOSECURE_IPV6_ENABLE=1` für IPv6).
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt), [IPsum level 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt): nur eingehend.

**Optional (`AUTOSECURE_OPTIONAL_FEEDS`, kommagetrennt)**

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), nur lokaler TCP-Port 22.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), nur lokale TCP-Ports 80 und 443.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt), nur Bericht (keine Firewall-Regeln).
- `dshield` — [DShield](https://feeds.dshield.org/block.txt), eingehende Netze (nichtkommerzielle Bedingungen beachten).
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt), nur eingehend (Lizenzbedingungen beachten).

`ssh` und `web` erfordern nftables. GreenSnow wurde wegen Ausfällen entfernt.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

Weitere Quellen unter [threatfeeds.io](https://threatfeeds.io/).

</details>

## Ausnahmen und Feed-Schutz

Lege eine IP oder ein Netz pro Zeile in `/etc/autosecure/exceptions` (optional) ab oder setze `AUTOSECURE_EXCEPTIONS_FILE`.

```text
192.0.2.7              # admin IP
2001:db8:12::/48       # VPN
```

Die nächste Aktualisierung subtrahiert diese Adressen auch aus größeren Blöcken. Zudem schließt Autosecure immer reservierte, Loopback-, Link-Local-, Metadaten-, Multicast- und private Bereiche aus (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`). Es werden niemals Allow-Regeln eingefügt.

<details>
<summary>Wann wird ein Feed abgelehnt?</summary>

Nach dem Zusammenführen von Überlappungen darf keine Quelle breiter als IPv4 `/10` oder IPv6 `/20` sein und insgesamt höchstens `/6` bzw. `/16` abdecken. Gegenüber dem gültigen Cache werden Sprünge um mehr als Faktor 8 bei IPv4-Adressen (Schwelle 256) bzw. IPv6-Präfixanzahl (Schwelle 32) abgelehnt. Downloads sind auf 25 MiB je Feed begrenzt.

</details>

## Vorschau und Aktualisierung

Erfordert Bash, awk, jq, curl oder wget, das CLI deiner Firewall sowie Python 3 (nur Standardbibliothek).

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Vorschau und Migration prüfen, dann als root anwenden:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

## Warum wurde eine IP blockiert?

Für einen schreibgeschützten Agent-Workflow siehe [Autosecure Skill](../../skills/autosecure/SKILL.md). Erfordert v3.1.0 oder neuer.

```sh
sudo autosecure why 192.0.2.7
sudo autosecure status --json
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run --diff -o ./next.txt
```

<details>
<summary>Live-Prüfung und Rollback</summary>

- Unter nftables vergleicht `status --json` Sets, Hooks und Eigentum (`matches`, `drift` oder `unverified`; andere Backends: `unchecked`).
- `sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure rollback` stellt die vorherige gültige Richtlinie atomar ohne Feed-Download wieder her.
- Nur nftables unterstützt Rollback; `/var/lib/autosecure/history.json` speichert zwei Generationen.

</details>

<a id="configuration"></a>

## Konfiguration

<details>
<summary>Umgebungsvariablen</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (Standard: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (Standard: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (Standard: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (Standard: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (Standard: `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (Standard: leer)
- `AUTOSECURE_CACHE_HOURS=1..168` (Standard: `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (nur eingehend) — [eigene Listen veröffentlichen und prüfen](../publishing-feeds.md)
- `AUTOSECURE_EGF=0|1` (Standard: `1`)
- `AUTOSECURE_FIREWALLD_ZONE=<zone>` (Standard: `public`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (Standard: `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (Standard: `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (Standard: `100`)

</details>

<details>
<summary>Firewall-Backend wählen</summary>

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### Verwaltete Server

Nutze **nur eine** Zeitplanung pro Host:

- [NixOS mit nftables](../../integrations/nixos/README.md): `services.autosecure` importieren und Boot-/Tages-Refresh aktivieren.
- [Ansible für Debian und Ubuntu](../../integrations/ansible/README.md): erst Vorschau gegen die bestehende Firewall, dann systemd-Timer aktivieren (inkl. DevSec-Beispiel).

### Geplante Updates über Cron

<details>
<summary>Linux (APT/RPM/Paket)</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS (Homebrew)</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>Nur Skript (jedes OS)</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## Zuständigkeit und Migration

Reserviere die genannten Objektnamen und mische keine manuellen Sperren hinein.

### Bestehende nftables-Installationen

1. Stoppe nur den alten Autosecure-Cronjob und prüfe `sudo nft -a list table inet autosecure`. Bei vorhandenen `bad_ipv4`/`bad_ipv6` stoppt das Skript.
2. Für parallele Migration nutze `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`.
3. Behalte dieses `NFT_TABLE` im Cronjob bei und entferne alte Regeln kontrolliert.

## Fehlerbehebung

<details>
<summary>Downloads, Cache und parallele Cronjobs</summary>

Gültige Downloads werden getrennt in `/var/lib/autosecure/feeds/` gespeichert; abgelaufene Custom-Caches werden bereinigt. Bei `AUTOSECURE_IPV6_ENABLE=0` wird `drop_v6.json` übersprungen. Unter Linux nutzt das Locking `flock` (`refresh.lockfile`), sonst `refresh.lock` (`refresh.lock/pid`).

</details>

<details>
<summary>nftables (Linux)</summary>

Ersetzt ausschließlich Set-Elemente in einer `nft -f`-Transaktion ohne Tabellen oder Ketten zu leeren.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) und ip6tables (IPv6)</summary>

Verwendet `iptables-restore --noflush` und atomaren ipset-Swap.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Reserviere die `as…`-Sets in der konfigurierten Zone (`AUTOSECURE_FIREWALLD_ZONE`, Standard `public`) sowie die HOST→Zone-Egress-Policy. Falls deine Schnittstelle in einer anderen Zone (`external`, `dmz`, `FedoraServer`) liegt, passe `AUTOSECURE_FIREWALLD_ZONE` an.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

`ufw prepend` setzt Sperrregeln an den Anfang und überspringt nur **exakt** identische Adressen: Ein Feed-CIDR, das eine manuell erlaubte IP enthält, wird dennoch vor der Allow-Regel eingefügt. Hinterlege vertrauenswürdige Admin-IPs/Netze daher zwingend in `/etc/autosecure/exceptions`. Für große Listen sind nft oder ipset vorzuziehen.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD und FreeBSD)</summary>

Aktiviere PF und konfiguriere zuerst einen dedizierten `anchor "autosecure"`.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

Reserviere den Block `# BEGIN AUTOSECURE` / `# END AUTOSECURE`. `AUTOSECURE_EGF=0` leert den verwalteten Block.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Reserviere Tabelle, `_out`-Tabelle und Regelnummer.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## Optional: Betrieb neben CrowdSec

Autosecure aktualisiert öffentliche Feeds periodisch; [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) reagiert zeitbegrenzt auf lokale Logs. **Keines schreibt in die Listen des anderen.**

<details>
<summary>Beides auf demselben Host betreiben</summary>

1. Fixiere `AUTOSECURE_FIREWALL_BACKEND=nft` und reserviere `inet autosecure` für Autosecure.
2. Belasse den CrowdSec-Bouncer in seinen eigenen Tabellen (`ip crowdsec` / `ip6 crowdsec6`).
3. Prüfe die Unabhängigkeit mit `sudo cscli decisions list`, `sudo nft list tables` und `sudo nft list table inet autosecure`.

</details>

## Lizenz und Historie

<details>
<summary>MIT, frühere Versionen und Mitwirkende</summary>

Die neue Implementierung und projekteigene Materialien stehen unter der [MIT-Lizenz](../../LICENSE.md). Ältere Releases behalten ihre ursprünglichen Lizenzen, einschließlich [des früheren GPLv3-Quellcodes](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). Das Projekt entstand aus [David Cowgills spamhaus-Skript](https://github.com/cowgill/spamhaus); frühere Mitwirkende sind David Cowgill, Volkan, Anasxrt und 0xh3xa. Dieses Release ersetzt die frühere Implementierung und gewährt keine neuen Rechte an deren Beiträgen.

</details>

## Mitwirken

Siehe [CONTRIBUTING.md](../../CONTRIBUTING.md). `make test` nutzt Mocks; `make validate` führt ShellCheck und Feed-Checks aus. [Echte Firewall-Tests](../manual-tests.md) sind rein manuell.

---

Made with 💙 by <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
