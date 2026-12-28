<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Automatische IP-Sperren anhand öffentlicher Bedrohungsfeeds und Sperrlisten für Linux, macOS und BSD.</strong>
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="Neueste Version"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="Lizenz: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux, macOS und BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="5 Standardfeeds"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 Firewall-Backends"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="Vincent Koc auf GitHub unterstützen"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · **Deutsch** · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Autosecure in Aktion"/>
</p>

## Warum Autosecure?

Bedrohungsfeeds und Sperrlisten sind nützlich, aber sie von Hand in Firewall-Regeln zu übersetzen, ist eintönig und fehleranfällig. Autosecure erledigt den Download, das Einlesen und Prüfen der Daten sowie die Aktualisierung der Regeln in einem einzigen Skript. Es unterstützt `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD und FreeBSD) und `ipfw` (FreeBSD).

Ich habe fünf Feeds aus einigen der weltweit beliebtesten IP-Sperrlisten eingebunden, darunter Spamhaus DROP, Blocklist.de und IPsum. Über `AUTOSECURE_EXTRA_FEEDS` kannst du auch eigene HTTPS-Listen hinzufügen.

Ich wollte ein schlankes Werkzeug, das ich einmal einrichte und dann täglich über cron laufen lasse. Autosecure verwaltet eine eigene Sperrliste und ist darauf ausgelegt, deine bestehenden Firewall-Regeln unangetastet zu lassen. Schau dir die Regeln in der Vorschau an und prüfe den ersten Durchlauf. Danach kannst du alles automatisch laufen lassen.

**Du steigst auf eine neue Version um?** Lies vor dem ersten Anwenden der Regeln den Abschnitt [Zuständigkeiten und Migration](#ownership-and-migration). Das Skript leert keine Tabelle, um sie zu übernehmen. Ältere Versionen und Distributionspakete verwenden möglicherweise noch die bisherige Laufzeitumgebung.

<a id="install-autosecure-package"></a>

## Autosecure als Paket installieren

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
<summary>Alpine Linux, Nix und FreeBSD (Downloads stabiler Versionen)</summary>

Die folgenden Dateien findest du auf der [Release-Seite](https://github.com/vincentkoc/autosecure/releases). Für ältere Versionen sind sie nicht verfügbar. Die Paketinstallation richtet weder einen zeitgesteuerten Job ein noch wendet sie Regeln an.

**Vor der Installation prüfen.** Lade die Pakete für [v3.0.0](https://github.com/vincentkoc/autosecure/releases/tag/v3.0.0) direkt von GitHub herunter. Diese manuell veröffentlichte Version hat kein Actions-/Sigstore-Zertifikat. Öffne den in den Versionshinweisen verlinkten Commit mit den Prüfsummen. Prüfe, ob GitHub die Signatur als **Verified** kennzeichnet und ob der direkte Vorgänger der mit dem Release-Tag markierte Commit ist. Vergleiche `sha256sums.txt` Byte für Byte mit dem Manifest des Prüfsummen-Commits. Führe unter Linux `sha256sum -c --ignore-missing sha256sums.txt` aus und vergewissere dich, dass **jede** benötigte Datei aufgeführt ist und die Prüfung besteht. Vergleiche unter FreeBSD die Ausgabe von `sha256 -q filename` mit dem Manifest.

**Für von GitHub Actions signierte Releases:** Lade die benötigten Dateien zusammen mit `sha256sums.txt`, `sha256sums.txt.sig` und `sha256sums.txt.pem` in ein leeres Verzeichnis herunter. Bei einem Build aus einem Tag setzt du `TAG` auf den Release-Tag und führst Folgendes aus:

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Fahre nur fort, wenn die Signatur gültig ist. Führe für jedes Paket oder Build-Rezept `sha256sum` (unter FreeBSD `sha256 -q`) aus und vergleiche Hashwert und Dateinamen mit dem signierten Manifest. Prüfe bei manuell gestarteten Builds die tatsächlich verwendete Workflow-Referenz, statt von einem Build aus einem Tag auszugehen.

**Alpine:** Das `noarch`-APK verwendet Bash, curl, jq und nftables. Es handelt sich um ein lokales Paket, nicht um ein Paket aus einem Alpine-Repository. Prüfe wie oben beschrieben die signierten Prüfsummen und installiere dann als root nur diese eine Datei (`--allow-untrusted` gilt nur für diesen Befehl, da die Signatur eines Alpine-Repositorys fehlt):

```sh
apk add --allow-untrusted "./autosecure-${TAG#v}-r0.apk"
```

**Nix unter Linux:** Lade `autosecure.nix` herunter. Das Rezept ruft anhand des SHA-256-Hashwerts genau das vorgesehene Release-Archiv ab und enthält die Werkzeuge für nftables. Wenn `<nixpkgs>` konfiguriert ist, führe Folgendes aus:

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** Lade `freebsd-port-${TAG}.tar.gz` herunter. Das Archiv enthält einen lokalen Port, kein vorgefertigtes `pkg`-Paket. Stelle sicher, dass dein Ports-Baum aktuell ist, entpacke das Archiv in einem leeren Verzeichnis und baue das Paket:

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

Installiere das erstellte Paket mit `pkg add`. Wähle vor dem ersten Durchlauf `ipfw` oder richte einen `pf`-Anker ein.

</details>

<details>
<summary>Nur das Skript</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## Was Autosecure bietet

- Fünf Standardfeeds, fünf optionale Quellen und eigene HTTPS-Listen
- Filterung für IPv4 und optional für IPv6, mit `ipset`-Unterstützung für größere Listen
- Einen Probelauf, der die geplanten Änderungen vor dem Anwenden zeigt
- Cron-Jobs ohne routinemäßige Ausgaben und einen Cache mit Ablaufzeit für jeden Feed

<details>
<summary>Aktuelle Feed-Quellen</summary>

**Standardmäßig aktiviert**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) und [DROPv6](https://www.spamhaus.org/drop/drop_v6.json): eingehender und ausgehender Verkehr. Für die IPv6-Filterung ist `AUTOSECURE_IPV6_ENABLE=1` erforderlich.
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt) und [IPsum Stufe 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt): nur eingehender Verkehr. Bei dieser IPsum-Stufe muss eine Adresse in mindestens fünf Quellen vorkommen.

**Optional** – setze `AUTOSECURE_OPTIONAL_FEEDS` auf eine durch Kommas getrennte Auswahl:

- `ssh` – [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), nur für den lokalen TCP-Port 22.
- `web` – [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), nur für die lokalen TCP-Ports 80 und 443. Verwende diesen Feed nur dort, wo du die IP-Adresse des Clients siehst und nicht die eines CDN.
- `cins` – [CINS Army](https://cinsscore.com/list/ci-badguys.txt), nur für Berichte. Die Anzahl der Adressen steht im Protokoll, die Adressen selbst erscheinen als Kommentare in der Vorschau. Aus dieser Quelle entstehen keine Firewall-Regeln.
- `dshield` – [DShield](https://feeds.dshield.org/block.txt), für eingehenden Verkehr aus ganzen Netzen, nicht von einzelnen Hosts. Prüfe zuerst die Bedingungen zur nicht kommerziellen Nutzung.
- `binarydefense` – [Binary Defense](https://www.binarydefense.com/banlist.txt), nur für eingehenden Verkehr. Prüfe zuerst die Einschränkungen für kostenpflichtige Dienste.

`ssh` und `web` erfordern nftables. Andere Backends lehnen diese Konfiguration ab, statt alle Ports zu sperren. Steht eine Adresse unabhängig davon auch in einem Standardfeed, gelten weiterhin die Regeln dieses Feeds. GreenSnow ist wegen wiederholter Ausfälle nicht mehr enthalten.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

Weitere Quellen findest du auf [threatfeeds.io](https://threatfeeds.io/).

</details>

## Vorschau und Aktualisierung

Du benötigst Bash, awk, jq für die JSON-Daten von Spamhaus, eine aktuelle Version von curl oder wget und das Kommandozeilenwerkzeug der gewählten Firewall. Firewalld und UFW verwenden zusätzlich die Standardbibliothek von Python 3, um überlappende Netze zusammenzuführen. Verwende nur vertrauenswürdige HTTPS-Feeds. Lies die Nutzungsbedingungen der jeweiligen Anbieter, bevor du deren Daten weitergibst.

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

Die Vorschau fragt keine bestehenden Firewall-Objekte ab, verändert den Cache nicht und führt keine Firewall-Befehle aus. Sie veranschaulicht die Ersteinrichtung und die Aktualisierung, ist aber kein ausführbares Skript. Ohne `-o` gibt der Befehl den Pfad zu einer privaten temporären Berichtsdatei aus.

<a id="configuration"></a>

## Konfiguration

Lege auf Systemen mit mehreren Firewall-Verwaltungsprogrammen das Backend ausdrücklich fest. `auto` bevorzugt unter Darwin und OpenBSD pf, unter FreeBSD nach Möglichkeit ipfw und unter Linux nft. `AUTOSECURE_EGF=1` aktiviert die Filterung nach Zieladresse ausschließlich für Spamhaus DROP. IPv6 musst du ausdrücklich aktivieren. Entferne alte ip6tables-Hooks gezielt, bevor du die IPv6-Verwaltung deaktivierst.

<details>
<summary>Umgebungsvariablen</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (Standard: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (Standard: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (Standard: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (Standard: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (Standard: `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (beliebige Auswahl; standardmäßig keine)
- `AUTOSECURE_CACHE_HOURS=1..168` (Standard: `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (nur eingehender Verkehr)
- `AUTOSECURE_EGF=0|1` (Standard: `1`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (Standard: `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (Standard: `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (Standard: `100`)

</details>

<details>
<summary>Firewall-Backend auswählen</summary>

Mit `AUTOSECURE_FIREWALL_BACKEND` kannst du die automatische Auswahl übersteuern. Beispiele:

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### Automatische Aktualisierungen mit cron

Öffne nach einem erfolgreichen manuellen Durchlauf mit `sudo crontab -e` die Crontab und wähle das Beispiel für deine Installation. Die folgenden Jobs laufen täglich um 3 Uhr morgens. Falls du bei der Migration einen eigenen Tabellennamen gewählt hast, behalte ihn bei.

<details>
<summary>Linux (Installation über APT, RPM oder ein anderes Paketformat)</summary>

Ersetze `nft` durch das Backend, das du getestet hast.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS (Installation über Homebrew)</summary>

Ersetze auf Intel-Macs `/opt/homebrew` durch `/usr/local`. Richte zuerst deinen pf-Anker ein.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /opt/homebrew/bin/autosecure -q
```

</details>

<details>
<summary>Installation nur als Skript (alle Betriebssysteme)</summary>

Gib den vollständigen Pfad zu deinem Skript an und stelle sicher, dass cron Bash über PATH findet.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## Zuständigkeiten und Migration

Reserviere die unten aufgeführten Namen für Autosecure. Trage keine manuellen Sperren oder Entscheidungen anderer Systeme in die Feed-Sets ein. Prüfe vor Änderungen an der Firewall, wie du auf das System administrativ zugreifst, und halte eine Wiederherstellungskonsole bereit.

### Bestehende nftables-Installationen

1. Halte während der Migration nur den alten Autosecure-Cron-Job an. Prüfe die Ausgabe von `sudo nft -a list table inet autosecure`. Falls `bad_ipv4` oder `bad_ipv6` vorhanden sind, bricht das Skript ab, statt zu raten, wer sie verwaltet.
2. Um die neue Konfiguration parallel zu den alten Regeln vorzubereiten, verwende einen eigenen, noch freien Namen, z. B. `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`. Prüfe die Hooks und den Inhalt der neuen Tabelle mit `sudo nft list table inet autosecure_feeds` und wiederhole die Aktualisierung.
3. Behalte dieselbe Einstellung für `NFT_TABLE` in cron bei. Entferne über deine Firewall-Verwaltung nur Regeln und Sets, die du eindeutig der alten Installation zugeordnet hast. Alte Regeln bleiben wirksam, bis du sie entfernst. Lösche keine gemeinsam genutzte Tabelle und leere nicht den Regelsatz.

## Fehlerbehebung

<details>
<summary>Downloads, Cache und zeitlich überlappende Cron-Jobs</summary>

Nach erfolgreichem Anwenden der Regeln speichert Autosecure jeden gültigen Download separat unter `/var/lib/autosecure/feeds/`. Schlägt ein Download fehl, prüft Autosecure die letzte gültige Kopie erneut und verwendet sie bis zu 48 Stunden ab dem Download, auch wenn andere Feeds erfolgreich abgerufen wurden. Abgelaufene oder deaktivierte Feeds werden übersprungen. Bleibt keine verwendbare allgemeine Sperrliste übrig, bleibt die Firewall unverändert. `/var/lib/autosecure/blocked_ips.txt` ist eine Momentaufnahme und keine Ersatzquelle zum Anwenden der Regeln. Bewahre das Zustandsverzeichnis einschließlich der Angaben zur Zuständigkeit für die Firewall-Objekte auf. Stelle sicher, dass immer nur ein Prozess gleichzeitig die Firewall ändert. Prüfe nach einem Abbruch, ob wirklich kein Job mehr läuft, bevor du ein zurückgebliebenes leeres Verzeichnis namens `refresh.lock` entfernst.

</details>

<details>
<summary>nftables (Linux)</summary>

Voraussetzung sind Kommentare für benannte Sets und das automatische Zusammenführen von Intervallen. In `inet autosecure` verweisen die Hooks `as_input`, `as_forward` und `as_output` auf `as_src4`, `as_src6`, `as_dst4` und `as_dst6`. Die optionalen dienstspezifischen Sets `as_ssh4`, `as_ssh6`, `as_web4` und `as_web6` sind nur an `as_input` angebunden. Wenn du einen Dienst deaktivierst, werden seine Sets geleert. Bei der Ersteinrichtung legt das Skript Objekte nur an, wenn sie noch nicht existieren. Bei jeder Aktualisierung prüft es die Kommentare zur Zuständigkeit und die Hooks und ersetzt dann in einer einzigen `nft -f`-Transaktion ausschließlich die Elemente der Sets. Es leert weder Tabellen noch Ketten. Inaktive Tabellen werden abgelehnt. Leere Zieladress-Sets deaktivieren die Filterung des ausgehenden Verkehrs. Wird die Transaktion abgelehnt, bleibt der bisherige Zustand im Kernel erhalten.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) und ip6tables (IPv6)</summary>

Reserviere die Ketten `Autosecure`, `AutosecureAct`, `AutosecureOut`, die bedingungslosen Sprünge zu diesen Ketten und gegebenenfalls die ipsets `AutosecureInV4`, `AutosecureInV6`, `AutosecureOutV4` und `AutosecureOutV6`. Das Skript verwendet `iptables-restore --noflush` und tauscht bei ipset das aktive Set gegen ein vorbereitetes Set aus. Änderungen für IPv4 und IPv6 werden getrennt übernommen. Bestehende Sprünge behalten ihre Position. Prüfe die Reihenfolge insbesondere im Verhältnis zu ACCEPT-Regeln, die die Regelauswertung beenden.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Reserviere die erzeugten `as…`-Sets in der Zone public sowie die Richtlinie für ausgehenden Verkehr von HOST nach public. Die erste dauerhafte Konfiguration musst du selbst aktivieren: Das Skript beendet sich mit einem Fehlercode, statt die gesamte Firewall neu zu laden. Prüfe die ausstehenden Änderungen, lade die Firewall kontrolliert neu und führe das Skript erneut aus. Anschließend gleicht es die Einträge der laufenden und der dauerhaften Konfiguration ab. Prüfe unerwartete Einträge oder eine unterbrochene Synchronisierung von Hand.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

UFW muss aktiv sein und eine nummerierte Statusausgabe, das Voranstellen von Regeln und Kommentare unterstützen. Bestehende Einträge für eine Adresse haben Vorrang, auch manuell erteilte Freigaben. Nur exakt übereinstimmende Regeln mit der Kennzeichnung dieser Installation können automatisch ablaufen. Weder bei UFW noch bei firewalld sind Aktualisierungen atomar. Ältere Regeln ohne Kennzeichnung werden nicht übernommen. Prüfe sie gesondert. Verwende für große Feeds vorzugsweise nft oder ipset.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD und FreeBSD)</summary>

Aktiviere zuerst PF und richte im aktiven Regelsatz mit `anchor "autosecure"` einen eigenen Anker ein. Das Skript lädt nur diesen Anker und aktualisiert `autosecure_bad_hosts` und `autosecure_bad_dst` getrennt. Es ändert die globale Konfiguration nie und lädt sie auch nicht neu. Siehe `pfctl -a autosecure -s rules`.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

Reserviere in der bestehenden Sperrdatei den Abschnitt zwischen `# BEGIN AUTOSECURE` und `# END AUTOSECURE`. CSF lädt seine Konfiguration mit `csf -r` neu. Einfache CSF-Einträge können beide Verkehrsrichtungen sperren, daher wird nur DROP angewendet. **Wenn du `AUTOSECURE_EGF=0` setzt, wird der von Autosecure verwaltete CSF-Abschnitt geleert.** Verwende ein anderes Backend, wenn du nur eingehenden Verkehr filtern möchtest.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Reserviere die konfigurierte Tabelle, die zugehörige Tabelle mit dem Suffix `_out` und die Regelnummer. Falls eine alte Regel für ausgehenden Verkehr auf die Tabelle für eingehenden Verkehr verweist, prüfe und entferne sie vor dem Upgrade. Die Tabellen werden einzeln ausgetauscht. Ist die Regelnummer durch eine unbekannte Regel belegt, bricht die Einrichtung ab. Das Skript löscht keine Regel anhand ihrer Nummer. Entferne eine alte Regel für ausgehenden Verkehr ausdrücklich, bevor du die Filterung in dieser Richtung deaktivierst.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## Optional: Parallelbetrieb mit CrowdSec

Autosecure aktualisiert öffentliche IP-Feeds nach einem Zeitplan. [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) kann zwischen den Aktualisierungen anhand lokaler Protokolle und zeitlich befristeter Entscheidungen eingreifen. **Keines der beiden Programme benötigt Schreibzugriff auf die Listen des anderen.** Autosecure installiert und konfiguriert CrowdSec nicht, fragt keine Daten von CrowdSec ab und benötigt keinen API-Schlüssel.

<details>
<summary>Beide Programme auf demselben Rechner betreiben</summary>

1. Lege für den Feed-Job mit `AUTOSECURE_FIREWALL_BACKEND=nft` das Backend fest. Reserviere die Feed-Sets in `inet autosecure` ausschließlich für Autosecure.
2. Falls du bereits den Firewall-Bouncer von CrowdSec verwendest, belasse ihn im verwalteten Modus mit eigenen Tabellen (üblicherweise `ip crowdsec` und `ip6 crowdsec6`). Wenn du den [Set-only-Modus](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables) verwendest, richte nach der Anleitung von CrowdSec separate Sets mit Zeitlimit und eigene Hooks ein. Lass den Bouncer niemals die Feed- oder Dienst-Sets von Autosecure verwenden.
3. Prüfe vor und nach einer regulären Aktualisierung die Ausgaben von `sudo cscli decisions list`, `sudo nft list tables` und `sudo nft list table inet autosecure`. Die Tabellen und Zeitlimits des Bouncers sollten unabhängig von Autosecure bleiben. Eine in beiden Quellen gesperrte Adresse bleibt gesperrt, bis **beide** Quellen sie freigeben. Füge dem Feed-Cache keine zeitlich befristeten Entscheidungen hinzu.

So kann etwa ein Szenario zur Auswertung von Webserver-Protokollen eine befristete Sperre für Aktivitäten verhängen, die auf den gestrigen Listen noch nicht erfasst waren. Wenn du ein CDN vorschaltest, setze Entscheidungen für verifizierte Client-IP-Adressen an einem kompatiblen Reverse Proxy durch, statt auf dem Ursprungsserver die gemeinsam genutzte Proxy-IP zu sperren. Ein IP-Feed erkennt weder ein KI-Framework noch verhindert er den Missbrauch eines gültigen Kontos.

</details>

## Lizenz und Projektgeschichte

<details>
<summary>MIT, frühere Versionen und Mitwirkende</summary>

Die neue Laufzeitumgebung und die projekteigenen Inhalte dieser Version stehen unter der [MIT-Lizenz](../../LICENSE.md). Für frühere Versionen gelten weiterhin die ursprünglichen Lizenzen, auch für den [früheren Quellcode unter der GPLv3](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). Das Projekt ist aus [David Cowgills spamhaus-Skript](https://github.com/cowgill/spamhaus) hervorgegangen. Zu den früheren Mitwirkenden zählen David Cowgill, Volkan, Anasxrt und 0xh3xa. Diese Version ersetzt die frühere Implementierung und räumt keine neuen Rechte an den Beiträgen dieser Personen ein. Für externe Feed-Daten, Werkzeuge und den mit Quellenangabe übernommenen Contributor Covenant gelten weiterhin die jeweiligen eigenen Bedingungen.

</details>

## Mitwirken

Siehe [CONTRIBUTING.md](../../CONTRIBUTING.md). `make test` verwendet Mocks. `make validate` führt zusätzlich ShellCheck aus und prüft die Feeds über das Netzwerk. In der CI läuft der Kernel-Test ausschließlich in einem isolierten Netzwerk-Namespace, der anschließend verworfen wird.

---

Mit 💙 entwickelt von <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
