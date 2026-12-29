<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Bloquez automatiquement les adresses IP malveillantes via des flux publics de menaces</strong><br>
  Linux · macOS · BSD
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="Dernière version"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="Licence : MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux, macOS et BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="5 flux par défaut"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 pare-feu pris en charge"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="Soutenir Vincent Koc sur GitHub"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · **Français** · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Démo Autosecure"/>
</p>

## Pourquoi Autosecure ?

Les flux de menaces et listes de blocage sont utiles, mais les traduire manuellement en règles de pare-feu est répétitif et fragile. Autosecure gère téléchargement, analyse, validation et mise à jour dans un seul script pour `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD et FreeBSD) et `ipfw` (FreeBSD).

Il inclut cinq listes publiques reconnues (dont Spamhaus DROP, Blocklist.de et IPsum) et accepte vos propres listes HTTPS via `AUTOSECURE_EXTRA_FEEDS`.

Pensé pour être léger et tourner quotidiennement via cron sans perturber vos règles existantes : Autosecure ne gère que ses propres ensembles.

**Mise à niveau ?** Lisez [propriété et migration](#ownership-and-migration) avant la première exécution.

<a id="install-autosecure-package"></a>

## Installer le paquet Autosecure

[Paquets signés Cloudsmith et vérification](../cloudsmith.md) · [Téléchargements GitHub Releases](https://github.com/vincentkoc/autosecure/releases/latest). Vérifiez la version proposée par votre gestionnaire de paquets avant installation.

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
<summary>Alpine Linux, Nix et FreeBSD (versions stables)</summary>

Ces fichiers sont disponibles sur la [page des versions](https://github.com/vincentkoc/autosecure/releases). L'installation d'un paquet ne planifie aucune tâche et n'applique aucune règle.

**Vérifiez avant d'installer.** Utilisez GitHub ou les [instructions signées Cloudsmith](../cloudsmith.md). Pour une version manuelle sans certificat Actions/Sigstore, vérifiez la signature **Verified** du [commit des sommes de contrôle](https://github.com/vincentkoc/autosecure/commit/ce077fd2acaae2659c520306ab451d6346e69136), confirmez son parent tagué et contrôlez `sha256sums.txt` avec `sha256sum -c --ignore-missing sha256sums.txt` (`sha256 -q` sur FreeBSD).

**Versions signées par GitHub Actions :**

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Alpine :** [installer le paquet Alpine signé](../cloudsmith.md#alpine-linux-310). L'APK et l'index sont tous deux signés sur le dépôt versionné Cloudsmith.

**Nix sous Linux :** [utiliser le cache signé x86_64](../cloudsmith.md#nix-on-linux) ou compiler `autosecure.nix` localement :

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD :** [vérifier le port et l'archive source](../cloudsmith.md#freebsd-and-other-source-downloads) puis compiler depuis l'arbre Ports :

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

</details>

<details>
<summary>Script uniquement</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## Ce que vous obtenez

- Cinq flux par défaut, cinq sources optionnelles et vos propres listes HTTPS
- Filtrage IPv4 et IPv6 optionnel, avec support `ipset` pour les grandes listes
- Mode simulation (`--dry-run`) avant toute application
- Mode silencieux pour cron et cache par source à durée limitée

<details>
<summary>Sources actuelles</summary>

**Activées par défaut**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) et [DROPv6](https://www.spamhaus.org/drop/drop_v6.json) : entrée et sortie (`AUTOSECURE_IPV6_ENABLE=1` pour IPv6).
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt) et [IPsum level 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt) : entrée uniquement.

**Optionnelles (`AUTOSECURE_OPTIONAL_FEEDS`, séparées par des virgules)**

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), port TCP local 22 uniquement.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), ports TCP locaux 80 et 443 uniquement.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt), rapport uniquement (aucune règle).
- `dshield` — [DShield](https://feeds.dshield.org/block.txt), réseaux entrants (vérifier les conditions non commerciales).
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt), entrée uniquement (vérifier les restrictions commerciales).

`ssh` et `web` exigent nftables. GreenSnow a été retiré suite à des indisponibilités répétées.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

Autres listes sur [threatfeeds.io](https://threatfeeds.io/).

</details>

## Exceptions et garde-fous

Placez une IP ou un réseau par ligne dans `/etc/autosecure/exceptions` (optionnel) ou définissez `AUTOSECURE_EXCEPTIONS_FILE`.

```text
192.0.2.7              # admin IP
2001:db8:12::/48       # VPN
```

La mise à jour suivante soustrait ces adresses même à l'intérieur de blocs plus larges. Autosecure exclut également toujours les plages réservées, loopback, link-local, métadonnées, multicast et privées (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`). Aucune règle d'autorisation n'est insérée.

<details>
<summary>Quand un flux est-il rejeté ?</summary>

Après fusion des chevauchements, aucune source ne peut contenir un préfixe plus large qu'un `/10` IPv4 ou `/20` IPv6, ni couvrir plus que `/6` ou `/16`. Par rapport au cache valide, une variation supérieure à 8x en adresses IPv4 (seuil 256) ou en préfixes IPv6 agrégés (seuil 32) est rejetée. Téléchargement limité à 25 Mio par flux.

</details>

## Aperçu et mise à jour

Nécessite Bash, awk, jq, curl ou wget, l'outil CLI de votre pare-feu et Python 3 (bibliothèque standard uniquement).

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Vérifiez l'aperçu et la migration, puis appliquez en root :
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

## Pourquoi une IP est-elle bloquée ?

Pour un flux d'inspection en lecture seule via agent, voir le [skill Autosecure](../../skills/autosecure/SKILL.md). Nécessite v3.1.0 ou ultérieur.

```sh
sudo autosecure why 192.0.2.7
sudo autosecure status --json
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run --diff -o ./next.txt
```

<details>
<summary>Vérification en direct et retour arrière (rollback)</summary>

- Sur nftables, `status --json` compare ensembles, hooks et propriété (`matches`, `drift` ou `unverified` ; autres backends : `unchecked`).
- `sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure rollback` restaure la politique précédente en une transaction sans téléchargement.
- Seul nftables prend en charge le rollback ; `/var/lib/autosecure/history.json` conserve deux générations.

</details>

<a id="configuration"></a>

## Configuration

<details>
<summary>Variables d'environnement</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (défaut : `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (défaut : `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (défaut : `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (défaut : `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (défaut : `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (défaut : vide)
- `AUTOSECURE_CACHE_HOURS=1..168` (défaut : `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (entrée uniquement) — [publier et valider une liste](../publishing-feeds.md)
- `AUTOSECURE_EGF=0|1` (défaut : `1`)
- `AUTOSECURE_FIREWALLD_ZONE=<zone>` (défaut : `public`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (défaut : `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (défaut : `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (défaut : `100`)

</details>

<details>
<summary>Choisir un pare-feu</summary>

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### Serveurs gérés

Utilisez **une seule** planification par machine :

- [NixOS avec nftables](../../integrations/nixos/README.md) : importez `services.autosecure` et activez le rafraîchissement au démarrage et quotidien.
- [Ansible sur Debian et Ubuntu](../../integrations/ansible/README.md) : prévisualisez sur votre pare-feu existant puis activez le timer systemd (exemple DevSec inclus).

### Mises à jour planifiées via Cron

<details>
<summary>Linux (APT/RPM/paquet)</summary>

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
<summary>Script uniquement (tout OS)</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## Propriété et migration

Réservez les noms ci-dessous et ne mélangez pas bannissements manuels et flux automatisés.

### Installations nftables existantes

1. Arrêtez l'ancien cron Autosecure et inspectez `sudo nft -a list table inet autosecure`. En présence de `bad_ipv4` ou `bad_ipv6`, le script s'arrête.
2. Pour migrer en parallèle : `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`.
3. Conservez ce `NFT_TABLE` dans cron et retirez les anciennes règles vérifiées via votre gestionnaire de pare-feu.

## Dépannage

<details>
<summary>Téléchargements, cache et tâches cron concurrentes</summary>

Chaque source valide est mise en cache dans `/var/lib/autosecure/feeds/` et les caches personnalisés expirés sont nettoyés. Quand `AUTOSECURE_IPV6_ENABLE=0`, `drop_v6.json` est ignoré. Sous Linux, le verrou utilise `flock` (`refresh.lockfile`) ; ailleurs `refresh.lock` (`refresh.lock/pid`).

</details>

<details>
<summary>nftables (Linux)</summary>

Remplace uniquement les éléments des ensembles dans une transaction `nft -f`, sans vider de table ni de chaîne.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) et ip6tables (IPv6)</summary>

Utilise `iptables-restore --noflush` et un échange atomique d'ipsets.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Réservez les ensembles `as…` dans la zone configurée (`AUTOSECURE_FIREWALLD_ZONE`, défaut `public`) et la politique sortante HOST→zone. Si votre interface active est dans une autre zone (`external`, `dmz`, `FedoraServer`), ajustez `AUTOSECURE_FIREWALLD_ZONE`.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

`ufw prepend` insère les règles en tête et n'ignore que les adresses **exactement** identiques : un CIDR de flux contenant une IP autorisée manuellement sera inséré avant votre règle d'autorisation. Ajoutez vos IP/réseaux d'administration dans `/etc/autosecure/exceptions`. Pour les grandes listes, préférez nft ou ipset.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD et FreeBSD)</summary>

Activez PF et configurez d'abord une ancre dédiée `anchor "autosecure"`.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

Réservez le bloc `# BEGIN AUTOSECURE` / `# END AUTOSECURE`. `AUTOSECURE_EGF=0` vide le bloc géré.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Réservez la table configurée, sa table `_out` et le numéro de règle.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## Optionnel : cohabitation avec CrowdSec

Autosecure rafraîchit les flux publics à intervalle régulier ; [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) réagit aux journaux locaux avec des décisions temporaires. **Aucun n'écrit dans les listes de l'autre.**

<details>
<summary>Exécuter les deux sur la même machine</summary>

1. Fixez `AUTOSECURE_FIREWALL_BACKEND=nft` et réservez `inet autosecure` à Autosecure.
2. Laissez le bouncer CrowdSec gérer ses propres tables (`ip crowdsec` / `ip6 crowdsec6`).
3. Vérifiez l'indépendance avec `sudo cscli decisions list`, `sudo nft list tables` et `sudo nft list table inet autosecure`.

</details>

## Licence et historique

<details>
<summary>MIT, versions antérieures et contributeurs</summary>

Le moteur de remplacement et les éléments propres au projet utilisent la [licence MIT](../../LICENSE.md). Les versions antérieures conservent leurs licences d'origine, dont [le code source GPLv3 précédent](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). Le projet est issu du [script spamhaus de David Cowgill](https://github.com/cowgill/spamhaus) avec les contributions historiques de David Cowgill, Volkan, Anasxrt et 0xh3xa. Cette version remplace l'implémentation historique sans octroyer de nouveaux droits sur ces contributions.

</details>

## Contribuer

Voir [CONTRIBUTING.md](../../CONTRIBUTING.md). `make test` utilise des mocks ; `make validate` exécute ShellCheck et vérifie les flux. Les [tests pare-feu réels](../manual-tests.md) sont strictement manuels.

---

Made with 💙 by <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
