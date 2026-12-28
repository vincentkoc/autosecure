<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Blocage automatique des adresses IP à partir de flux publics de renseignements sur les menaces et de listes de blocage sous Linux, macOS et BSD.</strong>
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
  <img src="../../screenshot.png" alt="Démonstration d’Autosecure"/>
</p>

## Pourquoi Autosecure ?

Les flux de renseignements sur les menaces et les listes de blocage sont utiles, mais les convertir à la main en règles de pare-feu est une tâche répétitive et sujette aux erreurs. Un seul script, Autosecure, se charge du téléchargement, de l’analyse des données, de leur validation et de la mise à jour des règles. Il prend en charge `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD et FreeBSD) et `ipfw` (FreeBSD).

J’ai inclus cinq flux issus de listes de blocage d’adresses IP parmi les plus utilisées au monde, dont Spamhaus DROP, Blocklist.de et IPsum. Vous pouvez aussi ajouter vos propres listes HTTPS avec `AUTOSECURE_EXTRA_FEEDS`.

Je cherchais un outil léger que je pourrais configurer une fois pour toutes et laisser cron exécuter chaque jour. Autosecure gère sa propre liste de blocage et a été conçu pour ne pas toucher aux règles de pare-feu existantes. Prévisualisez les règles, vérifiez le résultat de la première exécution, puis laissez cron prendre le relais.

**Vous passez à une nouvelle version ?** Lisez la section [Gestion des ressources et migration](#ownership-and-migration) avant la première application des règles. Le script n’efface jamais une table pour en prendre le contrôle. Les anciennes versions et les paquets des distributions peuvent encore utiliser l’ancien moteur d’exécution.

<a id="install-autosecure-package"></a>

## Installer le paquet Autosecure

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
<summary>Alpine Linux, Nix et FreeBSD (téléchargement des versions stables)</summary>

Vous trouverez ces fichiers sur la [page des versions](https://github.com/vincentkoc/autosecure/releases). Ils ne sont pas disponibles pour les anciennes versions. L’installation d’un paquet ne planifie aucune tâche et n’applique aucune règle.

**Vérifiez les fichiers avant l’installation.** Pour la [v3.0.0](https://github.com/vincentkoc/autosecure/releases/tag/v3.0.0), téléchargez les paquets directement depuis GitHub. Cette version publiée manuellement ne dispose pas de certificat Actions/Sigstore. Ouvrez le commit des sommes de contrôle indiqué dans les notes de version, vérifiez que GitHub affiche la mention **Verified** pour sa signature et confirmez que son parent est bien le commit portant l’étiquette de la version. Comparez `sha256sums.txt` octet par octet avec le manifeste du commit contenant les sommes de contrôle. Sous Linux, exécutez `sha256sum -c --ignore-missing sha256sums.txt` et assurez-vous que **chaque** fichier dont vous avez besoin figure dans la liste et passe la vérification. Sous FreeBSD, comparez le résultat de `sha256 -q filename` au manifeste.

**Pour les versions signées par GitHub Actions :** téléchargez les fichiers dont vous avez besoin ainsi que `sha256sums.txt`, `sha256sums.txt.sig` et `sha256sums.txt.pem` dans un répertoire vide. Si la version a été générée à partir d’une étiquette Git, affectez à `TAG` le nom de cette étiquette et exécutez :

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Ne poursuivez que si la signature est valide. Pour chaque paquet ou recette de construction, utilisez `sha256sum` (`sha256 -q` sous FreeBSD), puis comparez l’empreinte et le nom du fichier aux valeurs du manifeste signé. Pour les versions générées manuellement, vérifiez la référence Git effectivement utilisée par le workflow au lieu de supposer qu’il s’agit d’une étiquette.

**Alpine :** le paquet APK `noarch` utilise Bash, curl, jq et nftables. C’est un paquet local qui ne provient pas d’un dépôt Alpine. Après avoir vérifié les sommes de contrôle signées comme indiqué ci-dessus, installez uniquement ce fichier en tant que root (`--allow-untrusted` s’applique à cette commande car le paquet ne porte pas la signature d’un dépôt Alpine) :

```sh
apk add --allow-untrusted "./autosecure-${TAG#v}-r0.apk"
```

**Nix sous Linux :** téléchargez `autosecure.nix`. Cette recette récupère l’archive exacte de la version grâce à son empreinte SHA-256 et inclut les outils pour nftables. Une fois `<nixpkgs>` configuré :

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD :** téléchargez `freebsd-port-${TAG}.tar.gz`. Il s’agit d’un port local et non d’un paquet `pkg` précompilé. Assurez-vous que l’arborescence des ports est à jour, décompressez l’archive dans un répertoire vide, puis construisez le paquet :

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

Installez le paquet obtenu avec `pkg add`. Avant la première exécution, choisissez `ipfw` ou configurez une ancre `pf`.

</details>

<details>
<summary>Script seul</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## Fonctionnalités

- Cinq flux par défaut, cinq sources facultatives et vos propres listes HTTPS
- Filtrage IPv4 et, en option, IPv6, avec prise en charge d’`ipset` pour les listes volumineuses
- Mode simulation pour voir ce qui changerait avant d’appliquer les règles
- Exécution silencieuse par cron et cache à durée de validité limitée pour chaque flux

<details>
<summary>Sources de données actuelles</summary>

**Activées par défaut**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) et [DROPv6](https://www.spamhaus.org/drop/drop_v6.json) : trafic entrant et sortant. Le filtrage IPv6 nécessite `AUTOSECURE_IPV6_ENABLE=1`.
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt) et [IPsum niveau 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt) : trafic entrant uniquement. À ce niveau, IPsum ne retient que les adresses signalées par au moins cinq sources.

**Facultatives** — indiquez les sources de votre choix dans `AUTOSECURE_OPTIONAL_FEEDS`, en les séparant par des virgules :

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), uniquement sur le port TCP local 22.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), uniquement sur les ports TCP locaux 80 et 443. N’utilisez cette source que si vous voyez l’adresse IP du client et non celle d’un CDN.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt), à titre informatif uniquement. Le journal indique le nombre d’adresses et l’aperçu les affiche en commentaire. Cette source ne génère aucune règle de pare-feu.
- `dshield` — [DShield](https://feeds.dshield.org/block.txt), filtrage du trafic entrant par réseau et non par hôte. Vérifiez d’abord les conditions relatives à l’usage non commercial.
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt), trafic entrant uniquement. Vérifiez d’abord les restrictions applicables aux services payants.

`ssh` et `web` nécessitent nftables. Les autres pare-feu refusent cette configuration plutôt que de bloquer tous les ports. Si une adresse figure aussi dans un flux par défaut, les règles de ce flux continuent de s’appliquer. GreenSnow n’est plus inclus en raison de sa disponibilité intermittente.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

Pour découvrir d’autres sources, consultez [threatfeeds.io](https://threatfeeds.io/).

</details>

## Prévisualiser et mettre à jour les règles

Vous aurez besoin de Bash, d’awk, de jq pour les données JSON de Spamhaus, d’une version récente de curl ou de wget et de l’outil en ligne de commande du pare-feu choisi. Firewalld et UFW utilisent aussi la bibliothèque standard de Python 3 pour fusionner les plages réseau qui se chevauchent. N’utilisez que des flux HTTPS de confiance. Consultez les conditions de chaque fournisseur avant de redistribuer ses données.

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

La prévisualisation n’interroge pas les objets existants du pare-feu, ne modifie pas le cache et n’exécute aucune commande du pare-feu. L’aperçu illustre la configuration initiale et la mise à jour des règles. Ce n’est pas un script exécutable. Sans `-o`, la commande affiche le chemin du rapport temporaire à accès privé.

<a id="configuration"></a>

## Configuration

Sur les machines équipées de plusieurs gestionnaires de pare-feu, indiquez explicitement lequel utiliser. Le mode `auto` privilégie pf sous Darwin et OpenBSD, ipfw sous FreeBSD s’il est disponible, et nft sous Linux. `AUTOSECURE_EGF=1` active le filtrage par destination pour Spamhaus DROP uniquement. La prise en charge d’IPv6 est désactivée par défaut. Avant de désactiver la gestion d’IPv6, retirez explicitement les anciens points d’accroche ip6tables.

<details>
<summary>Variables d’environnement</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (par défaut : `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (par défaut : `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (par défaut : `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (par défaut : `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (par défaut : `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (sélection libre ; aucun flux par défaut)
- `AUTOSECURE_CACHE_HOURS=1..168` (par défaut : `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (trafic entrant uniquement)
- `AUTOSECURE_EGF=0|1` (par défaut : `1`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (par défaut : `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (par défaut : `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (par défaut : `100`)

</details>

<details>
<summary>Choisir un gestionnaire de pare-feu</summary>

Utilisez `AUTOSECURE_FIREWALL_BACKEND` pour remplacer la sélection automatique. Par exemple :

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### Planifier les mises à jour avec cron

Après une première exécution manuelle réussie, utilisez `sudo crontab -e` et choisissez l’exemple qui correspond à votre installation. Ces tâches s’exécutent tous les jours à 3 h du matin. Si vous avez choisi un nom de table personnalisé lors de la migration, conservez-le.

<details>
<summary>Linux (installation par APT, RPM ou autre paquet)</summary>

Remplacez `nft` par le gestionnaire de pare-feu que vous avez testé.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS (installation avec Homebrew)</summary>

Sur les Mac à processeur Intel, remplacez `/opt/homebrew` par `/usr/local`. Configurez d’abord votre ancre pf.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /opt/homebrew/bin/autosecure -q
```

</details>

<details>
<summary>Installation du script seul (tous systèmes)</summary>

Indiquez le chemin absolu du script et assurez-vous que le PATH de cron permet de trouver Bash.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## Gestion des ressources et migration

Réservez les noms ci-dessous à Autosecure. N’enregistrez ni blocages manuels ni décisions de tiers dans les ensembles alimentés par les flux. Avant de modifier le pare-feu, vérifiez comment vous accédez à la machine pour l’administrer et assurez-vous de disposer d’une console de secours.

### Installations nftables existantes

1. Pendant la migration, suspendez uniquement l’ancienne tâche cron d’Autosecure. Examinez le résultat de `sudo nft -a list table inet autosecure`. Si `bad_ipv4` ou `bad_ipv6` existent, le script s’arrête plutôt que de supposer qu’il en a la gestion.
2. Pour préparer la nouvelle configuration en parallèle des anciennes règles, choisissez un autre nom encore inutilisé, par exemple `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`. Vérifiez les points d’accroche et le contenu de la nouvelle table avec `sudo nft list table inet autosecure_feeds`, puis relancez la mise à jour.
3. Conservez la même valeur de `NFT_TABLE` dans cron. Utilisez votre gestionnaire de pare-feu pour retirer uniquement les règles et ensembles dont vous avez vérifié qu’ils appartiennent à l’ancienne installation. Les anciennes règles restent en vigueur tant que vous ne les avez pas retirées. Ne supprimez pas de table partagée et ne videz pas le jeu de règles.

## Dépannage

<details>
<summary>Téléchargements, cache et chevauchement des tâches cron</summary>

Une fois les règles appliquées avec succès, Autosecure enregistre séparément chaque fichier téléchargé et validé dans `/var/lib/autosecure/feeds/`. Si un téléchargement échoue, Autosecure vérifie à nouveau la dernière copie valide du flux concerné et peut l’utiliser jusqu’à 48 heures après son téléchargement, même si les autres flux ont bien été actualisés. Les flux expirés ou désactivés sont ignorés. S’il ne reste aucune liste de blocage générale utilisable, le pare-feu reste inchangé. Le fichier `/var/lib/autosecure/blocked_ips.txt` est un instantané, pas une solution de repli pour appliquer les règles. Conservez le répertoire d’état, y compris les informations sur la propriété des ressources. Veillez à ce qu’un seul processus à la fois modifie le pare-feu. En cas d’interruption, assurez-vous qu’aucune tâche n’est en cours avant de supprimer un répertoire `refresh.lock` vide devenu obsolète.

</details>

<details>
<summary>nftables (Linux)</summary>

La prise en charge des commentaires sur les ensembles nommés et de la fusion automatique des intervalles est requise. Dans `inet autosecure`, les points d’accroche `as_input`, `as_forward` et `as_output` font référence à `as_src4`, `as_src6`, `as_dst4` et `as_dst6`. Les ensembles facultatifs propres aux services `as_ssh4`, `as_ssh6`, `as_web4` et `as_web6` ne sont rattachés qu’à `as_input`. Désactiver un service vide les ensembles correspondants. Lors de la configuration initiale, la création d’un objet échoue s’il existe déjà. À chaque mise à jour, Autosecure vérifie les commentaires qui identifient le propriétaire et les points d’accroche, puis remplace uniquement les éléments des ensembles en une seule transaction `nft -f`. Aucune table ni chaîne n’est vidée. Les tables marquées comme inactives sont refusées. Si les ensembles de destinations sont vides, le filtrage du trafic sortant est désactivé. Si le noyau rejette le lot de modifications, son état antérieur reste intact.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) et ip6tables (IPv6)</summary>

Réservez les chaînes `Autosecure`, `AutosecureAct`, `AutosecureOut`, les sauts inconditionnels vers ces chaînes et, le cas échéant, les ensembles ipset `AutosecureInV4`, `AutosecureInV6`, `AutosecureOutV4` et `AutosecureOutV6`. Autosecure utilise `iptables-restore --noflush` et, pour ipset, prépare un ensemble temporaire avant de le permuter avec l’ensemble actif. Les modifications IPv4 et IPv6 sont appliquées séparément. Les sauts existants conservent leur position. Vérifiez leur ordre par rapport aux éventuelles règles d’acceptation qui mettent fin au traitement.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Réservez les ensembles `as…` générés dans la zone public ainsi que la politique de trafic sortant de HOST vers public. L’administrateur doit activer la configuration permanente initiale : le script se termine avec un code de retour non nul au lieu de recharger l’intégralité du pare-feu. Examinez les modifications en attente, procédez à un rechargement contrôlé, puis relancez le script. Il synchronise alors les entrées actives et permanentes. En cas d’entrée inattendue ou d’interruption de la synchronisation, effectuez une vérification manuelle.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

UFW doit être actif et prendre en charge l’affichage numéroté des règles, leur insertion en tête de liste et les commentaires. Les règles existantes pour une adresse, y compris les autorisations manuelles, sont prioritaires. Seules les règles qui correspondent exactement aux règles attendues et portent la marque propre à l’installation peuvent expirer. Les mises à jour ne sont atomiques ni avec UFW ni avec firewalld. Autosecure ne prend pas en charge la gestion des anciennes règles non marquées. Examinez-les séparément. Pour les flux volumineux, préférez nft ou ipset.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD et FreeBSD)</summary>

Commencez par activer PF et configurer une ancre dédiée `anchor "autosecure"` dans le jeu de règles actif. Le script charge uniquement cette ancre et met à jour `autosecure_bad_hosts` et `autosecure_bad_dst` séparément. Il ne modifie ni ne recharge jamais la configuration globale. Consultez le résultat de `pfctl -a autosecure -s rules`.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

Dans le fichier de blocage existant, réservez le bloc délimité par `# BEGIN AUTOSECURE` et `# END AUTOSECURE`. CSF recharge sa configuration avec `csf -r`. Les entrées CSF ordinaires peuvent bloquer le trafic dans les deux sens. Seule la liste DROP est donc appliquée. **Définir `AUTOSECURE_EGF=0` vide le bloc géré par Autosecure dans CSF.** Pour filtrer uniquement le trafic entrant, utilisez un autre gestionnaire de pare-feu.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Réservez la table configurée, la table associée portant le suffixe `_out` et l’emplacement de la règle. Avant la mise à niveau, vérifiez si une ancienne règle de trafic sortant fait référence à la table du trafic entrant et, si c’est le cas, retirez-la. Chaque table est permutée séparément. La configuration s’interrompt si une règle inconnue occupe l’emplacement réservé. Le script ne supprime aucune règle par son numéro. Retirez explicitement toute ancienne règle de trafic sortant avant de désactiver le filtrage en sortie.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## Facultatif : utiliser Autosecure avec CrowdSec

Autosecure actualise les flux publics d’adresses IP à intervalles réguliers. [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) peut intervenir entre deux mises à jour en s’appuyant sur les journaux locaux et des décisions à durée limitée. **Aucun des deux outils n’a besoin d’un accès en écriture aux listes de l’autre.** Autosecure n’installe, n’interroge et ne configure pas CrowdSec. Il n’a besoin d’aucune clé d’API.

<details>
<summary>Exécuter les deux outils sur la même machine</summary>

1. Fixez `AUTOSECURE_FIREWALL_BACKEND=nft` pour la tâche de mise à jour des flux. Réservez à Autosecure les ensembles de la table `inet autosecure` alimentés par ces flux.
2. Si vous utilisez déjà le composant de blocage de CrowdSec pour le pare-feu (« bouncer »), laissez-le en mode géré avec ses propres tables (généralement `ip crowdsec` et `ip6 crowdsec6`). Si vous utilisez le [mode « set-only »](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables), créez des ensembles distincts avec expiration des entrées et des points d’accroche séparés en suivant les instructions de CrowdSec. Ne configurez jamais le composant de blocage pour qu’il utilise les ensembles de flux ou de services d’Autosecure.
3. Vérifiez les résultats de `sudo cscli decisions list`, `sudo nft list tables` et `sudo nft list table inet autosecure` avant et après une mise à jour normale. Les tables et les délais d’expiration du composant de blocage doivent rester indépendants. Une adresse bloquée par les deux sources le reste tant que **les deux** ne l’ont pas retirée de leurs listes. N’ajoutez pas de décisions temporaires au cache des flux.

Par exemple, un scénario d’analyse des journaux web peut déclencher une décision temporaire pour une activité qui n’apparaissait pas dans les listes de la veille. Derrière un CDN, appliquez les décisions qui concernent les clients dont l’adresse a été vérifiée au niveau d’un proxy inverse compatible, plutôt que de bloquer l’adresse IP partagée du proxy sur le serveur d’origine. Un flux d’adresses IP ne permet ni d’identifier un framework d’IA ni d’empêcher l’utilisation abusive d’un compte valide.

</details>

## Licence et historique

<details>
<summary>Licence MIT, versions précédentes et contributeurs</summary>

Dans cette révision, le nouveau moteur d’exécution et les éléments dont le projet détient les droits sont placés sous [licence MIT](../../LICENSE.md). Les versions antérieures conservent leurs licences d’origine, notamment [l’ancien code source sous GPLv3](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). Le projet est né du [script spamhaus de David Cowgill](https://github.com/cowgill/spamhaus). Parmi les contributeurs historiques figurent David Cowgill, Volkan, Anasxrt et 0xh3xa. Cette version remplace l’implémentation d’origine sans accorder de nouveaux droits sur leurs contributions. Les données des flux externes, les outils et le Contributor Covenant, dont les auteurs sont crédités, restent soumis à leurs conditions respectives.

</details>

## Contribuer

Consultez [CONTRIBUTING.md](../../CONTRIBUTING.md). `make test` utilise des composants simulés. `make validate` exécute également ShellCheck et vérifie les flux sur le réseau. L’intégration continue n’exécute le test du noyau que dans un espace de noms réseau créé pour le test puis supprimé.

---

Réalisé avec 💙 par <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
