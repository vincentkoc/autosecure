<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Bloquea automáticamente IPs maliciosas usando feeds públicos de amenazas</strong><br>
  Linux · macOS · BSD
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="Última versión"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="Licencia: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux, macOS y BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="5 feeds predeterminados"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 backends de firewall"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="Patrocinar a Vincent Koc en GitHub"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · **Español** · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Demo de Autosecure"/>
</p>

## ¿Por qué Autosecure?

Los feeds de amenazas y listas de bloqueo son útiles, pero convertirlos manualmente en reglas de firewall es repetitivo y frágil. Autosecure gestiona descarga, análisis, validación y actualización de reglas en un solo script compatible con `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD y FreeBSD) e `ipfw` (FreeBSD).

Incluye cinco listas de bloqueo IP muy utilizadas, como Spamhaus DROP, Blocklist.de e IPsum, y permite añadir tus propias listas HTTPS mediante `AUTOSECURE_EXTRA_FEEDS`.

Está diseñado para ser ligero, configurarse una vez con cron diario y gestionar únicamente sus propios conjuntos sin alterar tus reglas existentes.

**¿Actualizando?** Lee [propiedad y migración](#ownership-and-migration) antes de aplicar por primera vez.

<a id="install-autosecure-package"></a>

## Instalar paquete de Autosecure

[Paquetes firmados en Cloudsmith y verificación](../cloudsmith.md) · [Descargas en GitHub Releases](https://github.com/vincentkoc/autosecure/releases/latest). Comprueba la versión disponible en tu gestor de paquetes antes de instalar.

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
<summary>Alpine Linux, Nix y FreeBSD (descargas estables)</summary>

Encuentra estos archivos en la [página de lanzamientos](https://github.com/vincentkoc/autosecure/releases). Instalar un paquete no programa tareas ni aplica reglas.

**Verifica antes de instalar.** Usa las descargas de GitHub o la [guía firmada de Cloudsmith](../cloudsmith.md). En lanzamientos manuales sin certificado de Actions/Sigstore, verifica la firma **Verified** del [commit de sumas de verificación](https://github.com/vincentkoc/autosecure/commit/ce077fd2acaae2659c520306ab451d6346e69136), confirma que su padre es la etiqueta del lanzamiento y valida `sha256sums.txt` con `sha256sum -c --ignore-missing sha256sums.txt` (`sha256 -q` en FreeBSD).

**Para lanzamientos firmados por GitHub Actions:**

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Alpine:** [instala el paquete Alpine firmado](../cloudsmith.md#alpine-linux-310). Tanto el APK como el índice están firmados en el repositorio versionado de Cloudsmith.

**Nix en Linux:** [usa la caché firmada x86_64](../cloudsmith.md#nix-on-linux) o compila `autosecure.nix` localmente:

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** [verifica el port y el archivo fuente](../cloudsmith.md#freebsd-and-other-source-downloads). Compila en un árbol de Ports actualizado:

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

</details>

<details>
<summary>Solo script</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## Qué incluye

- Cinco feeds predeterminados, cinco opcionales y tus propias listas HTTPS
- Filtrado IPv4 e IPv6 opcional, con soporte `ipset` para listas grandes
- Modo simulación (`--dry-run`) para revisar cambios antes de aplicar
- Modo silencioso para cron y caché independiente con caducidad por fuente

<details>
<summary>Fuentes actuales</summary>

**Activos por defecto**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) y [DROPv6](https://www.spamhaus.org/drop/drop_v6.json): entrada y salida (`AUTOSECURE_IPV6_ENABLE=1` para IPv6).
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt) e [IPsum level 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt): solo entrada.

**Opcionales (`AUTOSECURE_OPTIONAL_FEEDS`, separados por coma)**

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), solo TCP local 22.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), solo TCP local 80 y 443.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt), solo informe (sin reglas de firewall).
- `dshield` — [DShield](https://feeds.dshield.org/block.txt), redes entrantes (revisa sus términos no comerciales).
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt), solo entrada (revisa restricciones comerciales).

`ssh` y `web` requieren nftables. GreenSnow fue retirado por disponibilidad intermitente.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

Más fuentes en [threatfeeds.io](https://threatfeeds.io/).

</details>

## Excepciones y seguridad de feeds

Coloca una IP o red por línea en `/etc/autosecure/exceptions` (opcional) o define `AUTOSECURE_EXCEPTIONS_FILE` apuntando a un archivo regular confiable.

```text
192.0.2.7              # admin IP
2001:db8:12::/48       # VPN
```

La siguiente actualización resta estas direcciones incluso dentro de bloques mayores. Autosecure también excluye siempre rangos reservados, loopback, link-local, metadatos, multicast y privados (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`). Nunca inserta reglas de permiso.

<details>
<summary>¿Cuándo se rechaza un feed?</summary>

Tras fusionar solapamientos, ninguna fuente puede incluir redes más amplias que IPv4 `/10` o IPv6 `/20`, ni superar el equivalente de `/6` o `/16`. Frente a la caché vigente, se rechazan variaciones superiores a 8x en direcciones IPv4 (mínimo 256) o en prefijos colapsados IPv6 (mínimo 32). El límite de descarga es de 25 MiB por feed.

</details>

## Vista previa y actualización

Requiere Bash, awk, jq, curl o wget, el CLI de tu firewall y Python 3 (solo biblioteca estándar).

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Revisa la vista previa y migración, luego aplica como root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

## ¿Por qué se bloqueó una IP?

Para flujos de inspección de solo lectura con agentes, consulta el [skill de Autosecure](../../skills/autosecure/SKILL.md). Requiere v3.1.0 o superior.

```sh
sudo autosecure why 192.0.2.7
sudo autosecure status --json
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run --diff -o ./next.txt
```

<details>
<summary>Comprobaciones en vivo y reversión (rollback)</summary>

- En nftables, `status --json` compara conjuntos, hooks y propiedad (`matches`, `drift` o `unverified`; otros backends devuelven `unchecked`).
- `sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure rollback` restaura la política válida anterior en una sola transacción sin descargar feeds.
- Solo nftables soporta rollback; `/var/lib/autosecure/history.json` conserva dos generaciones.

</details>

<a id="configuration"></a>

## Configuración

<details>
<summary>Variables de entorno</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (predeterminado: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (predeterminado: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (predeterminado: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (predeterminado: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (predeterminado: `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (predeterminado: vacío)
- `AUTOSECURE_CACHE_HOURS=1..168` (predeterminado: `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (solo entrada) — [publicar y validar listas](../publishing-feeds.md)
- `AUTOSECURE_EGF=0|1` (predeterminado: `1`)
- `AUTOSECURE_FIREWALLD_ZONE=<zone>` (predeterminado: `public`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (predeterminado: `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (predeterminado: `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (predeterminado: `100`)

</details>

<details>
<summary>Elegir un backend de firewall</summary>

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### Servidores gestionados

Usa **una sola** programación por máquina:

- [NixOS con nftables](../../integrations/nixos/README.md): importa `services.autosecure` y habilita actualizaciones diarias y al arranque.
- [Ansible en Debian y Ubuntu](../../integrations/ansible/README.md): previsualiza sobre tu firewall existente antes de habilitar el temporizador systemd (incluye ejemplo con DevSec).

### Actualizaciones programadas con Cron

<details>
<summary>Linux (APT/RPM/paquete)</summary>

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
<summary>Solo script (cualquier SO)</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## Propiedad y migración

Reserva los nombres siguientes y no mezcles bloqueos manuales con los conjuntos de feeds.

### Instalaciones existentes de nftables

1. Detén solo el cron antiguo de Autosecure e inspecciona `sudo nft -a list table inet autosecure`. Si existen `bad_ipv4` o `bad_ipv6`, el script se detendrá.
2. Para migrar en paralelo usa `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`.
3. Mantén ese `NFT_TABLE` en cron y retira las reglas antiguas verificadas desde tu gestor de firewall.

## Resolución de problemas

<details>
<summary>Descargas, caché y tareas cron simultáneas</summary>

Cada descarga válida se guarda en `/var/lib/autosecure/feeds/` y se limpian las cachés personalizadas expiradas. Con `AUTOSECURE_IPV6_ENABLE=0` se omite `drop_v6.json`. En Linux el bloqueo usa `flock` (`refresh.lockfile`); en otros sistemas usa `refresh.lock` (`refresh.lock/pid`).

</details>

<details>
<summary>nftables (Linux)</summary>

Reemplaza únicamente elementos de conjuntos en una sola transacción `nft -f` sin vaciar tablas ni cadenas.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) e ip6tables (IPv6)</summary>

Usa `iptables-restore --noflush` e intercambio atómico de ipsets.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Reserva los conjuntos `as…` en la zona configurada (`AUTOSECURE_FIREWALLD_ZONE`, predeterminada `public`) y la política de salida HOST→zona. Si tu interfaz activa usa otra zona (`external`, `dmz`, `FedoraServer`), ajusta `AUTOSECURE_FIREWALLD_ZONE`.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

`ufw prepend` inserta reglas de bloqueo al inicio y solo omite direcciones **exactas**: un CIDR del feed que contenga una IP permitida manualmente se insertará antes de tu regla de permiso. Añade tus IPs/redes de administración en `/etc/autosecure/exceptions`. Para listas grandes prefiere nft o ipset.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD y FreeBSD)</summary>

Habilita PF y configura primero un `anchor "autosecure"` dedicado.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

Reserva el bloque `# BEGIN AUTOSECURE` / `# END AUTOSECURE`. `AUTOSECURE_EGF=0` limpia el bloque gestionado.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Reserva la tabla configurada, su compañera `_out` y el número de regla.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## Opcional: ejecutar junto con CrowdSec

Autosecure actualiza feeds públicos de forma programada; [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) actúa sobre registros locales con decisiones temporales. **Ninguno necesita escribir en las listas del otro.**

<details>
<summary>Ejecutar ambos en la misma máquina</summary>

1. Fija `AUTOSECURE_FIREWALL_BACKEND=nft` y reserva `inet autosecure` para Autosecure.
2. Mantén el bouncer de CrowdSec en sus propias tablas (`ip crowdsec` / `ip6 crowdsec6`).
3. Verifica la independencia con `sudo cscli decisions list`, `sudo nft list tables` y `sudo nft list table inet autosecure`.

</details>

## Licencia e historial

<details>
<summary>MIT, versiones anteriores y colaboradores</summary>

El tiempo de ejecución de reemplazo y el material propio del proyecto usan la [licencia MIT](../../LICENSE.md). Las versiones anteriores conservan sus licencias originales, incluido [el código fuente GPLv3 previo](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). El proyecto surgió a partir del [script spamhaus de David Cowgill](https://github.com/cowgill/spamhaus); entre sus colaboradores históricos están David Cowgill, Volkan, Anasxrt y 0xh3xa. Esta revisión reemplaza la implementación histórica sin conceder nuevos derechos sobre dichas contribuciones.

</details>

## Contribuir

Consulta [CONTRIBUTING.md](../../CONTRIBUTING.md). `make test` usa mocks; `make validate` ejecuta ShellCheck y verifica feeds. Las [pruebas con firewall real](../manual-tests.md) son manuales únicamente.

---

Made with 💙 by <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
