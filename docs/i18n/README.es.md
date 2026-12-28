<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Bloqueo automático de direcciones IP para Linux, macOS y BSD a partir de fuentes públicas de información sobre amenazas y listas de bloqueo.</strong>
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="Última versión"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="Licencia: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux, macOS y BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="5 fuentes predeterminadas"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 motores de cortafuegos"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="Patrocina a Vincent Koc en GitHub"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · **Español** · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Demostración de Autosecure"/>
</p>

## ¿Por qué Autosecure?

Las fuentes de información sobre amenazas y las listas de bloqueo son útiles, pero convertirlas a mano en reglas de cortafuegos es una tarea repetitiva y propensa a errores. Autosecure se encarga de descargar, analizar y validar los datos y de actualizar las reglas con un único script. Es compatible con `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD y FreeBSD) e `ipfw` (FreeBSD).

He incluido cinco fuentes de algunas de las listas de bloqueo de IP más populares del mundo, entre ellas Spamhaus DROP, Blocklist.de e IPsum. También puedes añadir tus propias listas por HTTPS con `AUTOSECURE_EXTRA_FEEDS`.

Quería una herramienta ligera que pudiera configurar una sola vez y dejar que cron la ejecutara a diario. Autosecure gestiona su propia lista de bloqueo y está diseñado para no alterar las reglas que ya tienes en el cortafuegos. Revisa la vista previa de las reglas, comprueba la primera ejecución y olvídate del resto.

**¿Vas a actualizar Autosecure?** Lee [Propiedad y migración](#ownership-and-migration) antes de aplicar las reglas por primera vez. El script no borrará ninguna tabla para hacerse cargo de ella. Es posible que las versiones anteriores y los paquetes de las distribuciones aún usen el entorno de ejecución anterior.

<a id="install-autosecure-package"></a>

## Instalación del paquete de Autosecure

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
<summary>Alpine Linux, Nix y FreeBSD (descargas de versiones estables)</summary>

Busca estos archivos en la [página de versiones](https://github.com/vincentkoc/autosecure/releases). Las versiones antiguas no los incluyen. Instalar un paquete no programa ninguna tarea ni aplica reglas.

**Verifica los archivos antes de instalarlos.** Para la [v3.0.0](https://github.com/vincentkoc/autosecure/releases/tag/v3.0.0), descarga los paquetes directamente de GitHub. Esta versión se publicó manualmente y no tiene certificado de Actions/Sigstore. Abre el enlace al commit de las sumas de comprobación que aparece en las notas de la versión, comprueba que GitHub muestre la firma como **Verified** y confirma que el commit padre sea el que lleva la etiqueta de la versión. Compara `sha256sums.txt` byte por byte con el manifiesto de ese commit. En Linux, ejecuta `sha256sum -c --ignore-missing sha256sums.txt` y comprueba que **cada uno** de los archivos que necesitas aparezca en la lista y supere la verificación. En FreeBSD, compara el resultado de `sha256 -q filename` con el manifiesto.

**Para las versiones firmadas por GitHub Actions:** descarga los archivos que necesites junto con `sha256sums.txt`, `sha256sums.txt.sig` y `sha256sums.txt.pem` en un directorio vacío. Si la compilación se hizo a partir de una etiqueta, asigna a `TAG` la etiqueta de la versión y ejecuta:

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Continúa solo si la firma es válida. Ejecuta `sha256sum` (`sha256 -q` en FreeBSD) para cada paquete o receta de compilación y compara tanto el hash como el nombre del archivo con el manifiesto firmado. En las compilaciones manuales, verifica la referencia real del flujo de trabajo en lugar de dar por hecho que se usó una etiqueta.

**Alpine:** el APK `noarch` usa Bash, curl, jq y nftables. Es un paquete local, no un paquete del repositorio de Alpine. Tras verificar las sumas de comprobación firmadas como se indica arriba, instala únicamente ese archivo como root (`--allow-untrusted` se aplica a este comando porque el paquete no lleva la firma del repositorio de Alpine):

```sh
apk add --allow-untrusted "./autosecure-${TAG#v}-r0.apk"
```

**Nix en Linux:** descarga `autosecure.nix`. Esta receta obtiene el archivo exacto de la versión mediante su hash SHA-256 e incluye las herramientas para nftables. Con `<nixpkgs>` ya configurado, ejecuta:

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** descarga `freebsd-port-${TAG}.tar.gz`. Se trata de un port local, no de un paquete `pkg` precompilado. Con el árbol de Ports al día, descomprime el archivo en un directorio vacío y compila el paquete:

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

Instala el paquete resultante con `pkg add`. Antes de la primera ejecución, elige `ipfw` o configura un anclaje de `pf`.

</details>

<details>
<summary>Solo el script</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## Qué incluye

- Cinco fuentes predeterminadas, cinco opcionales y tus propias listas por HTTPS
- Filtrado de IPv4 y, opcionalmente, de IPv6, con compatibilidad con `ipset` para listas grandes
- Un modo de simulación para ver qué cambiaría antes de aplicar las reglas
- Ejecuciones silenciosas desde cron y una caché con caducidad para cada fuente

<details>
<summary>Fuentes disponibles actualmente</summary>

**Activadas de forma predeterminada**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) y [DROPv6](https://www.spamhaus.org/drop/drop_v6.json): tráfico entrante y saliente. El filtrado de IPv6 requiere `AUTOSECURE_IPV6_ENABLE=1`.
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt) e [IPsum de nivel 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt): solo tráfico entrante. Para que IPsum incluya una dirección en este nivel, debe figurar en al menos cinco fuentes.

**Opcionales**: asigna a `AUTOSECURE_OPTIONAL_FEEDS` las opciones que quieras, separadas por comas:

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), solo para el puerto TCP local 22.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), solo para los puertos TCP locales 80 y 443. Úsala donde veas la IP del cliente y no la de una CDN.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt), solo para informes. Consulta el recuento en el registro y las direcciones en forma de comentarios en la vista previa. Esta fuente no genera reglas de cortafuegos.
- `dshield` — [DShield](https://feeds.dshield.org/block.txt), para tráfico entrante de redes completas, no de equipos individuales. Consulta primero las condiciones de uso no comercial.
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt), solo para tráfico entrante. Consulta primero las restricciones aplicables a los servicios de pago.

`ssh` y `web` requieren nftables. Los demás motores rechazan esta configuración en lugar de bloquear todos los puertos. Si una dirección también aparece en una fuente predeterminada, se le siguen aplicando las reglas de esa fuente. GreenSnow ya no se incluye debido a su disponibilidad intermitente.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

Para descubrir más fuentes, visita [threatfeeds.io](https://threatfeeds.io/).

</details>

## Vista previa y actualización

Necesitas Bash, awk, jq para el JSON de Spamhaus, una versión reciente de curl o wget y la interfaz de línea de comandos del cortafuegos que elijas. Firewalld y UFW también usan la biblioteca estándar de Python 3 para combinar redes que se solapan. Usa únicamente fuentes HTTPS de confianza. Lee las condiciones de cada proveedor antes de redistribuir sus datos.

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

La vista previa no examina los objetos existentes del cortafuegos, no modifica la caché ni ejecuta comandos del cortafuegos. Muestra cómo se realizan la configuración inicial y la actualización; no es un script ejecutable. Si omites `-o`, el comando muestra la ruta de un informe temporal privado.

<a id="configuration"></a>

## Configuración

En equipos con varios gestores de cortafuegos, selecciona un motor de forma explícita. El modo `auto` da preferencia a pf en Darwin/OpenBSD, a ipfw en FreeBSD si está disponible y a nft en Linux. `AUTOSECURE_EGF=1` activa el filtrado por destino solo para Spamhaus DROP. El filtrado de IPv6 debe activarse expresamente. Antes de desactivar la gestión de IPv6, retira de forma explícita los antiguos puntos de enganche de ip6tables.

<details>
<summary>Variables de entorno</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (valor predeterminado: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (valor predeterminado: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (valor predeterminado: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (valor predeterminado: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (valor predeterminado: `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (elige cualquier combinación; de forma predeterminada, ninguna)
- `AUTOSECURE_CACHE_HOURS=1..168` (valor predeterminado: `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (solo tráfico entrante)
- `AUTOSECURE_EGF=0|1` (valor predeterminado: `1`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (valor predeterminado: `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (valor predeterminado: `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (valor predeterminado: `100`)

</details>

<details>
<summary>Cómo elegir el motor del cortafuegos</summary>

Usa `AUTOSECURE_FIREWALL_BACKEND` para sustituir la selección automática por la que prefieras. Por ejemplo:

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### Actualizaciones programadas con cron

Una vez que hayas ejecutado Autosecure manualmente con éxito, usa `sudo crontab -e` y elige el ejemplo que corresponda a tu instalación. Los ejemplos programan la ejecución diaria a las 3:00 de la madrugada. Si usaste un nombre de tabla personalizado durante la migración, consérvalo.

<details>
<summary>Linux (instalación mediante APT, RPM u otro paquete)</summary>

Sustituye `nft` por el motor que hayas probado.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS (instalación con Homebrew)</summary>

En los Mac con procesador Intel, sustituye `/opt/homebrew` por `/usr/local`. Configura primero el anclaje de pf.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /opt/homebrew/bin/autosecure -q
```

</details>

<details>
<summary>Instalación de solo el script (cualquier sistema operativo)</summary>

Usa la ruta completa del script y comprueba que Bash esté en el PATH de cron.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## Propiedad y migración

Reserva los nombres que se indican a continuación. No guardes bloqueos manuales ni decisiones de terceros en los conjuntos de las fuentes. Antes de aplicar cambios al cortafuegos, comprueba cómo accedes al equipo para administrarlo y asegúrate de disponer de una consola de recuperación.

### Instalaciones existentes de nftables

1. Durante la migración, detén solo la antigua tarea de cron de Autosecure. Revisa la salida de `sudo nft -a list table inet autosecure`. Si existen `bad_ipv4` o `bad_ipv6`, el script se detiene en lugar de intentar adivinar a quién pertenecen.
2. Para preparar la nueva tabla sin retirar las reglas anteriores, usa otro nombre que esté libre, por ejemplo, `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`. Verifica sus puntos de enganche y su contenido con `sudo nft list table inet autosecure_feeds` y repite la actualización.
3. Mantén el mismo valor de `NFT_TABLE` en cron. Usa el gestor del cortafuegos para retirar únicamente las reglas y los conjuntos que hayas identificado como parte de la instalación anterior. Las reglas antiguas siguen vigentes hasta que las retires. No elimines una tabla compartida ni vacíes el conjunto de reglas.

## Solución de problemas

<details>
<summary>Descargas, caché y tareas de cron que se solapan</summary>

Tras aplicar las reglas correctamente, Autosecure guarda cada descarga válida por separado en `/var/lib/autosecure/feeds/`. Si falla una descarga, Autosecure vuelve a validar la última copia válida de esa fuente y la usa hasta que se cumplan 48 horas desde su descarga, aunque las demás fuentes se actualicen correctamente. Se omiten las fuentes caducadas o desactivadas. Si no queda ninguna lista de bloqueo general utilizable, el cortafuegos no se modifica. `/var/lib/autosecure/blocked_ips.txt` es una instantánea, no una copia de respaldo para aplicar reglas. Conserva el directorio de estado, incluidos los registros de propiedad. Asegúrate de que solo un proceso a la vez modifique el cortafuegos. Si se interrumpe una ejecución, confirma que no haya ninguna tarea activa antes de eliminar un directorio `refresh.lock` vacío que haya quedado en desuso.

</details>

<details>
<summary>nftables (Linux)</summary>

Requiere compatibilidad con comentarios en conjuntos con nombre y con la fusión automática de intervalos. En `inet autosecure`, los puntos de enganche `as_input`, `as_forward` y `as_output` hacen referencia a `as_src4`, `as_src6`, `as_dst4` y `as_dst6`. Los conjuntos de servicios opcionales `as_ssh4`, `as_ssh6`, `as_web4` y `as_web6` se vinculan solo a `as_input`. Al desactivar un servicio, se vacían sus conjuntos. En la configuración inicial, los objetos se crean en modo exclusivo. En cada actualización, el script comprueba los comentarios de propiedad y los puntos de enganche y luego sustituye únicamente los elementos de los conjuntos en una sola transacción de `nft -f`. No se vacía ninguna tabla ni cadena. El script rechaza las tablas inactivas. Si los conjuntos de destino están vacíos, se desactiva el filtrado de salida. Si se rechaza un lote, el estado anterior del núcleo permanece intacto.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) e ip6tables (IPv6)</summary>

Reserva las cadenas `Autosecure`, `AutosecureAct` y `AutosecureOut`, los saltos incondicionales a ellas y, si corresponde, los conjuntos ipset `AutosecureInV4`, `AutosecureInV6`, `AutosecureOutV4` y `AutosecureOutV6`. El script usa `iptables-restore --noflush` y, para ipset, intercambia los conjuntos activos por otros preparados de antemano. Los cambios de IPv4 e IPv6 se confirman por separado. Los saltos existentes conservan su posición. Comprueba el orden de los saltos respecto a cualquier regla de aceptación que ponga fin al procesamiento.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Reserva los conjuntos `as…` generados en la zona pública y la política de salida de HOST hacia la zona pública. La configuración permanente inicial requiere que el administrador la active: el script termina con un código distinto de cero en lugar de recargar todo el cortafuegos. Revisa los cambios pendientes, organiza una recarga controlada y vuelve a ejecutar el script. A partir de entonces, el script sincroniza las entradas activas y las permanentes. Si aparecen entradas inesperadas o se interrumpe la sincronización, revisa el estado manualmente.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

UFW debe estar activo y permitir consultar el estado con reglas numeradas, añadir reglas al principio e incluir comentarios. Las entradas existentes para una dirección tienen prioridad, incluidas las que permiten el acceso de forma manual. Solo pueden caducar las reglas que coincidan exactamente y lleven la etiqueta propia de la instalación. Las actualizaciones no son atómicas ni en UFW ni en firewalld. El script no se hace cargo de las reglas antiguas sin etiqueta. Revísalas por separado. Para fuentes grandes, es preferible usar nft o ipset.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD y FreeBSD)</summary>

Primero activa PF y configura un anclaje exclusivo con `anchor "autosecure"` en el conjunto de reglas activo. El script carga solo este anclaje y actualiza `autosecure_bad_hosts` y `autosecure_bad_dst` por separado; nunca modifica ni recarga la configuración global. Consulta `pfctl -a autosecure -s rules`.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

Reserva el bloque delimitado por `# BEGIN AUTOSECURE` y `# END AUTOSECURE` en el archivo de denegaciones existente. CSF recarga su configuración con `csf -r`. Las entradas simples de CSF pueden bloquear el tráfico en ambos sentidos, por lo que solo se aplica DROP. **Al establecer `AUTOSECURE_EGF=0`, se vacía el bloque de CSF gestionado por Autosecure.** Para filtrar solo el tráfico entrante, usa otro motor.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Reserva la tabla configurada, su tabla complementaria con el sufijo `_out` y la posición de la regla. Antes de actualizar, comprueba si hay una regla de salida antigua que haga referencia a la tabla de entrada y retírala una vez identificada. Cada tabla se intercambia por separado. Si la posición está ocupada por una regla desconocida, la configuración se detiene. El script no elimina ningún número de regla; retira explícitamente la regla de salida antigua antes de desactivar el filtrado de salida.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## Opcional: uso junto con CrowdSec

Autosecure actualiza las listas públicas de IP según el horario programado. [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) puede actuar entre actualizaciones mediante registros locales y decisiones de duración limitada. **Ninguno de los dos productos necesita permiso de escritura en las listas del otro.** Autosecure no instala, consulta ni configura CrowdSec y no necesita una clave de API.

<details>
<summary>Cómo ejecutar ambos en el mismo equipo</summary>

1. Fija `AUTOSECURE_FIREWALL_BACKEND=nft` para la tarea de actualización de las fuentes. Reserva para Autosecure los conjuntos de las fuentes de `inet autosecure`.
2. Si ya usas el componente de bloqueo de CrowdSec para el cortafuegos (bouncer), déjalo en modo gestionado con sus propias tablas (normalmente `ip crowdsec` e `ip6 crowdsec6`). Si usas el [modo de solo conjuntos](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables), sigue las instrucciones de CrowdSec para crear conjuntos con caducidad y puntos de enganche independientes. Nunca configures el bouncer para que use los conjuntos de fuentes o de servicios de Autosecure.
3. Comprueba la salida de `sudo cscli decisions list`, `sudo nft list tables` y `sudo nft list table inet autosecure` antes y después de una actualización normal. Las tablas y los plazos de caducidad del bouncer deben seguir siendo independientes. Una dirección que figure en ambas fuentes seguirá bloqueada hasta que **las dos** la retiren. No añadas decisiones con fecha de caducidad a la caché de las fuentes.

Por ejemplo, un escenario de CrowdSec basado en los registros web puede emitir una decisión temporal por actividad que no figuraba en las listas de ayer. Si el servidor está detrás de una CDN, aplica las decisiones sobre clientes verificados en un proxy inverso compatible en lugar de bloquear la IP compartida del proxy en el servidor de origen. Una lista de IP no identifica qué entorno de desarrollo de IA se utiliza ni impide el uso indebido de una cuenta válida.

</details>

## Licencia e historia

<details>
<summary>MIT, versiones anteriores y colaboradores</summary>

El nuevo entorno de ejecución que sustituye al anterior y los materiales de esta revisión que pertenecen al proyecto se distribuyen bajo la [licencia MIT](../../LICENSE.md). Las versiones anteriores conservan sus licencias originales, incluido [el código fuente anterior bajo la GPLv3](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). El proyecto nació del [script spamhaus de David Cowgill](https://github.com/cowgill/spamhaus). Entre quienes colaboraron en etapas anteriores figuran David Cowgill, Volkan, Anasxrt y 0xh3xa. Esta versión sustituye la implementación histórica y no concede nuevos derechos sobre las contribuciones de esos colaboradores. Los datos de fuentes externas, las herramientas y el Contributor Covenant, con su correspondiente atribución, conservan sus propias condiciones.

</details>

## Cómo contribuir

Consulta [CONTRIBUTING.md](../../CONTRIBUTING.md). `make test` usa componentes simulados. `make validate` también ejecuta ShellCheck y comprueba las fuentes de datos en la red. La integración continua ejecuta la prueba del núcleo únicamente en un espacio de nombres de red desechable.

---

Hecho con 💙 por <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
