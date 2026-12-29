<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Автоматическая блокировка вредоносных IP по публичным фидам угроз</strong><br>
  Linux · macOS · BSD
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="Последний выпуск"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="Лицензия: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux, macOS и BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="5 базовых фидов"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 бэкендов межсетевого экрана"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="Поддержать Vincent Koc на GitHub"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · **Русский**

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Демо Autosecure"/>
</p>

## Зачем нужен Autosecure?

Фиды угроз и чёрные списки полезны, но ручной перевод их в правила межсетевого экрана утомителен и чреват ошибками. Autosecure выполняет загрузку, разбор, проверку и обновление правил в одном скрипте с поддержкой `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD, FreeBSD) и `ipfw` (FreeBSD).

Включены пять популярных списков (Spamhaus DROP, Blocklist.de, IPsum и др.), а через `AUTOSECURE_EXTRA_FEEDS` можно добавить собственные HTTPS-списки.

Скрипт лёгкий, рассчитан на ежедневный запуск по cron и управляет только собственными наборами, не затрагивая ваши правила.

**Обновляетесь?** Сначала прочтите [владение и миграцию](#ownership-and-migration).

<a id="install-autosecure-package"></a>

## Установка пакета Autosecure

[Подписанные пакеты Cloudsmith и проверка](../cloudsmith.md) · [Загрузки GitHub Releases](https://github.com/vincentkoc/autosecure/releases/latest). Проверьте версию в вашем пакетном менеджере перед установкой.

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
<summary>Alpine Linux, Nix и FreeBSD (стабильные релизы)</summary>

Файлы размещены на [странице релизов](https://github.com/vincentkoc/autosecure/releases). Установка пакета не создаёт расписание и не применяет правила.

**Проверяйте перед установкой.** Используйте GitHub или [подписанные инструкции Cloudsmith](../cloudsmith.md). Для ручных релизов без сертификата Actions/Sigstore проверьте подпись **Verified** у [коммита контрольных сумм](https://github.com/vincentkoc/autosecure/commit/4285940b816c60bf79c39aa2de96a6c274d7b87e), сверьте родительский тег и проверьте `sha256sums.txt` через `sha256sum -c --ignore-missing sha256sums.txt` (`sha256 -q` во FreeBSD).

**Релизы, подписанные GitHub Actions:**

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Alpine:** [установите подписанный пакет Alpine](../cloudsmith.md#alpine-linux-320). APK и индекс подписаны в версионированном репозитории Cloudsmith.

**Nix в Linux:** [используйте подписанный кеш x86_64](../cloudsmith.md#nix-on-linux) или соберите `autosecure.nix` локально:

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** [проверьте порт и архив исходников](../cloudsmith.md#freebsd-and-other-source-downloads) и соберите из дерева Ports:

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

</details>

<details>
<summary>Только скрипт</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## Возможности

- Пять фидов по умолчанию, пять дополнительных источников и собственные HTTPS-списки
- Фильтрация IPv4 и опционально IPv6, поддержка `ipset`
- Режим предпросмотра (`--dry-run`) без изменения правил
- Тихий режим для cron и раздельный кеш со сроком действия для каждого фида

<details>
<summary>Текущие источники</summary>

**Включены по умолчанию**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) и [DROPv6](https://www.spamhaus.org/drop/drop_v6.json): входящий и исходящий трафик (`AUTOSECURE_IPV6_ENABLE=1` для IPv6).
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt), [IPsum level 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt): только входящий.

**Опциональные (`AUTOSECURE_OPTIONAL_FEEDS`, через запятую)**

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), только локальный TCP-порт 22.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), только локальные TCP-порты 80 и 443.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt), только отчёт (без правил).
- `dshield` — [DShield](https://feeds.dshield.org/block.txt), входящие сети (проверьте некоммерческие условия).
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt), только входящий (проверьте коммерческие ограничения).

`ssh` и `web` требуют nftables. GreenSnow удалён из-за нестабильности.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

Другие источники: [threatfeeds.io](https://threatfeeds.io/).

</details>

## Исключения и защита фидов

Укажите по одному IP или сети на строку в `/etc/autosecure/exceptions` (опционально) или через `AUTOSECURE_EXCEPTIONS_FILE`.

```text
192.0.2.7              # admin IP
2001:db8:12::/48       # VPN
```

При обновлении эти адреса вычитаются даже из более крупных блоков. Кроме того, Autosecure всегда исключает встроенные зарезервированные, loopback, link-local, метаданные, multicast и частные диапазоны (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`). Разрешающие правила не добавляются.

<details>
<summary>Когда фид отклоняется?</summary>

После объединения пересечений ни один источник не может содержать сеть шире IPv4 `/10` или IPv6 `/20`, а общее покрытие ограничено `/6` и `/16`. Относительно актуального кеша отклоняется изменение более чем в 8 раз по числу IPv4-адресов (порог 256) или по числу объединённых IPv6-префиксов (порог 32). Загрузка ограничена 25 МиБ на фид.

</details>

## Предпросмотр и обновление

Требуются Bash, awk, jq, curl или wget, CLI выбранного межсетевого экрана и Python 3 (только стандартная библиотека).

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Проверьте предпросмотр и миграцию, затем примените от root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

## Почему IP заблокирован?

Для read-only проверки агентом см. [навык Autosecure](../../skills/autosecure/SKILL.md). Требуется v3.1.0 или выше.

```sh
sudo autosecure why 192.0.2.7
sudo autosecure status --json
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run --diff -o ./next.txt
```

<details>
<summary>Проверка состояния и откат (rollback)</summary>

- Для nftables `status --json` сравнивает наборы, хуки и владение (`matches`, `drift` или `unverified`; для остальных бэкендов — `unchecked`).
- `sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure rollback` атомарно возвращает предыдущую политику без загрузки фидов.
- Откат поддерживается только в nftables; `/var/lib/autosecure/history.json` хранит два поколения.

</details>

<a id="configuration"></a>

## Конфигурация

<details>
<summary>Переменные окружения</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (по умолчанию: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (по умолчанию: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (по умолчанию: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (по умолчанию: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (по умолчанию: `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (по умолчанию: пусто)
- `AUTOSECURE_CACHE_HOURS=1..168` (по умолчанию: `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (только входящий) — [публикация и проверка списков](../publishing-feeds.md)
- `AUTOSECURE_EGF=0|1` (по умолчанию: `1`)
- `AUTOSECURE_FIREWALLD_ZONE=<zone>` (по умолчанию: `public`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (по умолчанию: `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (по умолчанию: `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (по умолчанию: `100`)

</details>

<details>
<summary>Выбор бэкенда</summary>

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### Управляемые серверы

Используйте **одно** расписание на хост:

- [NixOS с nftables](../../integrations/nixos/README.md): импортируйте `services.autosecure` и включите обновление при загрузке и ежедневно.
- [Ansible для Debian и Ubuntu](../../integrations/ansible/README.md): предпросмотр на текущем фаерволе, затем включение таймера systemd (включая пример DevSec).

### Обновления по расписанию (Cron)

<details>
<summary>Linux (APT/RPM/пакет)</summary>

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
<summary>Только скрипт (любая ОС)</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## Владение и миграция

Зарезервируйте указанные имена объектов и не смешивайте ручные блокировки с фидами.

### Существующие установки nftables

1. Остановите только старый cron Autosecure и проверьте `sudo nft -a list table inet autosecure`. При наличии `bad_ipv4`/`bad_ipv6` скрипт остановится.
2. Для параллельной миграции используйте `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`.
3. Сохраните `NFT_TABLE` в cron и удалите подтверждённые старые правила через ваш менеджер фаервола.

## Устранение неполадок

<details>
<summary>Загрузки, кеш и пересечение задач cron</summary>

Валидные загрузки сохраняются раздельно в `/var/lib/autosecure/feeds/`, а просроченные пользовательские кеши очищаются. При `AUTOSECURE_IPV6_ENABLE=0` загрузка `drop_v6.json` пропускается. В Linux блокировка использует `flock` (`refresh.lockfile`), на других системах — `refresh.lock` (`refresh.lock/pid`).

</details>

<details>
<summary>nftables (Linux)</summary>

Заменяет только элементы наборов в одной транзакции `nft -f`, не очищая таблицы или цепочки.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) и ip6tables (IPv6)</summary>

Использует `iptables-restore --noflush` и атомарную подмену ipset.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Зарезервируйте наборы `as…` в настроенной зоне (`AUTOSECURE_FIREWALLD_ZONE`, по умолчанию `public`) и политику исходящего трафика HOST→зона. Если интерфейс в другой зоне (`external`, `dmz`, `FedoraServer`), укажите её в `AUTOSECURE_FIREWALLD_ZONE`.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

`ufw prepend` вставляет правила блокировки в начало списка и пропускает только **точное** совпадение адреса: CIDR из фида, включающий разрешённый вручную IP, всё равно окажется выше правила allow. Обязательно добавьте доверенные IP и подсети в `/etc/autosecure/exceptions`. Для больших списков лучше nft или ipset.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD и FreeBSD)</summary>

Включите PF и настройте выделенный `anchor "autosecure"`.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

Зарезервируйте блок `# BEGIN AUTOSECURE` / `# END AUTOSECURE`. `AUTOSECURE_EGF=0` очищает управляемый блок.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Зарезервируйте таблицу, пару `_out` и номер правила.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## Опционально: совместная работа с CrowdSec

Autosecure обновляет публичные фиды по расписанию; [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) реагирует на локальные логи временными решениями. **Они не пишут в списки друг друга.**

<details>
<summary>Запуск обоих на одном хосте</summary>

1. Зафиксируйте `AUTOSECURE_FIREWALL_BACKEND=nft` и зарезервируйте `inet autosecure`.
2. Оставьте CrowdSec bouncer в его собственных таблицах (`ip crowdsec` / `ip6 crowdsec6`).
3. Проверьте независимость командами `sudo cscli decisions list`, `sudo nft list tables` и `sudo nft list table inet autosecure`.

</details>

## Лицензия и история

<details>
<summary>MIT, прежние релизы и участники</summary>

Новая реализация скрипта и принадлежащие проекту материалы распространяются по [лицензии MIT](../../LICENSE.md). Для прежних выпусков сохраняются исходные лицензии, включая [код предыдущей версии под GPLv3](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). В основе проекта лежит [скрипт spamhaus от David Cowgill](https://github.com/cowgill/spamhaus); ранее в разработке участвовали David Cowgill, Volkan, Anasxrt и 0xh3xa. Этот выпуск заменяет прежнюю реализацию и не предоставляет новых прав на их вклад.

</details>

## Участие в разработке

См. [CONTRIBUTING.md](../../CONTRIBUTING.md). `make test` использует моки; `make validate` запускает ShellCheck и проверку фидов. [Реальные тесты фаервола](../manual-tests.md) запускаются только вручную.

---

Made with 💙 by <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
