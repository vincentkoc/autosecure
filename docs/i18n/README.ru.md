<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Автоматическая блокировка IP-адресов по открытым данным об угрозах и спискам блокировки для Linux, macOS и BSD.</strong>
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="Последний выпуск"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="Лицензия: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux, macOS и BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="5 источников по умолчанию"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 вариантов межсетевого экрана"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="Поддержать Vincent Koc на GitHub"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · **Русский**

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Демонстрация работы Autosecure"/>
</p>

## Зачем нужен Autosecure?

Данные об угрозах и списки блокировки полезны, но каждый раз вручную составлять по ним правила межсетевого экрана утомительно, да и ошибиться легко. В Autosecure один скрипт загружает, разбирает и проверяет данные, а затем обновляет правила. Он поддерживает `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf` (macOS, OpenBSD и FreeBSD) и `ipfw` (FreeBSD).

Я включил в Autosecure пять источников данных из числа самых популярных в мире списков блокировки IP-адресов, в том числе Spamhaus DROP, Blocklist.de и IPsum. Через `AUTOSECURE_EXTRA_FEEDS` можно добавить и собственные списки, доступные по HTTPS.

Мне нужен был лёгкий инструмент, который достаточно настроить один раз, а затем ежедневно запускать через cron. Autosecure ведёт свой список блокировки и рассчитан на то, чтобы не затрагивать существующие правила межсетевого экрана. Просмотрите правила, проверьте результат первого запуска и доверьте дальнейшие обновления автоматике.

**Обновляете Autosecure?** Перед первым применением правил прочитайте раздел [«Принадлежность объектов и миграция»](#ownership-and-migration). Скрипт не станет очищать таблицу, чтобы взять её под своё управление. В старых выпусках и пакетах дистрибутивов всё ещё может использоваться прежняя реализация.

<a id="install-autosecure-package"></a>

## Установка пакета Autosecure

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
<summary>Alpine Linux, Nix и FreeBSD (файлы стабильных выпусков)</summary>

Эти файлы доступны на [странице выпусков](https://github.com/vincentkoc/autosecure/releases). В старых выпусках их нет. При установке пакета задания в расписание не добавляются и правила не применяются.

**Проверьте файлы перед установкой.** Для [v3.0.0](https://github.com/vincentkoc/autosecure/releases/tag/v3.0.0) скачайте пакеты напрямую с GitHub. Этот выпуск подготовлен вручную, поэтому у него нет сертификата Actions/Sigstore. Перейдите по ссылке в примечаниях к выпуску на коммит с контрольными суммами. Убедитесь, что GitHub пометил подпись как **Verified**, а родительский коммит отмечен тегом выпуска. Побайтно сравните `sha256sums.txt` с манифестом из коммита с контрольными суммами. В Linux выполните `sha256sum -c --ignore-missing sha256sums.txt` и убедитесь, что **каждый** нужный файл есть в списке и прошёл проверку. Во FreeBSD сравните вывод `sha256 -q filename` с манифестом.

**Для выпусков, подписанных GitHub Actions:** скачайте нужные файлы вместе с `sha256sums.txt`, `sha256sums.txt.sig` и `sha256sums.txt.pem` в пустой каталог. Если сборка выполнена по тегу, задайте в `TAG` тег выпуска и выполните:

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Продолжайте только в том случае, если подпись действительна. Для каждого пакета или рецепта сборки вычислите хеш с помощью `sha256sum` (во FreeBSD — `sha256 -q`) и сверьте хеш и имя файла с подписанным манифестом. Если сборку запустили вручную, проверьте фактическую Git-ссылку процесса сборки, не предполагая, что это тег.

**Alpine:** APK-пакет `noarch` использует Bash, curl, jq и nftables. Это локальный пакет, а не пакет из репозитория Alpine. После проверки подписанных контрольных сумм по инструкции выше установите только этот файл от имени root (параметр `--allow-untrusted` нужен именно для этой команды, поскольку у пакета нет подписи репозитория Alpine):

```sh
apk add --allow-untrusted "./autosecure-${TAG#v}-r0.apk"
```

**Nix в Linux:** скачайте `autosecure.nix`. В этом рецепте нужный архив выпуска определяется по SHA-256, а в состав пакета включены инструменты для nftables. Если у вас настроен `<nixpkgs>`, выполните:

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** скачайте `freebsd-port-${TAG}.tar.gz`. Это локальный порт, а не готовый пакет `pkg`. Убедитесь, что дерево портов актуально, распакуйте архив в пустой каталог и соберите пакет:

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

Установите полученный пакет с помощью `pkg add`. Перед первым запуском выберите `ipfw` или настройте якорь `pf`.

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

- Пять источников по умолчанию, пять дополнительных источников и собственные списки по HTTPS
- Фильтрация IPv4 и, по желанию, IPv6 с поддержкой `ipset` для больших списков
- Пробный запуск для просмотра изменений до их применения
- Запуск через cron в тихом режиме и отдельный кеш с ограниченным сроком действия для каждого источника

<details>
<summary>Доступные источники данных</summary>

**Включены по умолчанию**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) и [DROPv6](https://www.spamhaus.org/drop/drop_v6.json): входящий и исходящий трафик. Для фильтрации IPv6 требуется `AUTOSECURE_IPV6_ENABLE=1`.
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt) и [IPsum, уровень 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt): только входящий трафик. В этот список IPsum попадают адреса, которые встречаются как минимум в пяти источниках.

**Дополнительные источники** — перечислите нужные значения в `AUTOSECURE_OPTIONAL_FEEDS` через запятую:

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), только локальный TCP-порт 22.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), только локальные TCP-порты 80 и 443. Используйте этот список там, где виден IP-адрес клиента, а не адрес CDN.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt), только для отчётности. Количество адресов выводится в журнале, а сами адреса — в комментариях при предварительном просмотре. По данным этого источника правила межсетевого экрана не создаются.
- `dshield` — [DShield](https://feeds.dshield.org/block.txt), входящий трафик из целых сетей, а не с отдельных узлов. Сначала ознакомьтесь с условиями некоммерческого использования.
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt), только входящий трафик. Сначала ознакомьтесь с ограничениями на использование в платных сервисах.

Для `ssh` и `web` требуется nftables. С другими межсетевыми экранами скрипт отклонит такую конфигурацию, а не заблокирует все порты. Если адрес также есть в одном из списков по умолчанию, на него по-прежнему распространяются правила этого списка. GreenSnow исключён из-за периодических перебоев с доступом.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

Другие источники можно найти на сайте [threatfeeds.io](https://threatfeeds.io/)

</details>

## Предварительный просмотр и обновление правил

Для работы нужны Bash, awk, jq для разбора JSON от Spamhaus, актуальная версия curl или wget и утилита командной строки для выбранного межсетевого экрана. Для объединения пересекающихся сетей при работе с firewalld и UFW также используется стандартная библиотека Python 3. Используйте только проверенные источники с доступом по HTTPS. Прежде чем распространять данные, ознакомьтесь с условиями каждого поставщика.

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

При предварительном просмотре скрипт не проверяет существующие объекты межсетевого экрана, не меняет кеш и не выполняет команды межсетевого экрана. Отчёт показывает, как проходят первоначальная настройка и обновление. Это не исполняемый скрипт. Без `-o` команда выводит путь к временному файлу отчёта с ограниченным доступом.

<a id="configuration"></a>

## Настройка

Если на машине установлено несколько средств управления межсетевым экраном, укажите нужное явно. В режиме `auto` предпочтение отдаётся pf в Darwin и OpenBSD, ipfw во FreeBSD (если доступен) и nft в Linux. Параметр `AUTOSECURE_EGF=1` включает фильтрацию по адресу назначения только для Spamhaus DROP. Поддержку IPv6 нужно включить явно. Прежде чем отключать управление IPv6, вручную удалите старые точки подключения ip6tables.

<details>
<summary>Переменные окружения</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (по умолчанию: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (по умолчанию: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (по умолчанию: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (по умолчанию: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (по умолчанию: `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (любая комбинация; по умолчанию не выбран ни один источник)
- `AUTOSECURE_CACHE_HOURS=1..168` (по умолчанию: `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (только входящий трафик)
- `AUTOSECURE_EGF=0|1` (по умолчанию: `1`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (по умолчанию: `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (по умолчанию: `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (по умолчанию: `100`)

</details>

<details>
<summary>Выбор межсетевого экрана</summary>

Чтобы указать межсетевой экран вместо автоматического выбора, задайте `AUTOSECURE_FIREWALL_BACKEND`. Например:

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### Обновление по расписанию через cron

После успешного запуска вручную выполните `sudo crontab -e` и выберите пример для своего способа установки. Во всех примерах задание запускается ежедневно в 03:00. Если при миграции вы задали собственное имя таблицы, сохраните его и в задании cron.

<details>
<summary>Linux (установка из пакета через APT, RPM или другим способом)</summary>

Вместо `nft` укажите тот вариант, который вы проверили.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS (установка через Homebrew)</summary>

На компьютерах Mac с процессором Intel замените `/opt/homebrew` на `/usr/local`. Сначала настройте якорь pf.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /opt/homebrew/bin/autosecure -q
```

</details>

<details>
<summary>Установка только скрипта (любая ОС)</summary>

Укажите полный путь к скрипту и убедитесь, что Bash доступен по PATH в окружении cron.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## Принадлежность объектов и миграция

Зарезервируйте перечисленные ниже имена за Autosecure. Не добавляйте в наборы адресов из внешних источников ручные блокировки или решения сторонних систем. Перед изменением правил межсетевого экрана проверьте, как вы подключаетесь к системе для администрирования, и убедитесь, что у вас есть доступ к консоли восстановления.

### Если вы уже используете nftables

1. На время миграции приостановите только старое задание Autosecure в cron. Проверьте вывод `sudo nft -a list table inet autosecure`. Если существуют наборы `bad_ipv4` или `bad_ipv6`, скрипт остановится, а не станет гадать, кому они принадлежат.
2. Чтобы подготовить новые правила параллельно со старыми, выберите другое, ещё не занятое имя таблицы. Например, выполните `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`. Проверьте точки подключения и содержимое таблицы командой `sudo nft list table inet autosecure_feeds` и повторите обновление.
3. Сохраните то же значение `NFT_TABLE` в cron. Через средство управления межсетевым экраном удалите только те правила и наборы, в принадлежности которых к старой версии вы убедились. До удаления старые правила продолжают действовать. Не удаляйте общую таблицу и не очищайте весь набор правил.

## Устранение неполадок

<details>
<summary>Загрузка, кеш и одновременный запуск нескольких заданий cron</summary>

После успешного применения правил Autosecure сохраняет каждый загруженный и проверенный список отдельно в `/var/lib/autosecure/feeds/`. Если один из списков не удалось загрузить, скрипт повторно проверяет последнюю исправную копию и использует её до 48 часов с момента загрузки, даже если остальные списки загрузились успешно. Скрипт пропускает устаревшие списки и отключённые источники. Если не осталось ни одного пригодного общего списка блокировки, правила межсетевого экрана не меняются. Файл `/var/lib/autosecure/blocked_ips.txt` — это снимок состояния, а не резервный источник для применения правил. Сохраняйте каталог состояния вместе с записями о принадлежности объектов. Следите за тем, чтобы процессы изменяли правила межсетевого экрана строго по очереди. Если работа прервалась, прежде чем удалить оставшийся пустой каталог блокировки `refresh.lock`, убедитесь, что ни одно задание не выполняется.

</details>

<details>
<summary>nftables (Linux)</summary>

Необходима поддержка комментариев к именованным наборам и автоматического объединения интервалов. В таблице `inet autosecure` точки подключения `as_input`, `as_forward` и `as_output` ссылаются на наборы `as_src4`, `as_src6`, `as_dst4` и `as_dst6`. Дополнительные наборы для отдельных служб `as_ssh4`, `as_ssh6`, `as_web4` и `as_web6` подключаются только к `as_input`. При отключении службы её наборы очищаются. При первоначальной настройке объекты создаются в эксклюзивном режиме: их имена должны быть свободны. При обновлении скрипт проверяет комментарии о принадлежности объектов и точки подключения, затем за одну транзакцию `nft -f` заменяет только элементы наборов. Таблицы и цепочки не очищаются. Скрипт отказывается работать с неактивными таблицами. Если наборы адресов назначения пусты, исходящий трафик не фильтруется. Если ядро отклоняет пакет изменений, его прежнее состояние сохраняется.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) и ip6tables (IPv6)</summary>

Зарезервируйте цепочки `Autosecure`, `AutosecureAct`, `AutosecureOut`, безусловные переходы к ним и, при необходимости, наборы ipset `AutosecureInV4`, `AutosecureInV6`, `AutosecureOutV4` и `AutosecureOutV6`. Скрипт использует `iptables-restore --noflush`, а для ipset подготавливает временный набор и меняет его местами с основным. Изменения для IPv4 и IPv6 применяются отдельно. Существующие переходы остаются на своих местах. Проверьте их расположение относительно правил, которые разрешают трафик и завершают обработку пакета.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

Зарезервируйте создаваемые скриптом наборы `as…` в зоне public и политику исходящего трафика из HOST в public. При первой настройке постоянную конфигурацию должен активировать администратор: вместо перезагрузки всей конфигурации межсетевого экрана скрипт завершается с ненулевым кодом. Проверьте ожидающие применения изменения, выполните перезагрузку конфигурации под своим контролем и снова запустите скрипт. После этого он синхронизирует записи в действующей и постоянной конфигурациях. Если появились неожиданные записи или синхронизация прервалась, проверьте состояние вручную.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

UFW должен быть активен и поддерживать вывод состояния с нумерацией правил, добавление правил в начало списка и комментарии. Существующие правила для адресов, в том числе добавленные вручную разрешения, имеют приоритет. По истечении срока действия удаляются только правила с меткой этого экземпляра Autosecure, которые в точности совпадают с ожидаемыми. Ни в UFW, ни в firewalld обновления не атомарны. Скрипт не берёт под управление старые правила без меток. Проверьте их отдельно. Для больших списков лучше использовать nft или ipset.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD и FreeBSD)</summary>

Сначала включите PF и настройте в действующем наборе правил отдельный якорь `anchor "autosecure"`. Скрипт загружает правила только в этот якорь и обновляет `autosecure_bad_hosts` и `autosecure_bad_dst` по отдельности. Глобальную конфигурацию он никогда не изменяет и не перезагружает. См. вывод `pfctl -a autosecure -s rules`.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

В существующем файле запретов зарезервируйте блок между `# BEGIN AUTOSECURE` и `# END AUTOSECURE`. CSF перезагружает конфигурацию командой `csf -r`. Обычные записи CSF могут блокировать трафик в обоих направлениях, поэтому применяется только список DROP. **Параметр `AUTOSECURE_EGF=0` очищает блок CSF, которым управляет Autosecure.** Если нужно фильтровать только входящий трафик, выберите другой межсетевой экран.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

Зарезервируйте указанную в настройках таблицу, парную таблицу с суффиксом `_out` и номер правила. Если старое правило для исходящего трафика ссылается на таблицу входящего трафика, проверьте его и удалите до обновления. Каждая таблица заменяется отдельно. Если заданный номер занят неизвестным правилом, настройка прерывается. Скрипт не удаляет правила по номеру. Прежде чем отключать фильтрацию исходящего трафика, явно удалите старое правило для него.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## Дополнительно: совместная работа с CrowdSec

Autosecure обновляет открытые списки IP-адресов по расписанию. В промежутках между обновлениями [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) может реагировать на события из локальных журналов и применять решения с ограниченным сроком действия. **Ни одной из этих систем не нужен доступ на запись к спискам другой.** Autosecure не устанавливает и не настраивает CrowdSec, не отправляет ему запросы и не нуждается в ключе API.

<details>
<summary>Запуск обеих систем на одной машине</summary>

1. Для задания обновления списков явно укажите `AUTOSECURE_FIREWALL_BACKEND=nft`. Оставьте наборы адресов в `inet autosecure` в исключительном ведении Autosecure.
2. Если вы уже используете компонент CrowdSec Firewall Bouncer, оставьте его в режиме управления собственными таблицами (обычно это `ip crowdsec` и `ip6 crowdsec6`). Если вы используете [режим работы только с наборами](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables), следуя инструкциям CrowdSec, создайте отдельные наборы с ограниченным временем жизни записей и отдельные точки подключения. Никогда не настраивайте Bouncer на работу с наборами Autosecure, будь то общие списки или наборы для отдельных служб.
3. До и после штатного обновления проверьте вывод `sudo cscli decisions list`, `sudo nft list tables` и `sudo nft list table inet autosecure`. Таблицы Bouncer и сроки действия его записей должны оставаться независимыми от Autosecure. Адрес, заблокированный обеими системами, останется заблокированным, пока его не исключат из списков **обе** системы. Не добавляйте решения с ограниченным сроком действия в кеш списков.

Например, сценарий анализа журналов веб-сервера может временно заблокировать адрес за активность, которая ещё не отражена во вчерашних списках. Если сервер находится за CDN, применяйте решения для проверенных адресов клиентов на совместимом обратном прокси-сервере, а не блокируйте общий IP-адрес прокси на исходном сервере. По списку IP-адресов нельзя определить, какой ИИ-фреймворк используется, или предотвратить злоупотребление действующей учётной записью.

</details>

## Лицензия и история проекта

<details>
<summary>MIT, предыдущие выпуски и участники проекта</summary>

Новая реализация скрипта и принадлежащие проекту материалы в этой версии распространяются по [лицензии MIT](../../LICENSE.md). Для прежних выпусков сохраняются первоначальные лицензии, в том числе для [исходного кода предыдущей версии под GPLv3](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16). В основе проекта лежит [скрипт spamhaus, который написал David Cowgill](https://github.com/cowgill/spamhaus). В разное время в разработке участвовали David Cowgill, Volkan, Anasxrt и 0xh3xa. Этот выпуск заменяет прежнюю реализацию, но не предоставляет новых прав на результаты работы этих участников. Для данных из внешних источников, сторонних инструментов и текста Contributor Covenant с указанием авторства по-прежнему действуют их собственные условия.

</details>

## Как внести вклад в проект

См. [CONTRIBUTING.md](../../CONTRIBUTING.md). Команда `make test` использует тестовые заглушки. Команда `make validate` также запускает ShellCheck и проверяет источники данных по сети. В CI тест с участием ядра запускается только в одноразовом сетевом пространстве имён.

---

Сделано с 💙 · Автор: <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
