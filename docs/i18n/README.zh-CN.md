<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>根据公开的威胁情报源和封禁列表自动封禁 IP 地址，适用于 Linux、macOS 和 BSD。</strong>
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="最新版本"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="许可证：MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux、macOS 和 BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="5 个默认情报源"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 种防火墙后端"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="在 GitHub 上赞助 Vincent Koc"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · **简体中文** · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Autosecure 演示"/>
</p>

## 为什么选择 Autosecure？

威胁情报源和封禁列表很有用，但手动把它们转换成防火墙规则既繁琐又容易出错。Autosecure 用一个脚本完成下载、解析、校验和规则更新，支持 `iptables`、`firewalld`、`ufw`、`nft`、`csf`、`pf`（macOS、OpenBSD 和 FreeBSD）以及 `ipfw`（FreeBSD）。

我从全球广泛使用的 IP 封禁列表中选取了五个情报源，包括 Spamhaus DROP、Blocklist.de 和 IPsum。你还可以通过 `AUTOSECURE_EXTRA_FEEDS` 添加自己的 HTTPS 列表。

我想要的是一个轻量级工具，只需配置一次，之后每天交给 cron 运行即可。Autosecure 只管理自己的封禁列表，设计初衷就是不干扰现有的防火墙规则。先预览规则，确认首次运行结果符合预期，再交给它自动运行。

**准备升级？** 首次应用规则前，请先阅读[管理权与迁移](#ownership-and-migration)。脚本不会为了接管一张表而清空它。旧版本和发行版提供的软件包可能仍在使用旧版运行程序。

<a id="install-autosecure-package"></a>

## 安装 Autosecure 软件包

<details>
<summary>Homebrew（macOS）</summary>

```bash
brew tap vincentkoc/tap
brew install autosecure
```

</details>

<details>
<summary>APT（Debian/Ubuntu）</summary>

```bash
curl -1sLf 'https://dl.cloudsmith.io/public/vincentkoc/autosecure/setup.deb.sh' | sudo -E bash
sudo apt-get update
sudo apt-get install autosecure
```

</details>

<details>
<summary>RPM（RHEL/Fedora）</summary>

```bash
curl -1sLf 'https://dl.cloudsmith.io/public/vincentkoc/autosecure/setup.rpm.sh' | sudo -E bash
sudo dnf install autosecure
```

</details>

<details>
<summary>Alpine Linux、Nix 和 FreeBSD（下载稳定版）</summary>

请在[版本发布页](https://github.com/vincentkoc/autosecure/releases)查找以下文件。旧版本不提供这些文件。安装软件包不会创建定时任务，也不会应用任何规则。

**安装前请先验证。** 如果使用 [v3.0.0](https://github.com/vincentkoc/autosecure/releases/tag/v3.0.0)，请直接从 GitHub 下载软件包。此版本为手动发布，没有 Actions/Sigstore 证书。请打开发行说明中链接的校验和提交，检查 GitHub 是否将其签名标记为 **Verified（已验证）**，并确认其父提交就是发布标签所指向的提交。将 `sha256sums.txt` 与该提交中的清单逐字节比对。在 Linux 上运行 `sha256sum -c --ignore-missing sha256sums.txt`，确认所需的**每个**文件都列在清单中且通过校验。在 FreeBSD 上，请将 `sha256 -q filename` 的输出与清单比对。

**对于由 GitHub Actions 签名的版本：** 将所需文件连同 `sha256sums.txt`、`sha256sums.txt.sig` 和 `sha256sums.txt.pem` 一起下载到一个空目录中。如果是基于标签构建的版本，请将 `TAG` 设为发布标签，然后运行：

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

只有签名有效时才能继续。对每个软件包或构建配方运行 `sha256sum`（FreeBSD 上使用 `sha256 -q`），将哈希值和文件名与已签名的清单逐一比对。对于手动构建的版本，请核实工作流实际使用的 Git 引用，不要假定它是基于标签构建的。

**Alpine：** `noarch` APK 软件包使用 Bash、curl、jq 和 nftables。这是本地软件包，并非来自 Alpine 软件仓库。按上述步骤验证已签名的校验和后，以 root 身份仅安装该文件（由于没有 Alpine 仓库签名，`--allow-untrusted` 仅用于本次命令）：

```sh
apk add --allow-untrusted "./autosecure-${TAG#v}-r0.apk"
```

**Linux 上的 Nix：** 下载 `autosecure.nix`。它通过 SHA-256 锁定并获取指定版本的归档文件，且包含 nftables 所需的工具。配置好 `<nixpkgs>` 后运行：

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD：** 下载 `freebsd-port-${TAG}.tar.gz`。这是一个本地 port，并非预先构建好的 `pkg` 软件包。确保 Ports 树已更新到最新版本，然后在空目录中解压并构建软件包：

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

用 `pkg add` 安装生成的软件包。首次运行前，请选择 `ipfw` 或配置好 `pf` 锚点。

</details>

<details>
<summary>仅安装脚本</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## 功能概览

- 提供五个默认情报源和五个可选情报源，还可添加自己的 HTTPS 列表
- 支持 IPv4 过滤，可按需启用 IPv6 过滤；对于较大的列表，支持使用 `ipset`
- 支持试运行，在实际应用规则前预览变更
- 支持通过 cron 静默运行，并为每个情报源单独维护有时限的缓存

<details>
<summary>当前支持的情报源</summary>

**默认启用**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) 和 [DROPv6](https://www.spamhaus.org/drop/drop_v6.json)：过滤入站和出站流量。要过滤 IPv6 流量，需设置 `AUTOSECURE_IPV6_ENABLE=1`。
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt)、[Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt) 和 [IPsum 第 5 级](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt)：仅过滤入站流量。IPsum 第 5 级仅收录至少五个来源都列出的地址。

**可选** — 将选中的情报源名称用逗号分隔，赋给 `AUTOSECURE_OPTIONAL_FEEDS`：

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt)，仅适用于本机 TCP 端口 22。
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt)，仅适用于本机 TCP 端口 80 和 443。请仅在能看到真实客户端 IP 而非 CDN 地址的位置使用。
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt)，仅用于报告。可在日志中查看地址数量，在预览中查看以注释形式列出的地址。此情报源不会生成任何防火墙规则。
- `dshield` — [DShield](https://feeds.dshield.org/block.txt)，按网段而非单个主机过滤入站流量。请先查阅其非商业使用条款。
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt)，仅过滤入站流量。请先查阅其对付费服务的限制。

`ssh` 和 `web` 需要 nftables。其他后端会拒绝这种配置，而不会封禁所有端口。如果某个地址也被默认情报源单独列出，仍按该默认情报源的规则处理。由于 GreenSnow 服务时常中断，现已不再收录。

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

如需查找更多情报源，请参阅 [threatfeeds.io](https://threatfeeds.io/)。

</details>

## 预览与更新

请准备好 Bash、awk、用于解析 Spamhaus JSON 的 jq、较新版本的 curl 或 wget，以及所选防火墙的命令行工具。Firewalld 和 UFW 还使用 Python 3 标准库来合并重叠的网段。请仅使用可信的 HTTPS 情报源。重新分发数据前，请先阅读各提供方的使用条款。

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

预览不会探查现有防火墙对象、修改缓存或执行防火墙命令。预览报告仅展示初始配置和后续更新的过程，不是可执行脚本。如果未指定 `-o`，命令会输出临时报告的路径，该报告仅供当前用户访问。

<a id="configuration"></a>

## 配置

如果机器上有多个防火墙管理工具，请明确指定后端。`auto` 在 Darwin/OpenBSD 上优先选择 pf，在 FreeBSD 上优先选择 ipfw（如可用），在 Linux 上优先选择 nft。`AUTOSECURE_EGF=1` 仅对 Spamhaus DROP 启用目标地址过滤。IPv6 需要手动启用；停用 IPv6 管理前，请先手动移除旧的 ip6tables 挂钩。

<details>
<summary>环境变量</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw`（默认值：`auto`）
- `AUTOSECURE_RULE_POSITION=append|top`（默认值：`append`）
- `AUTOSECURE_XTABLES_WAIT=<seconds>`（默认值：`5`）
- `AUTOSECURE_IPV6_ENABLE=0|1`（默认值：`0`）
- `AUTOSECURE_IPSET_ENABLE=0|1`（默认值：`0`）
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense`（可任意组合，默认不启用）
- `AUTOSECURE_CACHE_HOURS=1..168`（默认值：`48`）
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>`（仅过滤入站流量）
- `AUTOSECURE_EGF=0|1`（默认值：`1`）
- `AUTOSECURE_CSF_DENY_FILE=<path>`（默认值：`/etc/csf/csf.deny`）
- `AUTOSECURE_IPFW_TABLE=<name>`（默认值：`autosecure`）
- `AUTOSECURE_IPFW_RULE_NUM=<number>`（默认值：`100`）

</details>

<details>
<summary>选择防火墙后端</summary>

可通过 `AUTOSECURE_FIREWALL_BACKEND` 手动指定后端，覆盖自动选择的结果。例如：

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### 通过 cron 定时更新

手动运行成功后，使用 `sudo crontab -e` 编辑定时任务，选择与你的安装方式对应的示例。以下任务均在每天凌晨 3 点运行。如果迁移时使用了自定义表名，请继续使用同一表名。

<details>
<summary>Linux（通过 APT、RPM 或其他软件包安装）</summary>

将 `nft` 替换为你已测试过的后端。

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS（通过 Homebrew 安装）</summary>

如果使用搭载 Intel 处理器的 Mac，请将 `/opt/homebrew` 替换为 `/usr/local`。请先配置好 pf 锚点。

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /opt/homebrew/bin/autosecure -q
```

</details>

<details>
<summary>仅安装脚本（所有操作系统）</summary>

请使用脚本的完整路径，并确保 cron 的 PATH 中能找到 Bash。

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## 管理权与迁移

请为 Autosecure 保留下列名称。不要将手动封禁的地址或第三方处置决定写入情报源集合。更改防火墙前，请检查管理连接所经的路径，并准备好可用于恢复访问的控制台。

### 迁移现有的 nftables 配置

1. 迁移期间只停用旧的 Autosecure cron 任务。检查 `sudo nft -a list table inet autosecure` 的输出。如果发现 `bad_ipv4` 或 `bad_ipv6`，脚本会停止运行，不会猜测这些集合由谁管理。
2. 要在保留旧规则的同时部署新规则，请另选一个尚未使用的表名，例如运行 `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`。使用 `sudo nft list table inet autosecure_feeds` 核实新表的挂钩和内容，然后再更新一次。
3. 在 cron 中沿用相同的 `NFT_TABLE` 设置。通过防火墙管理工具仅移除已确认属于旧版的规则和集合。旧规则在移除前仍然有效。切勿删除共享表或清空规则集。

## 故障排查

<details>
<summary>下载、缓存与 cron 任务重叠</summary>

成功应用规则后，Autosecure 会将每个下载并通过校验的文件分别保存在 `/var/lib/autosecure/feeds/` 中。如果某个情报源下载失败，即使其他情报源下载成功，脚本也会重新校验该源上次下载成功的副本，校验通过后继续使用，最长不超过该副本下载后的 48 小时。已过期或已停用的情报源会被跳过。如果没有可用的通用封禁列表，防火墙将保持不变。`/var/lib/autosecure/blocked_ips.txt` 只是一份快照，不会在应用规则时用作备用数据。请保留状态目录及其中的管理权记录。确保一次只有一个进程写入防火墙配置。如果任务中断，只有在确认没有任务仍在运行后，才能移除遗留的 `refresh.lock` 空目录。

</details>

<details>
<summary>nftables（Linux）</summary>

需要支持为命名集合添加注释和自动合并区间。在 `inet autosecure` 表中，`as_input`、`as_forward` 和 `as_output` 挂钩会引用 `as_src4`、`as_src6`、`as_dst4` 和 `as_dst6`。可选的服务集合 `as_ssh4`、`as_ssh6`、`as_web4` 和 `as_web6` 仅挂接到 `as_input`。停用某项服务会清空其对应的集合。首次创建对象时采用排他方式，若对象已存在则创建失败。更新时，脚本先检查标明管理权的注释和挂钩，然后在单个 `nft -f` 事务中仅替换集合元素，不会清空任何表或链。脚本拒绝使用处于休眠状态的表。目标地址集合为空时，出站过滤会停用。如果整批操作被拒绝，内核会保留原有状态。

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables（IPv4）和 ip6tables（IPv6）</summary>

请为 Autosecure 保留 `Autosecure`、`AutosecureAct`、`AutosecureOut` 三条链以及无条件跳转到这些链的规则。如果使用 ipset，还需保留 `AutosecureInV4`、`AutosecureInV6`、`AutosecureOutV4` 和 `AutosecureOutV6` 集合。脚本使用 `iptables-restore --noflush` 更新规则，通过交换临时集合与现有集合来更新 ipset。IPv4 和 IPv6 规则分别提交。现有跳转规则的位置不会改变。请核实这些跳转规则与所有匹配后即放行并终止处理的规则之间的先后顺序。

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld（Linux）</summary>

请保留 public 区域中生成的 `as…` 集合以及从 HOST 到 public 的出站策略。首次写入的永久配置需由管理员手动激活：脚本会以非零状态码退出，而不会重新加载整个防火墙。请检查待生效的变更，安排在可控条件下重新加载配置，然后再次运行脚本。此后，脚本会同步运行时配置和永久配置中的条目。如果发现意外条目或同步中断，请手动检查。

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW（Linux）</summary>

UFW 必须已启用，且支持在状态输出中显示规则编号、在开头插入规则以及添加注释。已有的地址规则（包括手动添加的放行规则）优先。只有与预期规则完全匹配且带有本次安装专属标记的规则才会在过期时被移除。UFW 和 firewalld 的更新都不是原子操作。脚本不会接管旧版未加标记的规则，请单独审查这些规则。对于大型情报源，建议优先使用 nft 或 ipset。

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf（macOS、OpenBSD 和 FreeBSD）</summary>

请先启用 PF，并在当前生效的规则集中配置专用锚点 `anchor "autosecure"`。脚本仅加载此锚点，分别更新 `autosecure_bad_hosts` 和 `autosecure_bad_dst`，绝不会修改或重新加载全局配置。可通过 `pfctl -a autosecure -s rules` 查看规则。

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF（Linux）</summary>

请在现有的拒绝列表文件中保留 `# BEGIN AUTOSECURE` 与 `# END AUTOSECURE` 之间的区块。CSF 使用 `csf -r` 重新加载配置。普通 CSF 条目可能同时封禁入站和出站流量，因此仅应用 DROP 列表。**设置 `AUTOSECURE_EGF=0` 会清空由 Autosecure 管理的 CSF 区块。** 如需仅过滤入站流量，请改用其他后端。

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw（FreeBSD）</summary>

请保留配置中指定的表、与其配套的 `_out` 表以及指定的规则编号。升级前，如果发现引用入站表的旧版出站规则，请核实后将其移除。每张表分别执行交换操作。如果指定的规则编号被未知规则占用，脚本会停止配置。脚本不会按编号删除任何规则；停用出站过滤前，请先手动移除旧的出站规则。

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## 可选：与 CrowdSec 一起运行

Autosecure 定时更新公开的 IP 情报源。两次更新之间，[CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) 可根据本地日志和有时限的处置决定采取行动。**两者都不需要对方列表的写入权限。** Autosecure 不会安装、查询或配置 CrowdSec，也不需要 API 密钥。

<details>
<summary>在同一台机器上运行两者</summary>

1. 为情报源更新任务明确设置 `AUTOSECURE_FIREWALL_BACKEND=nft`。将 `inet autosecure` 表中的情报源集合留给 Autosecure 专用。
2. 如果已在运行 CrowdSec 防火墙执行组件（bouncer），请让它继续以托管模式运行，使用自己的表（通常为 `ip crowdsec` 和 `ip6 crowdsec6`）。如果使用[仅集合模式](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables)，请按 CrowdSec 的说明单独配置支持超时的集合和挂钩。切勿将执行组件指向 Autosecure 的情报源集合或服务集合。
3. 在一次常规更新前后，分别检查 `sudo cscli decisions list`、`sudo nft list tables` 和 `sudo nft list table inet autosecure` 的输出。执行组件的表和超时设置应保持独立。如果同一地址被双方封禁，只有**双方都**解除封禁后，该地址才能恢复访问。不要将有时限的处置决定追加到情报源缓存中。

例如，基于 Web 日志的检测场景可以针对昨天的列表未涵盖的活动，作出临时处置决定。如果源站位于 CDN 之后，应在兼容的反向代理上对已核实的客户端执行处置决定，而不是在源站封禁共享的代理 IP。IP 情报源无法识别 AI 框架，也无法防止有效账号被滥用。

</details>

## 许可证与项目历史

<details>
<summary>MIT、历史版本与贡献者</summary>

本次修订中用于替换旧实现的新运行程序，以及权利归本项目所有的材料，均采用 [MIT 许可证](../../LICENSE.md)。早期版本仍适用各自原有的许可证，包括[此前以 GPLv3 发布的源代码](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16)。本项目源自 [David Cowgill 编写的 spamhaus 脚本](https://github.com/cowgill/spamhaus)，历代贡献者包括 David Cowgill、Volkan、Anasxrt 和 0xh3xa。本版本替换了旧实现，并未就这些贡献者的作品授予新的权利。外部情报源数据、工具以及已注明出处的《贡献者公约》（Contributor Covenant）仍适用各自的条款。

</details>

## 参与贡献

请参阅 [CONTRIBUTING.md](../../CONTRIBUTING.md)。`make test` 使用模拟对象。`make validate` 还会运行 ShellCheck 并检查网络情报源。持续集成（CI）只在用后即销毁的网络命名空间中运行内核测试。

---

由 <a href="https://github.com/vincentkoc">Vincent Koc</a> 用心制作 💙 · <a href="../../LICENSE.md">MIT</a>
