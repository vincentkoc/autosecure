<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>使用公开威胁情报源自动封禁恶意 IP</strong><br>
  Linux · macOS · BSD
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

[Cloudsmith 已签名软件包与校验指南](../cloudsmith.md) · [GitHub 发行版下载](https://github.com/vincentkoc/autosecure/releases/latest)。请先核对软件源中的版本号：GitHub 上已发布不代表每个软件源都已同步同一版本。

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

**安装前请先验证。** 请从 GitHub 下载或按照 [Cloudsmith 已签名安装指南](../cloudsmith.md)操作。手动发布版本没有 Actions/Sigstore 证书：请打开[校验和提交](https://github.com/vincentkoc/autosecure/commit/ce077fd2acaae2659c520306ab451d6346e69136)，核实 GitHub 的 **Verified** 签名并确认其父提交是发布标签所指向的提交。将 `sha256sums.txt` 与该提交的清单逐字节比对，在 Linux 上运行 `sha256sum -c --ignore-missing sha256sums.txt` 并确认所需的**每个**文件都列出且通过校验（FreeBSD 上使用 `sha256 -q filename` 比对）。

**对于由 GitHub Actions 签名的版本：** 将所需文件连同 `sha256sums.txt`、`sha256sums.txt.sig` 和 `sha256sums.txt.pem` 下载到空目录，设置 `TAG` 后运行：

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

只有签名有效时才能继续，并用 `sha256sum`（FreeBSD 为 `sha256 -q`）逐一核对下载文件的哈希值。

**Alpine：** [安装已签名的 Alpine 软件包](../cloudsmith.md#alpine-linux-310)。APK 与索引均已签名，并由带版本号的 Cloudsmith 仓库提供。

**Linux 上的 Nix：** [使用已签名的 x86_64 缓存](../cloudsmith.md#nix-on-linux)，或下载 `autosecure.nix` 在本地构建。它通过 SHA-256 锁定发行版归档，并包含 nftables 所需工具：

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD：** [校验 Port 与源码归档](../cloudsmith.md#freebsd-and-other-source-downloads)。这是本地 Port，而非预编译 `pkg`。在拥有最新 Ports 树的环境中，于空目录解压 `freebsd-port-${TAG}.tar.gz` 并构建：

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

使用 `pkg add` 安装生成的软件包，首次运行前选择 `ipfw` 或先配置 `pf` 锚点。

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

- 五个默认情报源、五个可选情报源以及自定义 HTTPS 列表
- 支持 IPv4 和可选的 IPv6 过滤，较大列表支持 `ipset` 加速
- 支持演练预览（dry run），应用前先看具体变更
- 适合 cron 的静默模式，以及按情报源独立过期的缓存机制

<details>
<summary>当前支持的情报源</summary>

**默认启用**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) 与 [DROPv6](https://www.spamhaus.org/drop/drop_v6.json)：入站与出站。IPv6 过滤需设置 `AUTOSECURE_IPV6_ENABLE=1`。
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt)、[Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt) 与 [IPsum level 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt)：仅入站。IPsum 需至少五个来源命中。

**可选** — 通过 `AUTOSECURE_OPTIONAL_FEEDS` 指定逗号分隔列表：

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt)，仅限本机 TCP 22 端口。
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt)，仅限本机 TCP 80 和 443 端口。仅在能看到真实客户端 IP（而非 CDN 代理 IP）时使用。
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt)，仅报告。日志显示数量，预览中以注释列出，不会生成防火墙规则。
- `dshield` — [DShield](https://feeds.dshield.org/block.txt)，仅入站网段。使用前请先核对其非商业条款。
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt)，仅入站。使用前请先核对其付费服务限制。

`ssh` 和 `web` 需要 nftables；其他后端会直接拒绝该配置，避免误扩大端口范围。GreenSnow 因间歇性不可用已移除。

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

如需发现更多列表，请查看：[threatfeeds.io](https://threatfeeds.io/)

</details>

## 例外与情报源安全保护

在 `/etc/autosecure/exceptions`（可选）中每行写入一个 IP 或网段，或用 `AUTOSECURE_EXCEPTIONS_FILE` 指定受信任的常规文件（仅管理员可写），并在 cron 和预览中使用相同配置。

```text
192.0.2.7              # admin IP
2001:db8:12::/48       # VPN
```

下次刷新会从封禁列表（甚至更大的网段内部）减去这些地址。Autosecure 还会始终排除内置的保留、回环、链路本地、元数据、组播与私网段（`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`224.0.0.0/4`、`240.0.0.0/4`、`::/128`、`::1/128`、`fc00::/7`、`fe80::/10`、`ff00::/8`），防止异常情报源锁死本机或内网地址。这绝不会插入放行规则或改动其他防火墙策略。格式错误、包含主机位的 CIDR、默认路由以及显式配置但缺失的文件都会中止更新。

<details>
<summary>什么时候会拒绝某个情报源？</summary>

合并重叠网段后，单个来源不得包含宽于 IPv4 `/10` 或 IPv6 `/20` 的网段，且总覆盖范围分别不得超过 `/6` 或 `/16`。与未过期缓存对比时，IPv4 地址数暴涨超过 8 倍（下限 256）或从至少 256 个地址骤降至八分之一以下会被拒绝；IPv6 比较合并后的前缀条目数（下限 32），避免增减单个较宽前缀造成误拒。单源下载上限为 25 MiB。被拒绝的更新会回退到未过期的有效缓存且不延长其有效期；否则跳过该来源。

</details>

## 预览与更新

需要 Bash、awk、处理 Spamhaus JSON 的 jq、新版 curl 或 wget、所选防火墙的 CLI，以及用于校验与合并网段的 Python 3（仅标准库）。请仅使用可信 HTTPS 情报源，重新分发数据前请阅读各提供方条款。

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# 检查预览输出和迁移要求后，以 root 身份应用：
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

预览不会探测现有防火墙对象、修改缓存或执行防火墙命令。不指定 `-o` 时会输出私有的临时报告路径。

## 为什么某个 IP 被封禁？

如需只读 Agent 排查流程，请参阅 [Autosecure Skill](../../skills/autosecure/SKILL.md)。以下检查命令需要 v3.1.0 或更高版本。

成功刷新后，请使用与定时任务相同的账户和配置运行：

```sh
sudo autosecure why 192.0.2.7
sudo autosecure status --json
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run --diff -o ./next.txt
```

`why` 会显示匹配的原始网段、来源、抓取时间、作用范围和例外，以及最后一次应用列表中的有效命中（并非实时数据包判定）。`--diff` 会在预览中附带按范围统计的归一化条目变更。`status` 列出 fresh、cache 与 skipped 状态（时间戳为 Unix 秒），自定义源仅以 URL 摘要标识。

<details>
<summary>实时状态校验与回滚</summary>

- 在 nftables 上，`status --json` 会对比受管集合、钩子与所有权标记，返回 `matches`、`drift` 或 `unverified`；其他后端返回 `unchecked`。
- `sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure rollback` 无需下载情报源即可切回上一次成功策略（要求目标表、IPv6、出站和例外配置一致、先前源未过期且当前实时集合无漂移）。
- 仅 nftables 支持原子回滚。`/var/lib/autosecure/history.json` 保存最近两代策略；`unconfirmed: true` 表示上次应用未确认完成，应先检查防火墙并完成一次正常刷新。

</details>

<a id="configuration"></a>

## 配置

在装有多个防火墙管理工具的机器上请固定后端。`auto` 在 Darwin/OpenBSD 上优先选 `pf`，在 FreeBSD 上优先选 `ipfw`，在 Linux 上优先选 `nft`。`AUTOSECURE_EGF=1` 仅为 Spamhaus DROP 启用出站过滤。IPv6 默认关闭。

<details>
<summary>环境变量</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw`（默认：`auto`）
- `AUTOSECURE_RULE_POSITION=append|top`（默认：`append`）
- `AUTOSECURE_XTABLES_WAIT=<seconds>`（默认：`5`）
- `AUTOSECURE_IPV6_ENABLE=0|1`（默认：`0`）
- `AUTOSECURE_IPSET_ENABLE=0|1`（默认：`0`）
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense`（默认：空）
- `AUTOSECURE_CACHE_HOURS=1..168`（默认：`48`）
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>`（仅入站）— [发布与校验自定义列表](../publishing-feeds.md)
- `AUTOSECURE_EGF=0|1`（默认：`1`）
- `AUTOSECURE_FIREWALLD_ZONE=<zone>`（默认：`public`）
- `AUTOSECURE_CSF_DENY_FILE=<path>`（默认：`/etc/csf/csf.deny`）
- `AUTOSECURE_IPFW_TABLE=<name>`（默认：`autosecure`）
- `AUTOSECURE_IPFW_RULE_NUM=<number>`（默认：`100`）

</details>

<details>
<summary>选择防火墙后端</summary>

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### 托管服务器集成

每台机器请仅使用**一种**定时更新方案，并从完整仓库检出中使用以下集成：

- [NixOS + nftables](../../integrations/nixos/README.md)：导入 `services.autosecure`，按需启用开机与每日刷新，模块会拒绝整表清空配置。
- [Debian / Ubuntu Ansible 角色](../../integrations/ansible/README.md)：先针对现有防火墙预览，再显式启用 systemd timer，附带可选的 DevSec 加固示例。

### 通过 cron 定时更新

手动运行成功后再用 `sudo crontab -e` 配置每日凌晨 3 点更新：

<details>
<summary>Linux（APT/RPM/软件包安装）</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS（Homebrew 安装）</summary>

Intel Mac 请将 `/opt/homebrew` 改为 `/usr/local`，并先配置 pf 锚点。

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>仅安装脚本（任意操作系统）</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## 管理权与迁移

请预留下方列出的对象名称，不要将手动封禁或第三方决策写入情报源集合。首次应用前请核实管理员访问路径并保留恢复控制台。

### 迁移现有的 nftables 配置

1. 迁移期间仅停止旧版 Autosecure 的 cron 任务，检查 `sudo nft -a list table inet autosecure`。若存在 `bad_ipv4` 或 `bad_ipv6`，脚本会停止运行而不会猜测其归属。
2. 若要与旧规则并行部署，请设置新的表名，例如 `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`，验证后再重复刷新。
3. 在 cron 中保留相同的 `NFT_TABLE`，并通过防火墙管理工具仅清理已确认的旧规则，切勿清空整个规则集。

## 故障排查

<details>
<summary>下载、缓存与 cron 任务重叠</summary>

成功应用后，各情报源会独立保存在 `/var/lib/autosecure/feeds/`，过期的自定义源缓存会自动清理。当 `AUTOSECURE_IPV6_ENABLE=0` 时会跳过下载 `drop_v6.json`。单个来源失败时，其未过期缓存（默认 48 小时）会重新校验后继续使用。若没有可用封禁列表则保持防火墙不变。Linux 上使用 `flock`（`refresh.lockfile`）避免异常终止后遗留死锁；无 `flock` 的系统使用 `refresh.lock`（记录 `refresh.lock/pid`）。

</details>

<details>
<summary>nftables（Linux）</summary>

需要支持集合注释和区间 `auto-merge`。仅在单次 `nft -f` 事务中替换集合元素，从不清空表或链，拒绝 dormant 表；事务失败时内核保持先前状态。

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables（IPv4）与 ip6tables（IPv6）</summary>

预留 `Autosecure`、`AutosecureAct`、`AutosecureOut` 及其跳转，以及可选的 `AutosecureInV4/V6`、`AutosecureOutV4/V6` ipset。使用 `iptables-restore --noflush` 和 ipset 原子交换。

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld（Linux）</summary>

预留所配置区域（`AUTOSECURE_FIREWALLD_ZONE`，默认 `public`）中生成的 `as…` 集合及 HOST 到该区域的出站策略。如果网卡位于 `external`、`dmz` 或 `FedoraServer` 等其他区域，请相应设置 `AUTOSECURE_FIREWALLD_ZONE`。首次永久配置后需由管理员重载防火墙再重新运行。

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW（Linux）</summary>

需要启用 UFW 且支持编号输出、prepend 和注释。`ufw prepend` 会把封禁规则插入到规则表最前面，且仅跳过**完全相同**的地址——如果情报源中的 CIDR 覆盖了你手动放行的 IP，封禁规则仍会被插入到放行规则之前。请务必将受信任的管理 IP/网段写入 `/etc/autosecure/exceptions`，不要依赖 UFW 放行规则。大列表建议改用 nft 或 ipset。

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf（macOS、OpenBSD 与 FreeBSD）</summary>

先启用 PF 并在活动规则集中配置专用 `anchor "autosecure"`。脚本仅加载该锚点并分别更新 `autosecure_bad_hosts` 和 `autosecure_bad_dst`，绝不修改全局配置。

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF（Linux）</summary>

预留拒绝文件中的 `# BEGIN AUTOSECURE` / `# END AUTOSECURE` 区块。普通 CSF 条目双向生效，因此仅应用 DROP；设置 `AUTOSECURE_EGF=0` 会清空受管区块。

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw（FreeBSD）</summary>

预留配置的表名、`_out` 伴随表与规则槽位。两张表分别原子交换，遇到未知占用会停止。

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## 可选：与 CrowdSec 一起运行

Autosecure 定时刷新公开 IP 情报源，[CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) 则基于本地日志实施临时封禁。**两者无需写入对方的列表**，彼此完全独立。

<details>
<summary>在同一台机器上运行两者</summary>

1. 固定 `AUTOSECURE_FIREWALL_BACKEND=nft`，保留 `inet autosecure` 专供 Autosecure 使用。
2. CrowdSec firewall bouncer 保留其独立表（通常为 `ip crowdsec` / `ip6 crowdsec6`），切勿指向 Autosecure 的集合。
3. 刷新前后用 `sudo cscli decisions list`、`sudo nft list tables` 与 `sudo nft list table inet autosecure` 确认双方互不干扰。

</details>

## 许可证与项目历史

<details>
<summary>MIT、历史版本与贡献者</summary>

本次修订中用于替换旧实现的新运行程序以及项目自有材料采用 [MIT 许可证](../../LICENSE.md)。早期版本仍适用各自原许可证，包括[此前以 GPLv3 发布的源代码](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16)。本项目源自 [David Cowgill 编写的 spamhaus 脚本](https://github.com/cowgill/spamhaus)，历代贡献者包括 David Cowgill、Volkan、Anasxrt 和 0xh3xa。本版本替换了旧实现，并未就这些贡献者的作品授予新的权利。外部情报源数据、工具以及已注明出处的 Contributor Covenant 仍适用各自的条款。

</details>

## 参与贡献

请参阅 [CONTRIBUTING.md](../../CONTRIBUTING.md)。`make test` 使用模拟环境，`make validate` 还会运行 ShellCheck 并校验在线情报源。[真实防火墙测试](../manual-tests.md)仅限手动在全新 Linux 网络命名空间或一次性 BSD/macOS 虚拟机中运行，切勿直接作用于宿主机防火墙。

---

Made with 💙 by <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
