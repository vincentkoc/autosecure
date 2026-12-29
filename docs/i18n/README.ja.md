<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>公開脅威フィードを使って悪意ある IP を自動ブロック</strong><br>
  Linux · macOS · BSD
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="最新リリース"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="ライセンス: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux、macOS、BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="デフォルトフィード 5 件"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="ファイアウォールバックエンド 7 種"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="GitHub で Vincent Koc を支援"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · **日本語** · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Autosecure デモ"/>
</p>

## なぜ Autosecure なのか？

脅威フィードやブロックリストは有用ですが、手動でファイアウォールルールへ変換するのは反復的で壊れやすい作業です。Autosecure はダウンロード、解析、検証、ルール更新を 1 本のスクリプトで処理し、`iptables`、`firewalld`、`ufw`、`nft`、`csf`、`pf`（macOS、OpenBSD、FreeBSD）、`ipfw`（FreeBSD）に対応します。

Spamhaus DROP、Blocklist.de、IPsum をはじめとする広く使われている 5 つの IP ブロックリストを標準搭載しています。`AUTOSECURE_EXTRA_FEEDS` で独自の HTTPS リストも追加できます。

一度設定すれば毎日の cron に任せられる軽量なツールを目指して作りました。Autosecure は専用のブロックリストだけを管理するため、既存のファイアウォールルールに影響しない設計です。まずプレビューし、初回適用を確認したら後は自動更新に任せられます。

**アップグレード時:** 初回適用前に[所有権と移行](#ownership-and-migration)を読んでください。既存のテーブルを勝手に削除して乗っ取ることはありません。

<a id="install-autosecure-package"></a>

## Autosecure パッケージのインストール

[署名済み Cloudsmith パッケージと検証手順](../cloudsmith.md) · [GitHub リリースダウンロード](https://github.com/vincentkoc/autosecure/releases/latest)。パッケージマネージャーのバージョンを確認してください。GitHub リリースと同時にすべてのレジストリへ反映されるとは限りません。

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
<summary>Alpine Linux、Nix、FreeBSD（安定版ダウンロード）</summary>

対象ファイルは[リリースページ](https://github.com/vincentkoc/autosecure/releases)にあります。パッケージをインストールしてもスケジュール実行やルール適用は行われません。

**インストール前に検証してください。** GitHub からダウンロードするか、[署名済み Cloudsmith 手順](../cloudsmith.md)を使用します。手動リリースには Actions/Sigstore 証明書がないため、[チェックサムコミット](https://github.com/vincentkoc/autosecure/commit/4285940b816c60bf79c39aa2de96a6c274d7b87e) の GitHub **Verified** 署名と親コミットを確認し、`sha256sums.txt` をバイト単位で比較して `sha256sum -c --ignore-missing sha256sums.txt`（FreeBSD は `sha256 -q`）で検証してください。

**GitHub Actions で署名されたリリース:** `sha256sums.txt`、`.sig`、`.pem` を空ディレクトリへダウンロードし、`TAG` を設定して以下を実行します。

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Alpine:** [署名済み Alpine パッケージをインストール](../cloudsmith.md#alpine-linux-320)。APK とインデックスの両方が署名され、バージョン付き Cloudsmith リポジトリから配信されます。

**Linux 上の Nix:** [署名済み x86_64 キャッシュを使用](../cloudsmith.md#nix-on-linux)するか、`autosecure.nix` をダウンロードしてローカルでビルドします。

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** [ポートとソースアーカイブを検証](../cloudsmith.md#freebsd-and-other-source-downloads)。事前ビルド済み `pkg` ではなくローカルポートです。最新の Ports ツリー上で展開しビルドしてください。

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

生成されたパッケージを `pkg add` で導入し、初回実行前に `ipfw` または `pf` アンカーを設定してください。

</details>

<details>
<summary>スクリプトのみ</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## 主な機能

- 5 つのデフォルトフィード、5 つの任意フィード、および独自の HTTPS リスト
- IPv4 と任意の IPv6 フィルタリング、大規模リスト向け `ipset` 対応
- 適用前に変更内容を確認できるドライラン機能
- cron 向け静音モードとフィードごとの有効期限付きキャッシュ

<details>
<summary>現在のフィード一覧</summary>

**デフォルトで有効**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) / [DROPv6](https://www.spamhaus.org/drop/drop_v6.json)：インバウンドおよびアウトバウンド。IPv6 には `AUTOSECURE_IPV6_ENABLE=1` が必要です。
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt)、[Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt)、[IPsum level 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt)：インバウンドのみ。

**任意（`AUTOSECURE_OPTIONAL_FEEDS` にカンマ区切りで指定）**

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt)、ローカル TCP 22 のみ。
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt)、ローカル TCP 80/443 のみ（CDN 経由ではなくクライアント IP が見える環境向け）。
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt)、レポート専用（ルールは追加されません）。
- `dshield` — [DShield](https://feeds.dshield.org/block.txt)、インバウンドネットワーク。非商用条件を事前に確認してください。
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt)、インバウンドのみ。商用サービス制限を事前に確認してください。

`ssh` と `web` は nftables 専用です。GreenSnow は不安定なため除外されました。

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

その他のソースは [threatfeeds.io](https://threatfeeds.io/) を参照してください。

</details>

## 例外設定とフィード安全性

`/etc/autosecure/exceptions`（任意）または `AUTOSECURE_EXCEPTIONS_FILE` に管理者のみ書き込み可能な通常ファイルで IP/CIDR を 1 行ずつ指定します。

```text
192.0.2.7              # admin IP
2001:db8:12::/48       # VPN
```

次回更新時に、より広いブロック内であっても該当アドレスを差し引きます。さらに Autosecure は組み込みの予約・ループバック・リンクローカル・メタデータ・マルチキャスト・プライベート範囲（`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`224.0.0.0/4`、`240.0.0.0/4`、`::/128`、`::1/128`、`fc00::/7`、`fe80::/10`、`ff00::/8`）を常に除外し、不正フィードによるローカル通信遮断を防ぎます。許可ルールを挿入することはありません。

<details>
<summary>フィードが拒否される条件</summary>

重複統合後、各ソースは IPv4 `/10`・IPv6 `/20` より広いプレフィックスを含めず、総カバー範囲はそれぞれ `/6`・`/16` 以内である必要があります。有効キャッシュと比較し、IPv4 はアドレス数の 8 倍超の増減（下限 256）、IPv6 は統合済みプレフィックス数の 8 倍超の増減（下限 32）を拒否します。1 フィードあたり 25 MiB 上限です。拒否時は期限を延長せず有効キャッシュへフォールバックします。

</details>

## プレビューと更新

Bash、awk、jq（Spamhaus JSON 用）、curl または wget、対象ファイアウォールの CLI、および Python 3（標準ライブラリのみ）が必要です。

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# プレビューと移行要件を確認後、root で適用:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

## なぜこの IP がブロックされたのか？

読み取り専用のエージェント手順は [Autosecure Skill](../../skills/autosecure/SKILL.md) を参照してください。以下のコマンドには v3.1.0 以降が必要です。

```sh
sudo autosecure why 192.0.2.7
sudo autosecure status --json
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run --diff -o ./next.txt
```

`why` は一致した元レンジ・ソース・取得時刻・スコープ・例外と最終適用結果を表示します（ライブパケット判定ではありません）。`--diff` は正規化エントリ単位の差分を表示します。`status` は各ソースの状態と Unix タイムスタンプを表示します。

<details>
<summary>ライブ検証とロールバック</summary>

- nftables では `status --json` がセット・フック・所有権を比較し、`matches` / `drift` / `unverified` を返します（他バックエンドは `unchecked`）。
- `sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure rollback` はフィード再取得なしで直前の有効ポリシーへ一括復元します（同一ターゲット・未変更の例外・期限内キャッシュ・ライブ一致が条件）。
- ロールバック対応は nftables のみです。`/var/lib/autosecure/history.json` は 2 世代を保持します。

</details>

<a id="configuration"></a>

## 設定

複数のファイアウォール管理ツールがあるホストではバックエンドを固定してください。`auto` は Darwin/OpenBSD で `pf`、FreeBSD で `ipfw`、Linux で `nft` を優先します。

<details>
<summary>環境変数</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw`（既定: `auto`）
- `AUTOSECURE_RULE_POSITION=append|top`（既定: `append`）
- `AUTOSECURE_XTABLES_WAIT=<seconds>`（既定: `5`）
- `AUTOSECURE_IPV6_ENABLE=0|1`（既定: `0`）
- `AUTOSECURE_IPSET_ENABLE=0|1`（既定: `0`）
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense`（既定: 空）
- `AUTOSECURE_CACHE_HOURS=1..168`（既定: `48`）
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>`（インバウンドのみ）— [リストの公開と検証](../publishing-feeds.md)
- `AUTOSECURE_EGF=0|1`（既定: `1`）
- `AUTOSECURE_FIREWALLD_ZONE=<zone>`（既定: `public`）
- `AUTOSECURE_CSF_DENY_FILE=<path>`（既定: `/etc/csf/csf.deny`）
- `AUTOSECURE_IPFW_TABLE=<name>`（既定: `autosecure`）
- `AUTOSECURE_IPFW_RULE_NUM=<number>`（既定: `100`）

</details>

<details>
<summary>ファイアウォールバックエンドの指定</summary>

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### 管理サーバー向け統合

1 台につき更新スケジュールは **1 つだけ** にしてください。完全なチェックアウトから以下を利用できます。

- [NixOS + nftables](../../integrations/nixos/README.md): `services.autosecure` をインポートして起動時・日次更新をオプトイン。
- [Debian / Ubuntu 向け Ansible ロール](../../integrations/ansible/README.md): 既存ファイアウォールに対してプレビュー後、タイマーをオプトイン（DevSec 併用サンプル付き）。

### cron による定期更新

<details>
<summary>Linux（APT/RPM/パッケージ）</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS（Homebrew）</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>スクリプトのみ（全 OS）</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## 所有権と移行

以下に示す名前を予約し、手動 BAN や外部ツールと共有しないでください。適用前に管理経路とコンソール復旧手段を確認してください。

### 既存の nftables 環境からの移行

1. 旧 cron ジョブだけを止め、`sudo nft -a list table inet autosecure` を確認します。`bad_ipv4`/`bad_ipv6` が残っている場合、スクリプトは自動削除せず停止します。
2. 別テーブルで並行移行する場合は `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure` を実行し、検証します。
3. cron でも同じ `NFT_TABLE` を維持し、確認済みの旧ルールのみを安全に撤去してください。

## トラブルシューティング

<details>
<summary>ダウンロード、キャッシュ、ジョブの競合</summary>

各ソースは `/var/lib/autosecure/feeds/` に個別保存され、期限切れのカスタムキャッシュは自動削除されます。`AUTOSECURE_IPV6_ENABLE=0` のときは `drop_v6.json` の取得をスキップします。Linux では `flock`（`refresh.lockfile`）で排他し、`flock` が無い環境では `refresh.lock`（`refresh.lock/pid`）を使用します。

</details>

<details>
<summary>nftables（Linux）</summary>

セットコメントと `auto-merge` が必要です。単一の `nft -f` トランザクションでセット要素のみを置換し、テーブル・チェーンのフラッシュや dormant テーブルの有効化は行いません。

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables（IPv4）と ip6tables（IPv6）</summary>

`Autosecure`、`AutosecureAct`、`AutosecureOut` と任意の `AutosecureInV4/V6`・`AutosecureOutV4/V6` を予約してください。`iptables-restore --noflush` と ipset スワップを使用します。

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld（Linux）</summary>

設定ゾーン（`AUTOSECURE_FIREWALLD_ZONE`、既定 `public`）に生成される `as…` セットと HOST→ゾーンの egress ポリシーを予約してください。インターフェースが `external` や `FedoraServer` 等に属する場合は `AUTOSECURE_FIREWALLD_ZONE` を合わせてください。初回の永続変更後は管理者がリロードしてから再実行します。

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW（Linux）</summary>

番号付き出力・prepend・コメント対応の有効な UFW が必要です。`ufw prepend` はフィードルールを先頭へ挿入し、**完全一致**のアドレスだけをスキップするため、手動許可 IP を含む CIDR がフィードにある場合は許可ルールより前に挿入されます。信頼する管理 IP/網は必ず `/etc/autosecure/exceptions` へ入れてください。大規模リストでは nft や ipset を推奨します。

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf（macOS、OpenBSD、FreeBSD）</summary>

PF を有効化し、専用の `anchor "autosecure"` を事前に設定してください。グローバル設定を編集・再読み込みすることはありません。

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF（Linux）</summary>

`# BEGIN AUTOSECURE` / `# END AUTOSECURE` ブロックを予約してください。通常の CSF 拒否は双方向に作用するため DROP のみ適用され、`AUTOSECURE_EGF=0` で管理ブロックをクリアします。

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw（FreeBSD）</summary>

指定テーブル、`_out` テーブル、ルール番号を予約してください。各テーブルを個別にスワップし、未知の占有がある場合は停止します。

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## オプション：CrowdSec との併用

Autosecure は定期フィード更新を、[CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) はローカルログに基づく一時的な遮断を担います。**双方が互いのリストへ書き込む必要はありません。**

<details>
<summary>同一ホストでの併用手順</summary>

1. `AUTOSECURE_FIREWALL_BACKEND=nft` を固定し、`inet autosecure` を Autosecure 専用にします。
2. CrowdSec firewall bouncer は独自テーブル（通常 `ip crowdsec` / `ip6 crowdsec6`）を維持し、Autosecure のセットを指定しないでください。
3. 更新前後に `sudo cscli decisions list`、`sudo nft list tables`、`sudo nft list table inet autosecure` で独立性を確認してください。

</details>

## ライセンスと来歴

<details>
<summary>MIT、旧リリース、貢献者</summary>

この版で新たに採用したランタイムとプロジェクト保有成果物には [MIT ライセンス](../../LICENSE.md)を適用します。[以前の GPLv3 版ソースコード](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16)を含む旧リリースには元のライセンスがそのまま適用されます。本プロジェクトは [David Cowgill 氏の spamhaus スクリプト](https://github.com/cowgill/spamhaus)から発展し、David Cowgill、Volkan、Anasxrt、0xh3xa らの貢献がありました。今回の実装は旧実装を置き換えるものであり、これら貢献者の成果物へ新たな権利を付与するものではありません。

</details>

## コントリビュート

[CONTRIBUTING.md](../../CONTRIBUTING.md) を参照してください。`make test` はモックを使用し、`make validate` は ShellCheck とフィード URL チェックも実行します。[実ファイアウォールテスト](../manual-tests.md)は手動専用です。

---

Made with 💙 by <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
