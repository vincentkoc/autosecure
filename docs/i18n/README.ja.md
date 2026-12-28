<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>公開の脅威情報フィードとブロックリストをもとに、Linux、macOS、BSD で IP アドレスを自動的にブロックします。</strong>
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="最新リリース"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="ライセンス：MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux、macOS、BSD に対応"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="既定で有効なフィードは 5 件"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="7 種類のファイアウォールバックエンドに対応"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="GitHub で Vincent Koc を支援する"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · **日本語** · [한국어](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Autosecure の動作例"/>
</p>

## なぜ Autosecure なのか？

脅威情報フィードやブロックリストは便利ですが、手作業でファイアウォールのルールに変換するのは、同じ作業の繰り返しでミスも起こりがちです。Autosecure は、ダウンロードから解析、検証、ルールの更新までを 1 本のスクリプトで処理します。`iptables`、`firewalld`、`ufw`、`nft`、`csf`、`pf`（macOS、OpenBSD、FreeBSD）、`ipfw`（FreeBSD）に対応しています。

Spamhaus DROP、Blocklist.de、IPsum など、世界中で広く使われている IP ブロックリストから 5 つのフィードを選びました。`AUTOSECURE_EXTRA_FEEDS` で、HTTPS 経由で取得できる独自のリストも追加できます。

一度設定すれば、あとは毎日 cron に任せられる軽量なツールが欲しくて、Autosecure を作りました。専用のブロックリストを管理するため、既存のファイアウォールルールには手を加えない設計です。ルールをプレビューし、初回の実行結果を確認したら、あとは自動更新に任せられます。

**アップグレードする場合は、** 初めてルールを適用する前に[管理範囲と移行](#ownership-and-migration)をお読みください。スクリプトが既存のテーブルを管理下に置くために、その中身を消去することはありません。旧リリースやディストリビューションのパッケージでは、以前のランタイムが使われている場合があります。

<a id="install-autosecure-package"></a>

## Autosecure パッケージのインストール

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
<summary>Alpine Linux、Nix、FreeBSD（安定版のダウンロード）</summary>

以下のファイルは[リリースページ](https://github.com/vincentkoc/autosecure/releases)から入手できます。旧リリースには含まれていません。パッケージをインストールしただけでは、ジョブのスケジュール登録もルールの適用も行われません。

**インストール前に必ず検証してください。** [v3.0.0](https://github.com/vincentkoc/autosecure/releases/tag/v3.0.0) のパッケージは GitHub から直接ダウンロードしてください。このリリースは手動で作成されたため、Actions/Sigstore の証明書はありません。リリースノートのリンクからチェックサムを記録したコミットを開き、GitHub で署名が **Verified** と表示されることと、親コミットがリリースタグの指すコミットであることを確認してください。`sha256sums.txt` とそのチェックサムコミットのマニフェストがバイト単位で一致することを確認します。Linux では `sha256sum -c --ignore-missing sha256sums.txt` を実行し、必要なファイルが**すべて**一覧にあり、それぞれが検証に合格したことを確認してください。FreeBSD では `sha256 -q filename` の出力をマニフェストと照合してください。

**GitHub Actions で署名されたリリースの場合：** 必要なファイルと、`sha256sums.txt`、`sha256sums.txt.sig`、`sha256sums.txt.pem` を空のディレクトリにダウンロードします。タグからビルドされた場合は、`TAG` にリリースタグを設定して次のコマンドを実行します。

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

署名が有効な場合に限り、次に進んでください。パッケージやレシピごとに `sha256sum`（FreeBSD では `sha256 -q`）を実行し、ハッシュ値とファイル名を署名済みのマニフェストと照合します。手動ビルドの場合は、タグからのビルドと決めつけず、実際に使われたワークフローの参照先を確認してください。

**Alpine：** `noarch` の APK は Bash、curl、jq、nftables を使用します。これはローカルパッケージで、Alpine のリポジトリで配布されているものではありません。上記の手順で署名済みのチェックサムを検証した後、root としてそのファイルだけをインストールしてください（Alpine リポジトリの署名がないため、このコマンドに限り `--allow-untrusted` を指定します）。

```sh
apk add --allow-untrusted "./autosecure-${TAG#v}-r0.apk"
```

**Linux 上の Nix：** `autosecure.nix` をダウンロードします。このレシピは SHA-256 で指定されたリリースアーカイブを取得し、nftables 用のツールも組み込みます。`<nixpkgs>` を設定したうえで、次のコマンドを実行します。

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD：** `freebsd-port-${TAG}.tar.gz` をダウンロードします。これはローカルの port であり、ビルド済みの `pkg` ではありません。Ports ツリーを最新の状態にしてから、空のディレクトリに展開してパッケージをビルドします。

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

生成されたパッケージを `pkg add` でインストールします。初回実行の前に、`ipfw` を選択するか、`pf` のアンカーを設定してください。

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

- 既定のフィード 5 件、任意で追加できる情報源 5 件、独自の HTTPS リストに対応
- IPv4 とオプションの IPv6 のフィルタリングに対応。大規模なリストには `ipset` も利用可能
- ドライランで適用前に変更内容を確認可能
- cron 実行時の出力を抑える機能と、フィードごとに有効期限のあるキャッシュを用意

<details>
<summary>現在利用できるフィード</summary>

**既定で有効**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) と [DROPv6](https://www.spamhaus.org/drop/drop_v6.json)：受信と送信の両方が対象です。IPv6 のフィルタリングには `AUTOSECURE_IPV6_ENABLE=1` が必要です。
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt)、[Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt)、[IPsum レベル 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt)：受信のみが対象です。IPsum では 5 つ以上の情報源に掲載されたアドレスが対象になります。

**任意で追加** — 利用するものをカンマ区切りで `AUTOSECURE_OPTIONAL_FEEDS` に指定します。

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt)。ローカルの TCP ポート 22 のみが対象です。
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt)。ローカルの TCP ポート 80 と 443 のみが対象です。接続元として CDN のアドレスではなくクライアントの IP アドレスが見える環境で使用してください。
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt)。レポート専用です。ログに件数が表示され、プレビューにはアドレスがコメントとして表示されます。この情報源からファイアウォールルールは生成されません。
- `dshield` — [DShield](https://feeds.dshield.org/block.txt)。受信時に、個々のホストではなく送信元ネットワークを対象とします。非商用利用に関する条件を事前に確認してください。
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt)。受信のみが対象です。有料サービスに関する制限を事前に確認してください。

`ssh` と `web` には nftables が必要です。他のバックエンドでは、全ポートをブロックするのではなく、この設定を拒否します。同じアドレスが既定のフィードにも別途掲載されている場合、そのフィードのルールは引き続き適用されます。GreenSnow は断続的に利用できなくなるため、対象から外しました。

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

他の情報源を探すには、[threatfeeds.io](https://threatfeeds.io/) をご覧ください。

</details>

## プレビューと更新

Bash、awk、Spamhaus の JSON を処理する jq、最新の curl または wget、選択したファイアウォールの CLI を用意してください。firewalld と UFW では、重複するネットワークを統合するために Python 3 の標準ライブラリも使用します。信頼できる HTTPS フィードのみを使用してください。データを再配布する前に、各提供元の利用規約をお読みください。

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

プレビューでは、既存のファイアウォールオブジェクトの調査、キャッシュの変更、ファイアウォールコマンドの実行は行いません。初期設定と更新の流れを示すもので、実行可能なスクリプトではありません。`-o` を省略すると、アクセスが制限された一時レポートのパスが表示されます。

<a id="configuration"></a>

## 設定

複数のファイアウォール管理ツールがあるマシンでは、使用するバックエンドを固定してください。`auto` では、Darwin/OpenBSD では pf、FreeBSD では利用可能なら ipfw、Linux では nft を優先します。`AUTOSECURE_EGF=1` にすると、Spamhaus DROP に限り宛先のフィルタリングが有効になります。IPv6 は明示的に有効にした場合のみ使用します。IPv6 の管理を無効にする前に、古い ip6tables フックを明示的に取り除いてください。

<details>
<summary>環境変数</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw`（既定値：`auto`）
- `AUTOSECURE_RULE_POSITION=append|top`（既定値：`append`）
- `AUTOSECURE_XTABLES_WAIT=<seconds>`（既定値：`5`）
- `AUTOSECURE_IPV6_ENABLE=0|1`（既定値：`0`）
- `AUTOSECURE_IPSET_ENABLE=0|1`（既定値：`0`）
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense`（任意の組み合わせで指定可能。既定では指定なし）
- `AUTOSECURE_CACHE_HOURS=1..168`（既定値：`48`）
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>`（受信のみ）
- `AUTOSECURE_EGF=0|1`（既定値：`1`）
- `AUTOSECURE_CSF_DENY_FILE=<path>`（既定値：`/etc/csf/csf.deny`）
- `AUTOSECURE_IPFW_TABLE=<name>`（既定値：`autosecure`）
- `AUTOSECURE_IPFW_RULE_NUM=<number>`（既定値：`100`）

</details>

<details>
<summary>ファイアウォールバックエンドの選択</summary>

自動選択を使わずにバックエンドを指定するには、次のように `AUTOSECURE_FIREWALL_BACKEND` を設定します。

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### cron による定期更新

手動での実行に成功したら、`sudo crontab -e` を実行し、インストール方法に合う設定例を選んでください。以下はいずれも毎日午前 3 時に実行する例です。移行時に独自のテーブル名を指定した場合は、引き続き同じ名前を使ってください。

<details>
<summary>Linux（APT、RPM などのパッケージでインストールした場合）</summary>

`nft` を動作確認済みのバックエンドに置き換えてください。

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS（Homebrew でインストールした場合）</summary>

Intel 搭載 Mac では `/opt/homebrew` を `/usr/local` に置き換えてください。事前に pf のアンカーを設定しておいてください。

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /opt/homebrew/bin/autosecure -q
```

</details>

<details>
<summary>スクリプトのみをインストールした場合（全 OS 共通）</summary>

スクリプトの絶対パスを指定し、cron の PATH が通っている場所に Bash があることを確認してください。

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## 管理範囲と移行

以下の名前は Autosecure 専用に確保してください。手動でブロックしたアドレスや他のツールの判定結果をフィード用のセットに登録しないでください。ファイアウォールの変更を適用する前に、管理用のアクセス経路を確認し、復旧用のコンソールを用意してください。

### すでに nftables を使用している場合

1. 移行中は旧 Autosecure の cron ジョブだけを停止してください。`sudo nft -a list table inet autosecure` の出力を確認します。`bad_ipv4` または `bad_ipv6` が存在する場合、スクリプトは管理元を推測せずに停止します。
2. 古いルールを残したまま移行先を準備するには、別の未使用の名前を指定します。例：`sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`。`sudo nft list table inet autosecure_feeds` でフックとテーブルの内容を確認し、もう一度更新を実行してください。
3. cron でも同じ `NFT_TABLE` の設定を使ってください。ファイアウォール管理ツールを使い、旧版のものと確認できたルールとセットだけを取り除きます。古いルールは取り除くまで有効です。共有テーブルを削除したり、ルールセットを一括消去したりしないでください。

## トラブルシューティング

<details>
<summary>ダウンロード、キャッシュ、cron ジョブの重複実行</summary>

ルールの適用に成功すると、Autosecure はダウンロードして検証に合格したデータをフィードごとに `/var/lib/autosecure/feeds/` に保存します。あるフィードの取得に失敗した場合、他のフィードの取得に成功していても、そのフィードの直近の正常なコピーを再検証し、ダウンロード時点から最長 48 時間使用します。期限切れのフィードや無効にしたフィードはスキップします。利用可能な汎用ブロックリストが 1 つも残っていなければ、ファイアウォールは変更しません。`/var/lib/autosecure/blocked_ips.txt` はスナップショットであり、適用時の代替データとしては使いません。管理元の記録を含む状態ディレクトリは保持してください。ファイアウォールに書き込む処理は同時に実行せず、順番に実行してください。処理が中断して空の `refresh.lock` ディレクトリが残った場合は、実行中のジョブがないことを確認してから削除してください。

</details>

<details>
<summary>nftables（Linux）</summary>

名前付きセットへのコメントと、区間の自動マージに対応している必要があります。`inet autosecure` では、`as_input`、`as_forward`、`as_output` の各フックが `as_src4`、`as_src6`、`as_dst4`、`as_dst6` を参照します。オプションのサービス用セット `as_ssh4`、`as_ssh6`、`as_web4`、`as_web6` は `as_input` にのみ紐づきます。サービスを無効にすると、対応するセットは空になります。初回はオブジェクトを排他的に作成します。更新時には管理元を示すコメントとフックを確認し、1 回の `nft -f` トランザクションでセットの要素だけを置き換えます。テーブルやチェーンを一括消去することはありません。休止状態のテーブルは受け付けません。宛先セットが空の場合、送信フィルタリングは無効になります。バッチ処理が拒否された場合、カーネルは処理前の状態を維持します。

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables（IPv4）と ip6tables（IPv6）</summary>

`Autosecure`、`AutosecureAct`、`AutosecureOut` と、これらへの無条件ジャンプは Autosecure 専用に確保してください。ipset を使用する場合は、`AutosecureInV4`、`AutosecureInV6`、`AutosecureOutV4`、`AutosecureOutV6` も専用に確保します。`iptables-restore --noflush` を使い、ipset は更新用に準備したセットと入れ替えます。IPv4 と IPv6 の変更は別々に確定します。既存のジャンプの位置は変わりません。パケットを許可して処理を終了するルールがある場合は、そのルールとジャンプの順序を確認してください。

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld（Linux）</summary>

public ゾーンに生成される `as…` セットと、HOST から public への送信ポリシーは Autosecure 専用に確保してください。初回の永続設定は管理者が有効にする必要があります。スクリプトはファイアウォール全体を再読み込みせず、ゼロ以外の終了コードで終了します。未反映の変更を確認し、安全に再読み込みできるタイミングで実施してから、スクリプトを再実行してください。以降は実行時設定と永続設定のエントリを同期します。想定外のエントリがある場合や同期が中断された場合は、手動で確認してください。

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW（Linux）</summary>

番号付きのステータス表示、ルールの先頭への挿入、コメントに対応した UFW が有効になっている必要があります。手動で許可したものも含め、すでに登録されているアドレスが優先されます。期限切れによる削除の対象は、この環境の Autosecure 固有のタグが付いていて、ルールの内容も完全に一致するものに限られます。UFW と firewalld はどちらも更新の原子性を保証しません。タグのない古いルールは管理対象に取り込まれないため、別途監査してください。大規模なフィードには nft または ipset を推奨します。

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf（macOS、OpenBSD、FreeBSD）</summary>

まず PF を有効にし、使用中のルールセットに専用の `anchor "autosecure"` を設定してください。スクリプトはこのアンカーだけを読み込み、`autosecure_bad_hosts` と `autosecure_bad_dst` を別々に更新します。全体設定の編集や再読み込みは一切行いません。`pfctl -a autosecure -s rules` で確認できます。

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF（Linux）</summary>

既存の拒否リストファイルで `# BEGIN AUTOSECURE` と `# END AUTOSECURE` に囲まれた範囲は Autosecure 専用に確保してください。CSF は `csf -r` で設定を再読み込みします。通常の CSF エントリは送受信の両方をブロックすることがあるため、DROP のみを適用します。**`AUTOSECURE_EGF=0` に設定すると、Autosecure が管理する CSF の範囲が空になります。** 受信のみをフィルタリングする場合は別のバックエンドを使用してください。

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw（FreeBSD）</summary>

設定で指定したテーブル、対応する `_out` テーブル、ルール番号は Autosecure 専用に確保してください。受信用テーブルを参照する旧版の送信ルールがある場合は、旧版のものと確認したうえでアップグレード前に取り除いてください。テーブルの入れ替えは個別に行います。指定したルール番号が不明なルールに使われていると、セットアップは停止します。スクリプトがルール番号を指定してルールを削除することはありません。送信フィルタリングを無効にする前に、古い送信ルールを明示的に取り除いてください。

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## オプション：CrowdSec との併用

Autosecure は公開 IP フィードを定期的に更新します。[CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/) を併用すると、更新と更新の間にも、ローカルログと有効期限付きの判定をもとに対処できます。**どちらの製品も、相手のリストへの書き込み権限を必要としません。** Autosecure は CrowdSec のインストール、問い合わせ、設定を行わず、API キーも必要としません。

<details>
<summary>同じマシンで両方を実行する場合</summary>

1. フィード更新ジョブでは `AUTOSECURE_FIREWALL_BACKEND=nft` に固定してください。`inet autosecure` のフィード用セットは Autosecure 専用にしてください。
2. すでに CrowdSec のファイアウォール bouncer を実行している場合は、専用のテーブル（通常は `ip crowdsec` と `ip6 crowdsec6`）を使う管理モードのままにします。[セット専用モード](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables)を使う場合は、CrowdSec の手順に従ってタイムアウト付きのセットとフックを別途用意してください。Autosecure のフィード用セットやサービス用セットを bouncer の操作対象に指定しないでください。
3. 通常の更新の前後で `sudo cscli decisions list`、`sudo nft list tables`、`sudo nft list table inet autosecure` の出力を確認します。bouncer のテーブルとタイムアウトは Autosecure から独立している必要があります。双方がブロックしているアドレスは、**両方**が解除するまでブロックされ続けます。有効期限付きの判定をフィードのキャッシュに追記しないでください。

たとえば、ウェブサーバーのログを監視するシナリオなら、前日のリストに現れなかった活動に対しても一時的なブロック判定を出せます。CDN の背後で運用する場合は、オリジンサーバーで共有プロキシの IP アドレスをブロックするのではなく、確認済みのクライアントに対する判定を、対応するリバースプロキシで適用してください。IP フィードだけでは、AI フレームワークを特定することも、正規アカウントの悪用を防ぐこともできません。

</details>

## ライセンスと沿革

<details>
<summary>MIT ライセンス、旧リリース、これまでの貢献者</summary>

この版で新たに採用したランタイムと、プロジェクトが権利を保有する成果物には、[MIT ライセンス](../../LICENSE.md)を適用します。[以前の GPLv3 版のソースコード](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16)を含め、旧リリースには引き続きそれぞれの元のライセンスが適用されます。このプロジェクトは [David Cowgill 氏の spamhaus スクリプト](https://github.com/cowgill/spamhaus)から発展しました。これまでの貢献者には David Cowgill、Volkan、Anasxrt、0xh3xa がいます。今回のリリースは従来の実装を置き換えるものであり、これらの貢献者の成果物に対して新たな権利を付与するものではありません。外部のフィードデータやツール、出典を明記している Contributor Covenant には、引き続きそれぞれの利用条件が適用されます。

</details>

## 開発への参加

[CONTRIBUTING.md](../../CONTRIBUTING.md) をご覧ください。`make test` はモックを使用します。`make validate` はこれに加えて ShellCheck を実行し、ネットワーク経由でフィードを検証します。CI では、カーネルテストは使い捨てのネットワーク名前空間内でのみ実行します。

---

<a href="https://github.com/vincentkoc">Vincent Koc</a> が 💙 を込めて制作 · <a href="../../LICENSE.md">MIT</a>
