<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>공개 위협 피드를 사용해 악성 IP를 자동 차단</strong><br>
  Linux · macOS · BSD
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="최신 릴리스"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="라이선스: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="Linux, macOS 및 BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="기본 피드 5개"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="방화벽 백엔드 7종"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="GitHub에서 Vincent Koc 후원하기"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · **한국어** · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Autosecure 데모"/>
</p>

## 왜 Autosecure인가요?

위협 피드와 차단 목록은 유용하지만 수동으로 방화벽 규칙으로 옮기는 일은 반복적이고 깨지기 쉽습니다. Autosecure는 다운로드, 파싱, 검증, 규칙 갱신을 하나의 스크립트로 처리하며 `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf`(macOS, OpenBSD, FreeBSD), `ipfw`(FreeBSD)를 지원합니다.

Spamhaus DROP, Blocklist.de, IPsum 등 널리 쓰이는 5개의 IP 차단 목록을 기본 포함하며 `AUTOSECURE_EXTRA_FEEDS`로 직접 운영하는 HTTPS 목록도 추가할 수 있습니다.

한 번 설정해 두고 매일 cron으로 돌릴 수 있는 가벼운 도구를 목표로 만들었습니다. Autosecure는 자체 차단 목록만 관리하므로 기존 방화벽 규칙을 건드리지 않도록 설계되었습니다.

**업그레이드 중인가요?** 첫 적용 전에 [소유권 및 마이그레이션](#ownership-and-migration)을 먼저 읽어 주세요.

<a id="install-autosecure-package"></a>

## Autosecure 패키지 설치

[서명된 Cloudsmith 패키지 및 검증 안내](../cloudsmith.md) · [GitHub 릴리스 다운로드](https://github.com/vincentkoc/autosecure/releases/latest). GitHub에 새 버전이 올라왔다고 모든 패키지 저장소에 즉시 반영되는 것은 아니므로 버전을 먼저 확인하세요.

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
<summary>Alpine Linux, Nix 및 FreeBSD (안정판 다운로드)</summary>

[릴리스 페이지](https://github.com/vincentkoc/autosecure/releases)에서 다운로드할 수 있습니다. 패키지를 설치해도 자동 실행이나 규칙 적용은 일어나지 않습니다.

**설치 전 검증:** GitHub 다운로드 또는 [서명된 Cloudsmith 안내](../cloudsmith.md)를 사용하세요. 수동 릴리스는 Actions/Sigstore 인증서가 없으므로 [체크섬 커밋](https://github.com/vincentkoc/autosecure/commit/ce077fd2acaae2659c520306ab451d6346e69136)의 **Verified** 서명과 부모 커밋을 확인한 뒤 `sha256sums.txt`를 바이트 단위로 비교하고 `sha256sum -c --ignore-missing sha256sums.txt`(FreeBSD는 `sha256 -q`)로 검증하세요.

**GitHub Actions 서명 릴리스:**

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

**Alpine:** [서명된 Alpine 패키지 설치](../cloudsmith.md#alpine-linux-310). APK와 인덱스 모두 서명되어 버전별 Cloudsmith 저장소에서 제공됩니다.

**Linux용 Nix:** [서명된 x86_64 캐시 사용](../cloudsmith.md#nix-on-linux) 또는 `autosecure.nix`로 로컬 빌드:

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** [포트 및 소스 아카이브 검증](../cloudsmith.md#freebsd-and-other-source-downloads). 최신 Ports 트리에서 빌드하세요:

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

</details>

<details>
<summary>스크립트만 설치</summary>

```bash
curl -fsSL -o autosecure.sh https://raw.githubusercontent.com/vincentkoc/autosecure/master/autosecure.sh
chmod +x autosecure.sh
./autosecure.sh --dry-run
```

</details>

<a id="what-you-get"></a>

## 제공 기능

- 기본 피드 5개, 선택 피드 5개 및 사용자 지정 HTTPS 목록
- IPv4 및 선택적 IPv6 필터링, 대규모 목록용 `ipset` 지원
- 적용 전 변경 사항을 확인하는 드라이런(dry run)
- cron 친화적 조용한 모드 및 피드별 만료 캐시

<details>
<summary>현재 피드 목록</summary>

**기본 활성화**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) 및 [DROPv6](https://www.spamhaus.org/drop/drop_v6.json): 인바운드 및 아웃바운드 (`AUTOSECURE_IPV6_ENABLE=1` 필요).
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt), [IPsum level 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt): 인바운드 전용.

**선택 (`AUTOSECURE_OPTIONAL_FEEDS`에 쉼표로 구분)**

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt), 로컬 TCP 22 전용.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt), 로컬 TCP 80/443 전용.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt), 리포트 전용(규칙 미적용).
- `dshield` — [DShield](https://feeds.dshield.org/block.txt), 인바운드 네트워크(비상업적 약관 확인 필요).
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt), 인바운드 전용(유료 서비스 제한 확인 필요).

`ssh`와 `web`은 nftables가 필요합니다. GreenSnow는 간헐적 장애로 제외되었습니다.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

추가 목록은 [threatfeeds.io](https://threatfeeds.io/)를 참고하세요.

</details>

## 예외 처리 및 피드 안전장치

`/etc/autosecure/exceptions`(선택) 또는 `AUTOSECURE_EXCEPTIONS_FILE`에 한 줄당 하나의 IP/CIDR을 적으세요.

```text
192.0.2.7              # admin IP
2001:db8:12::/48       # VPN
```

다음 갱신 시 더 큰 블록 내부에 있더라도 해당 주소를 제외합니다. 또한 Autosecure는 내장된 예약/루프백/링크로컬/메타데이터/멀티캐스트/사설 대역(`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`)을 항상 제외합니다. 허용 규칙을 추가하지는 않습니다.

<details>
<summary>피드가 거부되는 기준</summary>

중복 병합 후 IPv4 `/10` 또는 IPv6 `/20`보다 넓은 대역이거나 전체 범위가 각각 `/6` 또는 `/16`을 초과하면 거부됩니다. 유효 캐시 대비 IPv4는 주소 수 8배 초과 변동(하한 256), IPv6는 병합 프리픽스 수 8배 초과 변동(하한 32) 시 거부됩니다. 피드당 다운로드 상한은 25 MiB입니다.

</details>

## 미리 보기 및 갱신

Bash, awk, jq, curl 또는 wget, 대상 방화벽 CLI, Python 3(표준 라이브러리만 사용)이 필요합니다.

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# 미리 보기와 마이그레이션 요건을 확인한 뒤 root로 적용:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

## 왜 이 IP가 차단되었나요?

읽기 전용 에이전트 워크플로는 [Autosecure Skill](../../skills/autosecure/SKILL.md)을 참조하세요. 아래 명령은 v3.1.0 이상이 필요합니다.

```sh
sudo autosecure why 192.0.2.7
sudo autosecure status --json
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run --diff -o ./next.txt
```

<details>
<summary>실시간 검증 및 롤백</summary>

- nftables에서 `status --json`은 관리 세트와 훅, 소유권 주석을 비교해 `matches`, `drift`, `unverified`를 반환합니다(기타 백엔드는 `unchecked`).
- `sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure rollback`은 피드를 다시 받지 않고 직전 정상 정책으로 원자 복원합니다.
- 롤백은 nftables만 지원하며 `/var/lib/autosecure/history.json`에 최근 2세대를 보관합니다.

</details>

<a id="configuration"></a>

## 설정

<details>
<summary>환경 변수</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (기본값: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (기본값: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (기본값: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (기본값: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (기본값: `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (기본값: 없음)
- `AUTOSECURE_CACHE_HOURS=1..168` (기본값: `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (인바운드 전용) — [목록 게시 및 검증](../publishing-feeds.md)
- `AUTOSECURE_EGF=0|1` (기본값: `1`)
- `AUTOSECURE_FIREWALLD_ZONE=<zone>` (기본값: `public`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (기본값: `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (기본값: `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (기본값: `100`)

</details>

<details>
<summary>방화벽 백엔드 선택</summary>

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### 관리형 서버 통합

서버당 갱신 스케줄은 **하나만** 사용하세요.

- [NixOS + nftables](../../integrations/nixos/README.md): `services.autosecure`를 가져와 부팅 및 일일 갱신을 선택 활성화합니다.
- [Debian / Ubuntu용 Ansible 역할](../../integrations/ansible/README.md): 기존 방화벽에 대해 미리 보기 후 systemd 타이머를 활성화합니다(DevSec 예시 포함).

### cron으로 정기 업데이트

<details>
<summary>Linux (APT/RPM/패키지)</summary>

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
<summary>스크립트만 설치 (모든 OS)</summary>

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## 소유권 및 마이그레이션

아래 객체 이름을 예약하고 수동 차단이나 서드파티 결정과 섞지 마세요.

### 기존 nftables 환경 마이그레이션

1. 이전 cron 작업만 중지하고 `sudo nft -a list table inet autosecure`를 확인하세요. `bad_ipv4`/`bad_ipv6`가 있으면 스크립트가 중단됩니다.
2. 별도 테이블로 단계적 전환하려면 `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`를 사용하세요.
3. cron에도 동일한 `NFT_TABLE`을 유지하고 확인된 기존 규칙만 정리하세요.

## 문제 해결

<details>
<summary>다운로드, 캐시 및 중복 cron 작업</summary>

피드별 캐시는 `/var/lib/autosecure/feeds/`에 저장되며 만료된 사용자 지정 피드 캐시는 자동 정리됩니다. `AUTOSECURE_IPV6_ENABLE=0`일 때 `drop_v6.json`은 건너뜁니다. Linux에서는 `flock`(`refresh.lockfile`)을 사용하고, `flock`이 없는 시스템은 `refresh.lock`(`refresh.lock/pid`)을 사용합니다.

</details>

<details>
<summary>nftables (Linux)</summary>

단일 `nft -f` 트랜잭션으로 세트 요소만 교체하며 테이블이나 체인을 비우지 않습니다.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables (IPv4) 및 ip6tables (IPv6)</summary>

`iptables-restore --noflush` 및 ipset 스왑을 사용합니다.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld (Linux)</summary>

설정된 존(`AUTOSECURE_FIREWALLD_ZONE`, 기본 `public`)의 `as…` 세트와 HOST→존 아웃바운드 정책을 예약하세요. 활성 인터페이스가 `external`, `dmz`, `FedoraServer` 등에 속하면 `AUTOSECURE_FIREWALLD_ZONE`을 맞춰 주세요.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW (Linux)</summary>

`ufw prepend`는 차단 규칙을 맨 앞에 삽입하며 **정확히 일치하는** 주소만 건너뜁니다. 수동 허용 IP를 포함하는 CIDR이 피드에 있으면 허용 규칙 위에 차단 규칙이 추가되므로, 신뢰하는 관리자 IP와 네트워크는 반드시 `/etc/autosecure/exceptions`에 넣으세요. 대규모 목록에는 nft나 ipset을 권장합니다.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf (macOS, OpenBSD, FreeBSD)</summary>

PF를 활성화하고 전용 `anchor "autosecure"`를 먼저 구성하세요.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF (Linux)</summary>

`# BEGIN AUTOSECURE` / `# END AUTOSECURE` 블록을 예약하세요. `AUTOSECURE_EGF=0`은 관리 블록을 비웁니다.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw (FreeBSD)</summary>

설정한 테이블, `_out` 테이블, 규칙 번호를 예약하세요.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## 선택 사항: CrowdSec과 함께 실행

Autosecure는 정기 피드 갱신을, [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/)은 로컬 로그 기반 단기 차단을 담당합니다. **서로의 목록에 쓸 필요가 없습니다.**

<details>
<summary>같은 머신에서 함께 운영하기</summary>

1. `AUTOSECURE_FIREWALL_BACKEND=nft`를 고정하고 `inet autosecure`를 Autosecure 전용으로 유지하세요.
2. CrowdSec 바운서는 별도 테이블(`ip crowdsec` / `ip6 crowdsec6`)을 사용하세요.
3. `sudo cscli decisions list`, `sudo nft list tables`, `sudo nft list table inet autosecure`로 독립성을 확인하세요.

</details>

## 라이선스 및 연혁

<details>
<summary>MIT, 이전 릴리스 및 기여자</summary>

이번 버전의 교체 런타임과 프로젝트 소유 자료에는 [MIT 라이선스](../../LICENSE.md)가 적용됩니다. [기존 GPLv3 소스 코드](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16)를 비롯한 이전 릴리스에는 원래 라이선스가 그대로 적용됩니다. 이 프로젝트는 [David Cowgill의 spamhaus 스크립트](https://github.com/cowgill/spamhaus)에서 출발했으며 David Cowgill, Volkan, Anasxrt, 0xh3xa 등이 기여했습니다. 이번 릴리스는 과거 구현을 대체한 것이며 기존 기여물에 새로운 권리를 부여하지 않습니다.

</details>

## 기여하기

[CONTRIBUTING.md](../../CONTRIBUTING.md)를 참고하세요. `make test`는 모의 테스트를, `make validate`는 ShellCheck와 피드 URL 검증을 실행합니다. [실제 방화벽 테스트](../manual-tests.md)는 수동 전용입니다.

---

Made with 💙 by <a href="https://github.com/vincentkoc">Vincent Koc</a> · <a href="../../LICENSE.md">MIT</a>
