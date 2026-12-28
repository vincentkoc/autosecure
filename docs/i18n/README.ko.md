<h1 align="center">🔑 Autosecure</h1>

<p align="center">
  <strong>Linux, macOS, BSD에서 공개 위협 정보 피드와 차단 목록을 바탕으로 IP 주소를 자동으로 차단합니다.</strong>
</p>

<p align="center">
  <a href="https://github.com/vincentkoc/autosecure/releases/latest"><img src="https://img.shields.io/github/v/release/vincentkoc/autosecure?color=2563eb" alt="최신 릴리스"></a>
  <a href="../../LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-15803d" alt="라이선스: MIT"></a>
  <a href="#install-autosecure-package"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20BSD-475569" alt="지원 플랫폼: Linux, macOS, BSD"></a>
  <a href="#what-you-get"><img src="https://img.shields.io/badge/default%20feeds-5-0f766e" alt="기본 피드 5개"></a>
  <a href="#configuration"><img src="https://img.shields.io/badge/firewalls-7-7c3aed" alt="방화벽 백엔드 7개"></a>
  <a href="https://github.com/sponsors/vincentkoc"><img src="https://img.shields.io/badge/Sponsor-vincentkoc-bd4574" alt="GitHub에서 Vincent Koc 후원하기"></a>
</p>

<div align="center">

[English](https://github.com/vincentkoc/autosecure/blob/master/README.md) · [简体中文](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ja.md) · **한국어** · [Español](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/autosecure/blob/master/docs/i18n/README.ru.md)

</div>

<p align="center">
  <img src="../../screenshot.png" alt="Autosecure 실행 예시"/>
</p>

## 왜 Autosecure를 사용할까요?

위협 정보 피드와 차단 목록은 유용하지만, 매번 직접 방화벽 규칙으로 옮기다 보면 실수하기 쉽습니다. Autosecure는 스크립트 하나로 다운로드부터 파싱, 유효성 검사, 규칙 갱신까지 처리합니다. 지원하는 방화벽은 `iptables`, `firewalld`, `ufw`, `nft`, `csf`, `pf`(macOS, OpenBSD, FreeBSD), `ipfw`(FreeBSD)입니다.

전 세계적으로 널리 쓰이는 IP 차단 목록 중 Spamhaus DROP, Blocklist.de, IPsum 등을 골라 피드 5개를 기본으로 넣었습니다. `AUTOSECURE_EXTRA_FEEDS`로 직접 관리하는 HTTPS 목록도 추가할 수 있습니다.

한 번 설정해 두면 cron으로 매일 실행할 수 있는 가벼운 도구가 필요했습니다. 그래서 Autosecure는 기존 방화벽 규칙을 건드리지 않고 자체 차단 목록만 관리하도록 설계했습니다. 규칙을 미리 살펴보고 첫 실행 결과를 확인한 뒤에는 cron에 맡겨 두세요.

**업그레이드하시나요?** 처음 규칙을 적용하기 전에 [소유권 및 마이그레이션](#ownership-and-migration)을 읽어 보세요. 스크립트는 기존 테이블을 지우고 관리 권한을 넘겨받지 않습니다. 이전 릴리스나 배포판 패키지에서는 여전히 구버전 런타임을 사용할 수 있습니다.

<a id="install-autosecure-package"></a>

## Autosecure 패키지 설치

<details>
<summary>Homebrew(macOS)</summary>

```bash
brew tap vincentkoc/tap
brew install autosecure
```

</details>

<details>
<summary>APT(Debian/Ubuntu)</summary>

```bash
curl -1sLf 'https://dl.cloudsmith.io/public/vincentkoc/autosecure/setup.deb.sh' | sudo -E bash
sudo apt-get update
sudo apt-get install autosecure
```

</details>

<details>
<summary>RPM(RHEL/Fedora)</summary>

```bash
curl -1sLf 'https://dl.cloudsmith.io/public/vincentkoc/autosecure/setup.rpm.sh' | sudo -E bash
sudo dnf install autosecure
```

</details>

<details>
<summary>Alpine Linux, Nix, FreeBSD(안정 릴리스 다운로드)</summary>

[릴리스 페이지](https://github.com/vincentkoc/autosecure/releases)에서 아래 파일을 찾으세요. 이전 릴리스에는 이 파일들이 없습니다. 패키지를 설치하는 것만으로는 작업이 예약되거나 규칙이 적용되지 않습니다.

**설치 전에 검증하세요.** [v3.0.0](https://github.com/vincentkoc/autosecure/releases/tag/v3.0.0) 패키지는 GitHub에서 직접 다운로드하세요. 이 버전은 수동으로 릴리스했기 때문에 Actions/Sigstore 인증서가 없습니다. 릴리스 노트에 링크된 체크섬 커밋을 열어 GitHub에 서명이 **Verified**로 표시되는지, 부모 커밋이 릴리스 태그가 가리키는 커밋인지 확인하세요. `sha256sums.txt`와 체크섬 커밋의 매니페스트가 바이트 단위로 일치하는지 비교하세요. Linux에서는 `sha256sum -c --ignore-missing sha256sums.txt`를 실행한 뒤 필요한 파일이 **하나도 빠짐없이** 목록에 있고 모두 검증을 통과했는지 확인하세요. FreeBSD에서는 `sha256 -q filename`의 결과를 매니페스트와 비교하세요.

**GitHub Actions로 서명한 릴리스의 경우:** 빈 디렉터리에 필요한 파일과 함께 `sha256sums.txt`, `sha256sums.txt.sig`, `sha256sums.txt.pem`을 다운로드하세요. 태그를 기준으로 빌드한 경우 `TAG`를 릴리스 태그로 설정하고 다음 명령을 실행하세요.

```bash
cosign verify-blob sha256sums.txt \
  --signature sha256sums.txt.sig --certificate sha256sums.txt.pem \
  --certificate-identity "https://github.com/vincentkoc/autosecure/.github/workflows/release.yml@refs/tags/${TAG}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

서명이 유효한 경우에만 계속 진행하세요. 각 패키지나 빌드 레시피에 `sha256sum`(FreeBSD에서는 `sha256 -q`)을 실행하고 해시와 파일 이름을 서명된 매니페스트와 대조하세요. 수동 빌드의 경우 태그 빌드라고 가정하지 말고 실제 워크플로 참조(ref)를 확인하세요.

**Alpine:** `noarch` APK는 Bash, curl, jq, nftables를 사용합니다. Alpine 저장소에서 제공하는 패키지가 아니라 로컬 패키지입니다. 위의 서명된 체크섬을 검증한 뒤 root 권한으로 해당 파일만 설치하세요. Alpine 저장소 서명이 없으므로 이 명령에만 `--allow-untrusted`를 사용합니다.

```sh
apk add --allow-untrusted "./autosecure-${TAG#v}-r0.apk"
```

**Linux에서 Nix 사용:** `autosecure.nix`를 다운로드하세요. 이 레시피는 SHA-256으로 지정한 릴리스 아카이브를 정확히 가져오며 nftables에 필요한 도구도 포함합니다. `<nixpkgs>`를 설정한 뒤 다음 명령을 실행하세요.

```bash
nix-build -E 'with import <nixpkgs> {}; callPackage ./autosecure.nix {}'
./result/bin/autosecure --help
```

**FreeBSD:** `freebsd-port-${TAG}.tar.gz`를 다운로드하세요. 이 파일은 미리 빌드된 `pkg`가 아니라 로컬 포트입니다. Ports 트리를 최신 상태로 업데이트한 뒤 빈 디렉터리에 압축을 풀고 패키지를 빌드하세요.

```sh
tar -xzf "freebsd-port-${TAG}.tar.gz"
cd autosecure
make package
```

생성된 패키지를 `pkg add`로 설치하세요. 처음 실행하기 전에 `ipfw`를 선택하거나 `pf` 앵커를 설정하세요.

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

## 주요 기능

- 기본 피드 5개, 선택 피드 5개, 사용자 지정 HTTPS 목록 지원
- IPv4 필터링과 선택적 IPv6 필터링, 대규모 목록을 위한 `ipset` 지원
- 실제로 적용하기 전에 변경 사항을 미리 확인할 수 있는 모의 실행
- 출력을 최소화한 cron 실행과 피드별 만료 기한이 있는 캐시

<details>
<summary>현재 지원하는 피드 출처</summary>

**기본으로 활성화되는 피드**

- [Spamhaus DROP](https://www.spamhaus.org/drop/drop_v4.json) 및 [DROPv6](https://www.spamhaus.org/drop/drop_v6.json): 인바운드와 아웃바운드 모두에 적용합니다. IPv6를 필터링하려면 `AUTOSECURE_IPV6_ENABLE=1`로 설정해야 합니다.
- [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [Blocklist.de Strong](https://lists.blocklist.de/lists/strongips.txt), [IPsum 레벨 5](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt): 인바운드에만 적용합니다. IPsum은 5개 이상의 출처에 등재된 주소만 포함합니다.

**선택 피드** — 사용할 항목을 쉼표로 구분해 `AUTOSECURE_OPTIONAL_FEEDS`에 지정하세요.

- `ssh` — [Blocklist.de SSH](https://lists.blocklist.de/lists/ssh.txt): 로컬 TCP 포트 22에만 적용합니다.
- `web` — [Blocklist.de Apache](https://lists.blocklist.de/lists/apache.txt): 로컬 TCP 포트 80과 443에만 적용합니다. CDN 주소가 아니라 실제 클라이언트 IP가 보이는 환경에서 사용하세요.
- `cins` — [CINS Army](https://cinsscore.com/list/ci-badguys.txt): 보고용으로만 사용합니다. 로그에서 주소 수를, 미리보기에서 주석으로 표시된 주소를 확인할 수 있습니다. 이 피드로는 방화벽 규칙을 만들지 않습니다.
- `dshield` — [DShield](https://feeds.dshield.org/block.txt): 개별 호스트가 아닌 네트워크 단위로 인바운드에 적용합니다. 먼저 비상업적 이용 약관을 확인하세요.
- `binarydefense` — [Binary Defense](https://www.binarydefense.com/banlist.txt): 인바운드에만 적용합니다. 먼저 유료 서비스 관련 제한 사항을 확인하세요.

`ssh`와 `web`에는 nftables가 필요합니다. 다른 백엔드는 모든 포트를 차단하는 대신 이 설정을 거부합니다. 같은 주소가 기본 피드에도 별도로 등재되어 있다면 해당 피드의 규칙은 그대로 적용됩니다. GreenSnow는 간헐적으로 접속이 되지 않아 지원 목록에서 제외했습니다.

```sh
AUTOSECURE_FIREWALL_BACKEND=nft AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins autosecure --dry-run
```

다른 피드도 찾아보려면 [threatfeeds.io](https://threatfeeds.io/)를 참고하세요.

</details>

## 미리보기 및 갱신

Bash, awk, Spamhaus JSON 처리용 jq, 최신 버전의 curl 또는 wget, 선택한 방화벽의 CLI가 필요합니다. firewalld와 UFW는 겹치는 네트워크 대역을 합칠 때 Python 3 표준 라이브러리도 사용합니다. 신뢰할 수 있는 HTTPS 피드만 사용하세요. 데이터를 재배포하기 전에 각 제공업체의 이용 약관을 읽어 보세요.

```bash
AUTOSECURE_FIREWALL_BACKEND=nft autosecure --dry-run -o ./feed-preview
# Review the preview, check migration requirements, then apply as root:
sudo AUTOSECURE_FIREWALL_BACKEND=nft autosecure
```

미리보기에서는 기존 방화벽 객체를 조회하거나 캐시를 수정하거나 방화벽 명령을 실행하지 않습니다. 미리보기 결과는 초기 설정과 갱신 과정을 보여 주는 예시로, 실행 가능한 스크립트가 아닙니다. `-o`를 생략하면 접근이 제한된 임시 보고서 파일의 경로가 출력됩니다.

<a id="configuration"></a>

## 설정

방화벽 관리 도구가 여러 개 설치된 시스템에서는 사용할 백엔드를 명시적으로 지정하세요. `auto`는 Darwin과 OpenBSD에서는 pf를, FreeBSD에서는 사용 가능한 경우 ipfw를, Linux에서는 nft를 우선 선택합니다. `AUTOSECURE_EGF=1`은 Spamhaus DROP에만 목적지 필터링을 활성화합니다. IPv6는 별도로 활성화해야 합니다. IPv6 관리를 끄기 전에 기존 ip6tables 훅을 직접 제거하세요.

<details>
<summary>환경 변수</summary>

- `AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw` (기본값: `auto`)
- `AUTOSECURE_RULE_POSITION=append|top` (기본값: `append`)
- `AUTOSECURE_XTABLES_WAIT=<seconds>` (기본값: `5`)
- `AUTOSECURE_IPV6_ENABLE=0|1` (기본값: `0`)
- `AUTOSECURE_IPSET_ENABLE=0|1` (기본값: `0`)
- `AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense` (원하는 항목만 선택, 기본값: 없음)
- `AUTOSECURE_CACHE_HOURS=1..168` (기본값: `48`)
- `AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>` (인바운드 전용)
- `AUTOSECURE_EGF=0|1` (기본값: `1`)
- `AUTOSECURE_CSF_DENY_FILE=<path>` (기본값: `/etc/csf/csf.deny`)
- `AUTOSECURE_IPFW_TABLE=<name>` (기본값: `autosecure`)
- `AUTOSECURE_IPFW_RULE_NUM=<number>` (기본값: `100`)

</details>

<details>
<summary>방화벽 백엔드 선택</summary>

자동 선택 대신 `AUTOSECURE_FIREWALL_BACKEND`로 백엔드를 직접 지정할 수 있습니다. 예를 들면 다음과 같습니다.

```bash
AUTOSECURE_FIREWALL_BACKEND=pf autosecure -n
AUTOSECURE_FIREWALL_BACKEND=ufw autosecure -n
AUTOSECURE_FIREWALL_BACKEND=firewalld autosecure -n
```

</details>

### cron으로 정기 업데이트 예약

수동 실행이 성공하면 `sudo crontab -e`로 crontab을 열고 설치 방식에 맞는 예시를 선택하세요. 아래 예시는 모두 매일 새벽 3시에 실행됩니다. 마이그레이션 중에 테이블 이름을 별도로 지정했다면 그 이름을 그대로 사용하세요.

<details>
<summary>Linux(APT/RPM 등 패키지 설치)</summary>

`nft`를 직접 테스트한 백엔드로 바꾸세요.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=nft /usr/local/bin/autosecure -q
```

</details>

<details>
<summary>macOS(Homebrew로 설치)</summary>

Intel Mac에서는 `/opt/homebrew`를 `/usr/local`로 바꾸세요. 먼저 pf 앵커를 설정하세요.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * AUTOSECURE_FIREWALL_BACKEND=pf /opt/homebrew/bin/autosecure -q
```

</details>

<details>
<summary>스크립트만 설치한 경우(모든 운영 체제)</summary>

스크립트의 절대 경로를 사용하고 cron의 PATH에 Bash가 있는 디렉터리가 포함되어 있는지 확인하세요.

```cron
PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
0 3 * * * /usr/local/sbin/autosecure.sh -q
```

</details>

<a id="ownership-and-migration"></a>

## 소유권 및 마이그레이션

아래 이름은 Autosecure 전용으로 남겨 두세요. 피드 세트에 수동 차단 항목이나 다른 도구의 차단 결정을 저장하지 마세요. 방화벽 변경 사항을 적용하기 전에 관리자로 접속할 경로를 확인하고 복구용 콘솔을 준비하세요.

### 기존 nftables 환경에서 마이그레이션하기

1. 마이그레이션 중에는 기존 Autosecure cron 작업만 중지하세요. `sudo nft -a list table inet autosecure`의 출력을 확인하세요. `bad_ipv4` 또는 `bad_ipv6`가 있으면 스크립트는 소유자를 임의로 판단하지 않고 실행을 중단합니다.
2. 기존 규칙을 유지한 채 새 규칙을 준비하려면 아직 사용하지 않는 별도 이름을 지정하세요. 예: `sudo NFT_TABLE=autosecure_feeds AUTOSECURE_FIREWALL_BACKEND=nft autosecure`. `sudo nft list table inet autosecure_feeds`로 훅과 테이블 내용을 확인한 뒤 다시 갱신하세요.
3. cron에서도 같은 `NFT_TABLE` 설정을 유지하세요. 방화벽 관리 도구를 사용해 이전 버전의 것으로 확인된 규칙과 세트만 제거하세요. 기존 규칙은 제거하기 전까지 계속 적용됩니다. 공유 테이블을 삭제하거나 규칙 세트 전체를 비우지 마세요.

## 문제 해결

<details>
<summary>다운로드, 캐시 및 cron 작업 중복 실행</summary>

규칙 적용에 성공하면 Autosecure는 유효한 다운로드 파일을 `/var/lib/autosecure/feeds/`에 각각 저장합니다. 특정 피드의 다운로드가 실패하면 다른 피드의 성공 여부와 무관하게 해당 피드의 마지막 정상 사본을 다시 검증해 다운로드 시점부터 최대 48시간 동안 사용합니다. 만료되었거나 비활성화된 피드는 건너뜁니다. 사용 가능한 일반 차단 목록이 하나도 남지 않으면 방화벽을 변경하지 않습니다. `/var/lib/autosecure/blocked_ips.txt`는 스냅샷일 뿐, 규칙 적용 시 대체 자료로 사용하지 않습니다. 소유권 기록을 포함한 상태 디렉터리를 보존하세요. 방화벽을 변경하는 작업은 한 번에 하나씩 실행하세요. 실행이 중단된 경우에는 활성 작업이 없는지 확인한 뒤에만 이전 작업에서 남은 빈 `refresh.lock` 디렉터리를 제거하세요.

</details>

<details>
<summary>nftables(Linux)</summary>

이름이 지정된 세트에 주석을 달 수 있어야 하며 구간 자동 병합도 지원해야 합니다. `inet autosecure`에서 `as_input`, `as_forward`, `as_output` 훅은 `as_src4`, `as_src6`, `as_dst4`, `as_dst6`를 참조합니다. 선택적 서비스 세트인 `as_ssh4`, `as_ssh6`, `as_web4`, `as_web6`는 `as_input`에만 연결됩니다. 서비스를 비활성화하면 해당 세트를 비웁니다. 처음 생성할 때는 같은 이름의 객체가 이미 있으면 생성에 실패하도록 배타적 생성 방식을 사용합니다. 갱신할 때는 소유권 주석과 훅을 확인한 뒤 한 번의 `nft -f` 트랜잭션으로 세트의 원소만 교체합니다. 테이블이나 체인 전체를 비우지 않습니다. 휴면 상태의 테이블은 사용하지 않습니다. 목적지 세트가 비어 있으면 아웃바운드 필터링이 비활성화됩니다. 일괄 변경이 거부되면 커널은 이전 상태를 그대로 유지합니다.

```bash
sudo nft list table inet autosecure
```

</details>

<details>
<summary>iptables(IPv4) 및 ip6tables(IPv6)</summary>

`Autosecure`, `AutosecureAct`, `AutosecureOut` 체인과 이들 체인으로 연결되는 무조건 점프 규칙은 Autosecure 전용으로 남겨 두세요. ipset을 사용하는 경우 `AutosecureInV4`, `AutosecureInV6`, `AutosecureOutV4`, `AutosecureOutV6` 세트도 마찬가지입니다. `iptables-restore --noflush`를 사용하며, ipset은 임시 세트를 준비한 뒤 교체합니다. IPv4와 IPv6 변경 사항은 별도로 커밋합니다. 기존 점프 규칙의 위치는 유지됩니다. 패킷을 허용하고 처리를 종료하는 규칙과 점프 규칙의 순서를 확인하세요.

```bash
sudo iptables -S Autosecure
sudo ip6tables -S Autosecure
```

</details>

<details>
<summary>firewalld(Linux)</summary>

public 영역에 생성되는 `as…` 세트와 HOST에서 public으로 나가는 트래픽에 대한 정책은 Autosecure 전용으로 남겨 두세요. 영구 설정을 처음 만들면 관리자가 직접 활성화해야 합니다. 스크립트는 방화벽 전체를 다시 불러오는 대신 0이 아닌 종료 코드를 반환합니다. 대기 중인 변경 사항을 검토하고 계획에 따라 안전하게 설정을 다시 불러온 뒤 스크립트를 재실행하세요. 그러면 실행 중인 설정과 영구 설정의 항목이 일치하도록 조정합니다. 예상치 못한 항목이 있거나 동기화가 중단된 경우 직접 확인하세요.

```bash
sudo firewall-cmd --get-ipsets
sudo firewall-cmd --zone=public --list-rich-rules
```

</details>

<details>
<summary>UFW(Linux)</summary>

UFW가 활성화되어 있어야 하며 규칙 번호가 표시되는 상태 조회, 규칙 맨 앞에 삽입, 주석 추가를 지원해야 합니다. 수동으로 허용한 주소를 비롯해 기존에 등록된 주소의 규칙이 우선합니다. 이 설치본의 고유 태그가 있고 규칙이 정확히 일치하는 경우에만 만료 처리합니다. UFW와 firewalld 모두 업데이트의 원자성을 보장하지 않습니다. 태그가 없는 이전 규칙은 관리 대상으로 가져오지 않으므로 별도로 점검하세요. 대규모 피드에는 nft나 ipset을 권장합니다.

```bash
sudo ufw status numbered
```

</details>

<details>
<summary>pf(macOS, OpenBSD, FreeBSD)</summary>

먼저 PF를 활성화하고 현재 적용 중인 규칙 세트에 전용 `anchor "autosecure"`를 설정하세요. 스크립트는 이 앵커만 불러오며 `autosecure_bad_hosts`와 `autosecure_bad_dst`를 각각 갱신합니다. 전역 설정은 수정하거나 다시 불러오지 않습니다. `pfctl -a autosecure -s rules`로 확인하세요.

```bash
sudo pfctl -a autosecure -s rules
sudo pfctl -a autosecure -t autosecure_bad_hosts -T show
```

</details>

<details>
<summary>CSF(Linux)</summary>

기존 차단 파일에서 `# BEGIN AUTOSECURE`와 `# END AUTOSECURE` 사이의 구간은 Autosecure 전용으로 남겨 두세요. CSF는 `csf -r`로 설정을 다시 불러옵니다. 일반 CSF 항목은 양방향 트래픽을 모두 차단할 수 있으므로 DROP만 적용합니다. **`AUTOSECURE_EGF=0`으로 설정하면 Autosecure가 관리하는 CSF 구간이 비워집니다.** 인바운드만 필터링하려면 다른 백엔드를 사용하세요.

```bash
sudo sed -n '/^# BEGIN AUTOSECURE$/,/^# END AUTOSECURE$/p' /etc/csf/csf.deny
```

</details>

<details>
<summary>ipfw(FreeBSD)</summary>

설정에 지정한 테이블과 그에 대응하는 `_out` 테이블, 규칙 슬롯은 Autosecure 전용으로 남겨 두세요. 업그레이드 전에 인바운드 테이블을 참조하는 아웃바운드 규칙이 이전 버전의 것인지 확인한 뒤 제거하세요. 각 테이블은 개별적으로 교체합니다. 해당 슬롯에 출처를 알 수 없는 규칙이 있으면 설정을 중단합니다. 스크립트는 규칙 번호를 삭제하지 않으므로 아웃바운드 필터링을 끄기 전에 기존 아웃바운드 규칙을 직접 제거하세요.

```bash
sudo ipfw table autosecure list
sudo ipfw list
```

</details>

## 선택 사항: CrowdSec과 함께 사용하기

Autosecure는 정해진 일정에 따라 공개 IP 피드를 갱신합니다. [CrowdSec](https://docs.crowdsec.net/u/bouncers/firewall/)은 갱신과 갱신 사이에 로컬 로그와 유효 기간이 있는 차단 결정을 바탕으로 대응할 수 있습니다. **두 제품 모두 상대방의 목록에 쓸 권한이 필요하지 않습니다.** Autosecure는 CrowdSec을 설치하거나 조회하거나 설정하지 않으며 API 키도 필요하지 않습니다.

<details>
<summary>같은 시스템에서 두 도구 실행하기</summary>

1. 피드 갱신 작업의 백엔드를 `AUTOSECURE_FIREWALL_BACKEND=nft`로 고정하세요. `inet autosecure`의 피드 세트는 Autosecure 전용으로 유지하세요.
2. 이미 CrowdSec 방화벽 바운서(bouncer)를 사용하고 있다면 자체 테이블(일반적으로 `ip crowdsec`과 `ip6 crowdsec6`)을 사용하는 관리 모드를 유지하세요. [세트 전용 모드](https://docs.crowdsec.net/u/bouncers/firewall/#set-only--nftables)를 사용하는 경우 CrowdSec 문서에 따라 만료 시간 기능이 있는 별도 세트와 훅을 구성하세요. 바운서가 Autosecure의 피드 세트나 서비스 세트를 사용하도록 설정하지 마세요.
3. 정상적인 갱신 전후에 `sudo cscli decisions list`, `sudo nft list tables`, `sudo nft list table inet autosecure`의 출력을 확인하세요. 바운서의 테이블과 만료 시간은 Autosecure와 독립적으로 유지되어야 합니다. 양쪽에 모두 등재된 주소는 **두 출처 모두에서** 차단을 해제할 때까지 계속 차단됩니다. 만료 기한이 있는 차단 결정을 피드 캐시에 추가하지 마세요.

예를 들어 웹 로그를 분석하는 시나리오에서는 전날 차단 목록에 없던 주소의 활동을 감지해 일시적으로 차단할 수 있습니다. CDN 뒤에서 운영하는 경우 원본 서버에서 공유 프록시 IP를 차단하지 말고 호환되는 리버스 프록시에서 확인된 클라이언트에 대한 차단 결정을 적용하세요. IP 피드만으로는 AI 프레임워크를 식별하거나 정상 계정의 악용을 막을 수 없습니다.

</details>

## 라이선스 및 연혁

<details>
<summary>MIT 라이선스, 이전 릴리스 및 기여자</summary>

이번 버전에서 새로 교체한 런타임과 프로젝트가 권리를 보유한 자료에는 [MIT 라이선스](../../LICENSE.md)가 적용됩니다. [기존 GPLv3 소스 코드](https://github.com/vincentkoc/autosecure/tree/9126a12d43b238fabe09b5a9580ad71e080d9f16)를 비롯한 이전 릴리스에는 원래 라이선스가 그대로 적용됩니다. 이 프로젝트는 [David Cowgill의 spamhaus 스크립트](https://github.com/cowgill/spamhaus)에서 출발했으며 David Cowgill, Volkan, Anasxrt, 0xh3xa 등이 기여했습니다. 이번 릴리스는 과거의 구현을 대체한 것이며, 기존 기여자들의 기여물에 새로운 권리를 부여하는 것이 아닙니다. 외부 피드 데이터와 도구, 출처를 명시한 Contributor Covenant에는 각각의 이용 조건이 그대로 적용됩니다.

</details>

## 기여하기

[CONTRIBUTING.md](../../CONTRIBUTING.md)를 참고하세요. `make test`는 모의 객체(mock)를 사용합니다. `make validate`는 추가로 ShellCheck를 실행하고 네트워크 피드를 점검합니다. CI에서는 일회용 네트워크 네임스페이스 안에서만 커널 테스트를 실행합니다.

---

<a href="https://github.com/vincentkoc">Vincent Koc</a>이 💙를 담아 만들었습니다 · <a href="../../LICENSE.md">MIT</a>
