#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Vincent Koc
set -euo pipefail

STATE_DIR=/var/lib/autosecure
FIREWALL_BACKEND=${AUTOSECURE_FIREWALL_BACKEND:-${FIREWALL_BACKEND:-auto}}
RULE_POSITION=${AUTOSECURE_RULE_POSITION:-${RULE_POSITION:-append}}
XTABLES_WAIT=${AUTOSECURE_XTABLES_WAIT:-${XTABLES_WAIT:-5}}
IPSET_ENABLE=${AUTOSECURE_IPSET_ENABLE:-${IPSET_ENABLE:-0}}
IPV6_ENABLE=${AUTOSECURE_IPV6_ENABLE:-${IPV6_ENABLE:-0}}
EGF=${AUTOSECURE_EGF:-${EGF:-1}}
OPTIONAL_FEEDS=${AUTOSECURE_OPTIONAL_FEEDS:-}
CACHE_HOURS=${AUTOSECURE_CACHE_HOURS:-48}
AUTOSECURE_EXTRA_FEEDS=${AUTOSECURE_EXTRA_FEEDS:-${EXTRA_FEEDS:-}}
CSF_DENY_FILE=${AUTOSECURE_CSF_DENY_FILE:-${CSF_DENY_FILE:-/etc/csf/csf.deny}}
FIREWALLD_ZONE=${AUTOSECURE_FIREWALLD_ZONE:-public}
IPFW_TABLE=${AUTOSECURE_IPFW_TABLE:-${IPFW_TABLE:-autosecure}}
IPFW_RULE_NUM=${AUTOSECURE_IPFW_RULE_NUM:-${IPFW_RULE_NUM:-100}}
PF_ANCHOR=${PF_ANCHOR:-autosecure}
NFT_TABLE=${NFT_TABLE:-autosecure}
ROLLBACK=0 DIFF=0 snapshot=''
DRY_RUN=0 QUIET=0 DRY_RUN_OUTPUT='' work='' lock='' lock_file='' pending=''

die() { printf 'autosecure: %s\n' "$*" >&2; exit 1; }
notice() {
    local stamp line
    stamp=$(date '+%Y-%m-%d %H:%M:%S')
    line="$stamp: $*"
    if (( ! QUIET )); then
        if [[ -t 2 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
            printf '\033[36m%s\033[0m: %s\n' "$stamp" "$*" >&2
        else
            printf '%s\n' "$line" >&2
        fi
    fi
    if (( ! DRY_RUN && EUID == 0 )); then
        printf '%s\n' "$line" >> /var/log/autosecure.log
    fi
}
_print_banner() {
    cat <<'EOF'
 ▀▀█▄ ██ ██ ▀██▀▀ ▄███▄ ▄█▀▀▀ ▄█▀█▄ ▄████ ██ ██ ████▄ ▄█▀█▄
▄█▀██ ██ ██  ██   ██ ██ ▀███▄ ██▄█▀ ██    ██ ██ ██ ▀▀ ██▄█▀
▀█▄██ ▀██▀█  ██   ▀███▀ ▄▄▄█▀ ▀█▄▄▄ ▀████ ▀██▀█ ██    ▀█▄▄▄
EOF
}

_print_startup_header() {
    if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
        printf '\033[32m'
        _print_banner
        printf '\033[0m'
    else
        _print_banner
    fi
    printf 'Automatically block malicious IPs using public threat feeds\n'
    printf '🔑 made with love by Vincent Koc\n\n'
}

_print_help() {
    _print_startup_header
    cat <<'EOF'
Usage: autosecure.sh [options]
       autosecure.sh why <ip> | status [--json] | rollback

Options:
  -q              Quiet mode (cron-friendly).
  -n, --dry-run   Generate rules preview only; do not apply firewall changes.
  --diff          Compare the dry run with the last successful apply.
  -o, --dry-run-output <file>
                  Write preview to this file (implies --dry-run).
  -h, --help      Show this help message and exit.
  -V, --version   Show version and exit.

Environment:
  AUTOSECURE_FIREWALL_BACKEND=auto|iptables|firewalld|ufw|nft|pf|csf|ipfw
  AUTOSECURE_RULE_POSITION=append|top
  AUTOSECURE_XTABLES_WAIT=<seconds>
  AUTOSECURE_IPV6_ENABLE=0|1
  AUTOSECURE_IPSET_ENABLE=0|1
  AUTOSECURE_OPTIONAL_FEEDS=ssh,web,cins,dshield,binarydefense
  AUTOSECURE_EXCEPTIONS_FILE=/etc/autosecure/exceptions
  AUTOSECURE_CACHE_HOURS=48 (1-168)
  AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>
  AUTOSECURE_EGF=0|1
  AUTOSECURE_FIREWALLD_ZONE=<zone>
  AUTOSECURE_CSF_DENY_FILE=<path>
  AUTOSECURE_IPFW_TABLE=<name>
  AUTOSECURE_IPFW_RULE_NUM=<number>
  NFT_TABLE=<name>
EOF
}

_validate_settings() {
    case $FIREWALL_BACKEND in
        auto|iptables|nft|pf|csf|ipfw|firewalld|ufw) ;;
        *) die 'unknown firewall backend' ;;
    esac
    [[ $RULE_POSITION == top || $RULE_POSITION == append ]] || die 'expected top or append'
    [[ $XTABLES_WAIT =~ ^[0-9]+$ ]] || die 'invalid xtables wait'
    if [[ ! $CACHE_HOURS =~ ^[1-9][0-9]{0,2}$ ]] || (( CACHE_HOURS > 168 )); then die 'expected cache lifetime of 1 to 168 hours'; fi
    local flag id
    for flag in "$IPV6_ENABLE" "$IPSET_ENABLE" "$EGF"; do
        [[ $flag == 0 || $flag == 1 ]] || die 'expected 0 or 1 for boolean options'
    done
    for id in "$NFT_TABLE" "$IPFW_TABLE" "$PF_ANCHOR"; do
        [[ $id =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die 'invalid table or anchor name'
    done
    [[ $FIREWALLD_ZONE =~ ^[A-Za-z0-9_.-]+$ ]] || die 'invalid firewalld zone'
    if [[ ! $IPFW_RULE_NUM =~ ^[1-9][0-9]{0,4}$ ]] || (( IPFW_RULE_NUM >= 65535 )); then die 'invalid ipfw rule number'; fi
}
choose_backend() {
    if [[ $FIREWALL_BACKEND != auto ]]; then return; fi
    case $(uname -s) in
        Darwin|OpenBSD) FIREWALL_BACKEND=pf ;;
        FreeBSD) if command -v ipfw >/dev/null; then FIREWALL_BACKEND=ipfw; else FIREWALL_BACKEND=pf; fi ;;
        *)
            local pair
            for pair in nft:nft firewall-cmd:firewalld ufw:ufw csf:csf; do
                if [[ $pair == firewall-cmd:* ]] && (( ! DRY_RUN )) && ! firewall-cmd --state >/dev/null 2>&1; then continue; fi
                if command -v "${pair%:*}" >/dev/null; then FIREWALL_BACKEND=${pair#*:}; return; fi
            done
            FIREWALL_BACKEND=iptables ;;
    esac
}

# Parse in one pass per file, not one process per address. Only literal addresses
# can reach a firewall command. Never accept a feed's default route.
parse_addresses() {
    awk -v kind="$1" -v stats="${3:-}" '
    function valid(s,    a,n,p,i,v6,c,parts,rest) {
        n=split(s,a,"/"); if(n>2 || n<1) return 0
        p=a[1]; v6=index(p,":")>0
        if(n==2 && (a[2]!~/^[1-9][0-9]*$/ || a[2]+0>(v6?128:32))) return 0
        if(!v6) {
            if(split(p,parts,"[.]")!=4) return 0
            for(i=1;i<=4;i++) if(parts[i]!~/^(0|[1-9][0-9]*)$/ || parts[i]+0>255) return 0
            return 1
        }
        if(p~/[^a-fA-F0-9:]/ || p~/:::/ || p~/^:[^:]/ || p~/[^:]:$/) return 0
        rest=p; c=gsub(/::/," ",rest); if(c>1) return 0
        n=split(p,parts,":"); v6=0
        for(i=1;i<=n;i++) {
            if(length(parts[i])>4) return 0
            if(length(parts[i])) v6++
        }
        return c ? v6<8 : v6==8
    }
    { sub(/\r$/,"") }
    !NF || $1 ~ /^[#;]/ {next}
    {
        item=$1; if(kind=="range") item=item "/" $3
        parsed++
        if(valid(item)) { good++; if(!seen[item]++) print item }
    }
    END {
        if(stats!="") printf "parsed=%d, valid=%d, invalid=%d\n", parsed,good,parsed-good > stats
    }
    ' "$2"
}
_parse_static_blocklist_file() { parse_addresses plain "$@"; }
_parse_dshield_file() { parse_addresses range "$@"; }
_parse_extra_feeds() { printf '%s\n' "$AUTOSECURE_EXTRA_FEEDS" | tr ',' '\n' | awk 'NF {print $1}'; }
# Keep policy attached to the source. Never log custom URLs or use them as paths.
feed_sources() {
    cat <<'FEEDS'
drop4 https://www.spamhaus.org/drop/drop_v4.json
drop6 https://www.spamhaus.org/drop/drop_v6.json
et https://rules.emergingthreats.net/blockrules/compromised-ips.txt
strong https://lists.blocklist.de/lists/strongips.txt
ipsum https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt
FEEDS
    local opt
    while IFS= read -r opt; do
        case $opt in
            dshield) echo 'dshield https://feeds.dshield.org/block.txt' ;;
            binarydefense) echo 'binarydefense https://www.binarydefense.com/banlist.txt' ;;
            ssh) echo 'ssh https://lists.blocklist.de/lists/ssh.txt' ;;
            web) echo 'web https://lists.blocklist.de/lists/apache.txt' ;;
            cins) echo 'cins https://cinsscore.com/list/ci-badguys.txt' ;;
            '') ;;
            *) die 'unknown optional feed; see --help' ;;
        esac
    done < <(printf '%s\n' "$OPTIONAL_FEEDS" | tr ',' '\n' | sort -u)
    _parse_extra_feeds | awk '{print "custom",$0}'
}
fetch_feed() {
    local max_bytes=26214400
    if command -v curl >/dev/null; then
        curl -q -fsSL --proto '=https' --max-time 45 --max-filesize "$max_bytes" --retry 1 -o "$2" -- "$1"
    else
        wget -q --https-only -T 45 -t 2 -O "$2" -- "$1"
    fi
    (( $(wc -c < "$2") <= max_bytes )) || { rm -f -- "$2"; return 1; }
}

# SHA-256 makes changing a custom URL invalidate just that cache, even if
# the position of the URL in the list is reused. Never persist the URL.
custom_key() {
    if command -v sha256sum >/dev/null; then sha256sum
    elif command -v shasum >/dev/null; then shasum -a 256
    else sha256 -q; fi | awk '{print $1}'
}
parse_source() {
    local name=$1 file=$2 kind=plain
    case $name in
        drop4|drop6)
            # DROP is newline-delimited JSON. Reject partial responses even
            # when the prefix of the file contains valid addresses.
            jq -ser --arg family "${name#drop}" '
                if (length > 1 and .[-1].type == "metadata" and .[-1].records == length-1)
                then .[0:-1][] | .cidr |
                    if (type == "string" and test("^[a-fA-F0-9.:]+/[0-9]+$") and
                        (contains(":") == ($family == "6"))) then . else error("bad CIDR") end
                else error("incomplete DROP feed") end' "$file" > "$work/cidrs" 2> "$work/json-error" || return 1
            file=$work/cidrs ;;
        dshield) kind=range ;;
    esac
    parse_addresses "$kind" "$file" "$work/stats" > "$work/parsed" || return 1
    [[ -s $work/parsed ]] || return 1
    case $name in
        ssh|web|cins|strong|ipsum) if grep -q / "$work/parsed"; then return 1; fi ;;
    esac
    if [[ $name != custom ]]; then grep -Eq ' invalid=0$' "$work/stats" || return 1; fi
}

# Validate each source before staging. Subtract exceptions only after
# grouping by direction and service, never by adding global accept rules.
networks() {
    python3 -I - "$@" <<'PYTHON'
import ipaddress as ip
import sys
from pathlib import Path


def read(path, exceptions=False):
    groups = {4: [], 6: []}
    with path.open(encoding='utf-8') as lines:
        for i, line in enumerate(lines, 1):
            text = line.partition('#')[0].strip() if exceptions else line.strip()
            if not text:
                continue
            try:
                if '%' in text:
                    raise ValueError
                net = ip.ip_network(text, strict=exceptions)
                if net.prefixlen == 0:
                    raise ValueError
            except ValueError:
                raise ValueError(f'invalid network on line {i}') from None
            groups[net.version].append(net)
    return {v: list(ip.collapse_addresses(group)) for v, group in groups.items()}


RESERVED = {
    4: list(ip.collapse_addresses([
        ip.ip_network(n) for n in (
            '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
            '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
            '224.0.0.0/4', '240.0.0.0/4',
        )
    ])),
    6: list(ip.collapse_addresses([
        ip.ip_network(n) for n in (
            '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8',
        )
    ])),
}


def check(groups, old):
    for v, nets in groups.items():
        span = sum(n.num_addresses for n in nets)
        if span > (1 << (26 if v == 4 else 112)):
            raise ValueError(f'excessive IPv{v} coverage')
        if any(n.prefixlen < (10 if v == 4 else 20) for n in nets):
            raise ValueError(f'overly broad IPv{v} network')
        if old is not None:
            if v == 4:
                prev = sum(n.num_addresses for n in old[v])
                if span > 8 * max(prev, 256) or (prev >= 256 and prev > 8 * span):
                    raise ValueError('unexpected IPv4 coverage change')
            else:
                count, prev_count = len(nets), len(old[v])
                if count > 8 * max(prev_count, 32) or (prev_count >= 32 and prev_count > 8 * count):
                    raise ValueError('unexpected IPv6 coverage change')


def subtract(nets, exclusions):
    # Walk the two sorted, disjoint lists once. One exception can span many nets.
    index = 0
    for net in nets:
        start, end = int(net.network_address), int(net.broadcast_address)
        address = type(net.network_address)
        while index < len(exclusions):
            exc = exclusions[index]
            left, right = int(exc.network_address), int(exc.broadcast_address)
            if left > end:
                break
            if left > start:
                yield from ip.summarize_address_range(address(start), address(left - 1))
            start = max(start, right + 1)
            if right >= end:
                break
            index += 1
        if start <= end:
            yield from ip.summarize_address_range(address(start), address(end))


def write(path, groups, exceptions):
    with path.open('w', encoding='ascii') as out:
        for v, nets in groups.items():
            for net in subtract(nets, exceptions[v]):
                if not net.prefixlen:
                    raise ValueError('refusing a default route')
                print(net.network_address if net.num_addresses == 1 else net, file=out)


mode, directory, *args = sys.argv[1:]
root = Path(directory)
try:
    if mode == 'check':
        old = read(root / 'baseline' / 'parsed') if args else None
        check(read(root / 'parsed'), old)
    elif mode == 'zones':
        # Direct adapter previews can also supply uncompiled lists.
        for name, source in zip(('canonical', 'egress'), args):
            write(root / name, read(Path(source)), {4: [], 6: []})
    elif mode == 'compile':
        user_exc = read(root / 'exceptions', exceptions=True)
        excluded = {v: list(ip.collapse_addresses(user_exc[v] + RESERVED[v])) for v in (4, 6)}
        for name in ('list', 'outbound', 'ssh', 'web'):
            write(root / name, read(root / name), excluded)
    else:
        raise RuntimeError('unknown network operation')
except ValueError as error:
    print(f'autosecure: {error}', file=sys.stderr)
    sys.exit(2)
PYTHON
}

check_coverage() {
    local result=0
    networks check "$work" "$@" 2> "$work/coverage-error" || result=$?
    case $result in
        0) return 0 ;;
        2) notice "Rejected $label: $(<"$work/coverage-error")"; return 1 ;;
        *) die 'cannot check network coverage' ;;
    esac
}

load_exceptions() {
    local path=${AUTOSECURE_EXCEPTIONS_FILE-/etc/autosecure/exceptions}
    : > "$work/exceptions"
    if [[ -n ${AUTOSECURE_EXCEPTIONS_FILE+x} || -e $path || -L $path ]]; then
        [[ -f $path && -r $path && ! -L $path ]] || die 'expected a readable regular exceptions file'
        cat < "$path" > "$work/exceptions" || die 'cannot read exceptions'
    fi
}

cached_source() {
    local file=$1 name=$2 saved
    [[ -f $file && ! -L $file ]] || return 1
    IFS= read -r saved < "$file" || return 1
    [[ $saved =~ ^[1-9][0-9]{0,10}$ ]] || return 1
    (( saved <= now && now - saved < CACHE_HOURS * 3600 )) || return 1
    tail -n +2 "$file" > "$work/download" || return 1
    parse_source "$name" "$work/download"
}

collect() {
    local src name key digest i=0 label collected unique now group
    local baseline origin fetched
    : > "$work/origins"
    mkdir -p "$work/origins.d"
    load_exceptions
    now=$(date +%s)
    feed_sources | awk -v six="$IPV6_ENABLE" '!(six == 0 && $1 == "drop6")' > "$work/sources"
    notice "Feed sources configured: $(awk 'END {print NR}' "$work/sources")"
    mkdir -p "$work/staged" "$work/baseline"
    for group in raw both ssh web cins; do : > "$work/$group"; done
    while read -r name src; do
        if [[ -z $src ]]; then src=$name; name=custom; fi
        [[ $src == https://* ]] || die 'expected an HTTPS feed URL'
        case $name in
            ssh|web) [[ $FIREWALL_BACKEND == nft ]] || die 'ssh and web feeds require nft; refusing to broaden the port scope' ;;
        esac
        i=$((i+1)); key=$name; label=${src#https://}
        if [[ $name == custom ]]; then
            label='custom feed'
            digest=$(printf '%s' "$src" | custom_key)
            [[ $digest =~ ^[0-9a-f]{64}$ ]] || die 'cannot identify custom feed'
            key=custom-$digest
        fi
        notice "[$i] Downloading $label"
        baseline=''
        if work=$work/baseline cached_source "$STATE_DIR/feeds/$key" "$name"; then
            baseline=compare
        fi
        if fetch_feed "$src" "$work/download" 2> "$work/fetch-error" &&
            parse_source "$name" "$work/download" && check_coverage ${baseline:+compare}; then
            origin=fresh fetched=$now
            if (( ! DRY_RUN )); then
                # Keep original metadata, including the DROP date and copyright.
                { printf '%s\n' "$now"; cat "$work/download"; } > "$work/staged/$key"
            fi
        elif [[ -n $baseline ]] && cached_source "$STATE_DIR/feeds/$key" "$name" && check_coverage; then
            origin=cache
            IFS= read -r fetched < "$STATE_DIR/feeds/$key"
            notice "[$i] Download failed or invalid. Using unexpired cache for $label."
        else
            printf '%s skipped 0\n' "$key" >> "$work/origins"
            notice "[$i] Unavailable or invalid, no usable cache. Skipping $label."
            continue
        fi
        printf '%s %s %s\n' "$key" "$origin" "$fetched" >> "$work/origins"
        cp "$work/parsed" "$work/origins.d/$key"
        notice "[$i] Stats: $(<"$work/stats")"
        case $name in
            ssh|web|cins) filter_family "$work/parsed" > "$work/$name" ;;
            drop4|drop6) cat "$work/parsed" >> "$work/raw"; cat "$work/parsed" >> "$work/both" ;;
            *) cat "$work/parsed" >> "$work/raw" ;;
        esac
    done < "$work/sources"
    sort -u "$work/raw" > "$work/fresh"
    collected=$(awk 'END {print NR}' "$work/raw")
    unique=$(awk 'END {print NR}' "$work/fresh")
    notice "Feed summary: collected=$collected, unique=$unique, deduped=$((collected - unique))"
    filter_family "$work/fresh" > "$work/list"
    filter_family "$work/both" | sort -u > "$work/outbound"
    if (( ! EGF )); then : > "$work/outbound"; fi
    if [[ ! -s $work/list ]]; then
        # Old combined snapshots have no source or age. They are useful for
        # migration previews only; never apply them as a fallback.
        if (( DRY_RUN )) && [[ ! -d $STATE_DIR/feeds && -s $STATE_DIR/blocked_ips.txt ]]; then
            notice 'Preview only: legacy cache, unknown age; cannot apply'
            _parse_static_blocklist_file "$STATE_DIR/blocked_ips.txt" | filter_family - > "$work/list"
        fi
        [[ -s $work/list ]] || die 'no usable feeds or cache; firewall unchanged'
    fi
    if [[ $FIREWALL_BACKEND == csf ]]; then
        # Count only what a plain CSF deny block can safely enforce.
        if (( EGF )) && [[ ! -s $work/outbound ]]; then die 'no usable DROP data for CSF; firewall unchanged'; fi
        cp "$work/outbound" "$work/list"
    fi
    networks compile "$work" || die 'cannot prepare networks; firewall unchanged'
    if [[ -s $work/cins ]]; then notice "CINS report only: $(awk 'END {print NR}' "$work/cins") entries; no CINS rules"; fi
}

# A single rename publishes both generations. Keep original feed ranges for
# attribution and the compiled per-scope lists for diff and recovery.
history_command() {
    local target=$FIREWALL_BACKEND
    case $FIREWALL_BACKEND in
        nft) target=$NFT_TABLE ;;
        firewalld) target="firewalld:$FIREWALLD_ZONE" ;;
        pf) target=$PF_ANCHOR ;;
        ipfw) target=$IPFW_TABLE:$IPFW_RULE_NUM ;;
        csf) target=$CSF_DENY_FILE ;;
    esac
    python3 -I - "$STATE_DIR" "$work" "$FIREWALL_BACKEND" "$NFT_TABLE" \
        "$IPV6_ENABLE" "$EGF" "$CACHE_HOURS" "$target" "$@" <<'PYTHON'
import hashlib
import ipaddress as ip
import json
import sys
import time
from pathlib import Path

state, root, backend, table, ipv6, egress, hours, target, action, *args = sys.argv[1:]
state, root = Path(state), Path(root)
scopes = {'list': 'inbound', 'outbound': 'outbound', 'ssh': 'tcp/22', 'web': 'tcp/80,443'}
path = state / 'history.json'
unconfirmed = (state / 'unconfirmed').exists()
now = int(time.time())


def networks():
    return {name: (root / name).read_text().splitlines() for name in scopes}


def policy():
    return dict(backend=backend, target=target, table=table if backend == 'nft' else None,
                ipv6=ipv6 == '1', egress=egress == '1',
                exceptions=hashlib.sha256((root / 'exceptions').read_bytes()).hexdigest())


def record():
    feeds = []
    for line in (root / 'origins').read_text().splitlines():
        key, source, fetched = line.split()
        entries = [] if source == 'skipped' else (root / 'origins.d' / key).read_text().splitlines()
        feeds.append(dict(name=key, source=source, fetched_at=int(fetched) or None, entries=entries))
    return dict(policy=policy(), feeds=feeds, lists=networks(), operation='refresh',
                exceptions=[s.partition('#')[0].strip() for s in (root / 'exceptions').read_text().splitlines()
                            if s.partition('#')[0].strip()])


RESERVED = {
    4: [ip.ip_network(n) for n in (
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
        '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
        '224.0.0.0/4', '240.0.0.0/4',
    )],
    6: [ip.ip_network(n) for n in (
        '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8',
    )],
}


def explain(current, value):
    addr = ip.ip_address(value)
    if '%' in value:
        raise ValueError('expected an unscoped IP address')
    def matches(text):
        return addr in ip.ip_network(text, strict=False)
    print('Last applied policy, not a live packet verdict:', current['policy']['backend'])
    for feed in current['feeds']:
        name = feed['name']
        scope = {'cins': 'report only', 'ssh': 'tcp/22', 'web': 'tcp/80,443'}.get(name, 'inbound')
        if name in ('drop4', 'drop6') and current['policy']['egress']:
            scope = 'inbound + outbound'
        elif current['policy']['backend'] == 'csf' and name != 'cins':
            scope = 'not enforced by CSF'
        if addr.version == 6 and not current['policy']['ipv6']:
            scope += ' (IPv6 disabled)'
        for entry in feed['entries']:
            if matches(entry):
                print(f"{name} {entry} [{scope}] {feed['source']} fetched_at={feed['fetched_at']}")
    for exc in current['exceptions']:
        if matches(exc):
            print('Excluded by:', exc)
    for reserved in RESERVED[addr.version]:
        if addr in reserved:
            print('Excluded by: built-in reserved range', reserved)
    hits = [label for name, label in scopes.items() if any(map(matches, current['lists'][name]))]
    print('Managed matches:', ', '.join(hits) or 'none')
    if unconfirmed:
        print('Warning: a later apply was not confirmed.')


def live_state(current):
    if current['policy']['backend'] != 'nft':
        return 'unchecked'
    if not (root / 'live.json').is_file():
        return 'unverified'
    objects = json.loads((root / 'live.json').read_text())['nftables']
    sets = {obj['set']['name']: obj['set'] for obj in objects if 'set' in obj}
    for name, direction in [('list', 'src'), ('outbound', 'dst'), ('ssh', 'ssh'), ('web', 'web')]:
        for version in (4, 6):
            item = sets.get(f'as_{direction}{version}')
            if not item:
                if direction in ('src', 'dst') or current['lists'][name]:
                    return 'drift'
                continue
            if item['table'] != current['policy']['table'] or item.get('comment') != 'autosecure:feed:v1':
                return 'drift'
            expected = [ip.ip_network(x) for x in current['lists'][name] if (':' in x) == (version == 6)]
            actual = []
            for entry in item.get('elem', []):
                if isinstance(entry, str):
                    actual.append(ip.ip_network(entry))
                elif 'prefix' in entry:
                    prefix = entry['prefix']
                    actual.append(ip.ip_network((prefix['addr'], prefix['len'])))
                elif 'range' in entry:
                    actual.extend(ip.summarize_address_range(*map(ip.ip_address, entry['range'])))
                else:
                    return 'unverified'
            if list(ip.collapse_addresses(actual)) != expected:
                return 'drift'
    return 'matches'


def restore(current, previous):
    if not previous or backend != 'nft' or unconfirmed:
        raise ValueError('need two confirmed nftables updates')
    if not policy() == current['policy'] == previous['policy']:
        raise ValueError('backend, table, IPv6, egress or exceptions changed')
    if live_state(current) != 'matches':
        raise ValueError('live nftables state differs or cannot be verified')
    for feed in previous['feeds']:
        if feed['name'] == 'cins' or (feed['name'] == 'drop6' and ipv6 != '1'):
            continue
        stamp = feed['fetched_at']
        if stamp is not None and not 0 <= now - stamp < int(hours) * 3600:
            raise ValueError('previous feed outside cache lifetime')
    for name in scopes:
        with (root / name).open('w') as dest:
            for entry in previous['lists'][name]:
                net = ip.ip_network(entry)
                if not net.prefixlen or '%' in entry or (net.version == 6 and ipv6 != '1'):
                    raise ValueError('invalid stored network')
                print(net.network_address if net.num_addresses == 1 else net, file=dest)
    previous['operation'] = 'rollback'
    return previous


def show_status(current, previous):
    result = dict(applied_at=current['applied_at'], operation=current['operation'],
                  backend=current['policy']['backend'], table=current['policy']['table'],
                  previous_at=previous and previous['applied_at'], unconfirmed=unconfirmed,
                  live=live_state(current), counts={scopes[k]: len(v) for k, v in current['lists'].items()},
                  feeds=[{k: v for k, v in f.items() if k != 'entries'} for f in current['feeds']])
    if args[0] == 'json':
        print(json.dumps(result))
    else:
        print(f"{result['backend']} {result['operation']} at {result['applied_at']}  live: {result['live']}")
        if unconfirmed:
            print('Warning: a later apply was not confirmed.')
        for feed in result['feeds']:
            print(feed['name'], feed['source'], feed['fetched_at'] or '-')


def diff(current):
    if (backend, target) != (current['policy']['backend'], current['policy']['target']):
        raise ValueError('cannot compare different backend targets')
    print('# Changes since last apply (normalized entries, not individual addresses)')
    for name, entries in networks().items():
        old, new = set(current['lists'][name]), set(entries)
        print(f'# {scopes[name]} +{len(new-old)} -{len(old-new)}')
        for sign, changes in [('-', old-new), ('+', new-old)]:
            for net in sorted(changes):
                print('#', sign, scopes[name], net)


def main():
    current = previous = None
    if path.exists():
        data = json.loads(path.read_text())
        if data['version'] != 1:
            raise ValueError('unknown history format')
        current, previous = data['current'], data['previous']
    if action == 'prepare':
        candidate = record()
    elif not current:
        raise ValueError('no recorded update; run a successful refresh first')
    elif action == 'restore':
        candidate = restore(current, previous)
    elif action == 'why':
        return explain(current, args[0])
    elif action == 'status':
        return show_status(current, previous)
    elif action == 'diff':
        return diff(current)
    else:
        raise ValueError('unknown history command')
    candidate['applied_at'] = now
    print(json.dumps(dict(version=1, current=candidate, previous=current), separators=(',', ':')))


try:
    main()
except (OSError, ValueError, KeyError, TypeError) as error:
    sys.exit(f'autosecure: {error}')
PYTHON
}

apply_policy() {
    snapshot=$(mktemp "$STATE_DIR/.history.XXXXXXXX")
    if (( ROLLBACK )); then
        load_exceptions
        probe_nft
        history_command restore > "$snapshot" || die 'rollback refused; firewall unchanged'
    else
        history_command prepare > "$snapshot" || die 'cannot prepare history; firewall unchanged'
    fi
    : > "$STATE_DIR/unconfirmed" || die 'cannot mark pending update'
    if (( QUIET )); then refresh "$work/list" "$work/outbound" >/dev/null; else refresh "$work/list" "$work/outbound"; fi
    # Conditional callers may suppress Bash errexit; never promote a failed apply.
    local result=$?
    (( result == 0 )) || die 'firewall update failed'
    mv -f "$snapshot" "$STATE_DIR/history.json" || die 'firewall updated but history not recorded'
    snapshot=''
    rm -f "$STATE_DIR/unconfirmed"
    publish_cache
}

publish_cache() {
    local file now saved
    mkdir -p "$STATE_DIR/feeds"
    for file in "$work/staged/"*; do
        [[ -f $file ]] || continue
        pending=$(mktemp "$STATE_DIR/feeds/.tmp.XXXXXXXX")
        cp "$file" "$pending"
        mv -f "$pending" "$STATE_DIR/feeds/${file##*/}"; pending=''
    done
    now=$(date +%s)
    for file in "$STATE_DIR/feeds/custom-"*; do
        [[ -f $file && ! -L $file && ${file##*/} =~ ^custom-[0-9a-f]{64}$ ]] || continue
        if ! IFS= read -r saved < "$file" || [[ ! $saved =~ ^[1-9][0-9]{0,10}$ ]] ||
            (( saved > now || now - saved >= CACHE_HOURS * 3600 )); then
            rm -f -- "$file"
        fi
    done
    pending=$(mktemp "$STATE_DIR/cache.XXXXXXXX")
    cp "$work/list" "$pending"
    mv -f "$pending" "$STATE_DIR/blocked_ips.txt"; pending=''
}
filter_family() { awk -v six="$IPV6_ENABLE" 'six || !/:/' "$1"; }

# Keep the exact same match for installation and ownership checks.
nft_match() {
    local proto=ip field=saddr ports=''
    if [[ $2 == 6 ]]; then proto=ip6; fi
    case $1 in
        dst) field=daddr ;;
        ssh) ports=' tcp dport 22' ;;
        web) ports=' tcp dport { 80, 443 }' ;;
    esac
    printf '%s %s @as_%s%s%s' "$proto" "$field" "$1" "$2" "$ports"
}

# Four base sets plus one pair per opted-in service. Leave hooks in place
# when disabling a feed; clear only its sets in the same atomic transaction.
nft_plan() {
    local table="inet $NFT_TABLE" key family hook dir hooks list action
    if [[ $2 != refresh ]]; then
        if [[ $2 == install ]]; then printf 'create table %s\n' "$table"; fi
        for hook in input forward output; do
            printf 'create chain %s as_%s { type filter hook %s priority 0; policy accept; }\n' "$table" "$hook" "$hook"
        done
    fi
    for dir in src dst ssh web; do
        action=$2
        case $dir in
            src) list=$1; hooks='input forward' ;;
            dst) list=${3-$1}; hooks=output ;;
            ssh|web)
                list=$work/$dir; hooks=input
                # Apply provides the installed service names. Preview assumes
                # requested pairs follow the base install/refresh scenario.
                if [[ " ${4-} " == *" $dir "* ]]; then action=refresh
                elif [[ ! -s $list ]]; then continue
                elif (( $# >= 4 )); then action=install
                fi ;;
        esac
        for family in 4 6; do
            key="as_${dir}${family}"
            if [[ $action != refresh ]]; then
                printf 'create set %s %s { type ipv%s_addr; flags interval; auto-merge; comment "autosecure:feed:v1"; }\n' "$table" "$key" "$family"
                for hook in $hooks; do
                    printf 'add rule %s as_%s %s counter drop comment "autosecure:feed:v1"\n' "$table" "$hook" "$(nft_match "$dir" "$family")"
                done
            else
                printf 'flush set %s %s\n' "$table" "$key"
            fi
            if [[ $dir == dst && $EGF == 0 ]]; then continue; fi
            if [[ ( $dir == ssh || $dir == web ) && ! -s $list ]]; then continue; fi
            awk -v six="$family" -v target="$table $key" '
                (index($0, ":") ? 6 : 4) == six {
                    if (!n) printf "add element %s { ",target
                    printf "%s%s", n ? ", " : "", $0
                    if (++n == 512) { print " }"; n=0 }
                }
                END { if(n) print " }" }
            ' "$list" || die "cannot read nft $dir feed"
        done
    done
}
nft_sync() {
    local nft_action=install services='' outbound=${2-$1}
    if (( DRY_RUN )); then
        printf '# Initial installation (no state probed)\n'; nft_plan "$1" install "$outbound"
        printf '# Subsequent refresh instead of installation\n'; nft_plan "$1" refresh "$outbound"
        return
    fi
    nft_inspect
    if (( ROLLBACK )) && [[ $nft_action != refresh ]]; then die 'missing managed nft rules'; fi
    nft_plan "$1" "$nft_action" "$outbound" "$services" > "$work/transaction"
    nft -f "$work/transaction" || die 'nft transaction failed'
}
nft_inspect() {
    local name dir family
    nft list tables > "$work/tables" || die 'cannot inspect nft tables'
    if grep -Fxq "table inet $NFT_TABLE" "$work/tables"; then
        nft_action=attach
        nft -t list table inet "$NFT_TABLE" > "$work/current" || die 'cannot inspect nft table'
        if grep -Eq '^[[:space:]]*flags .*dormant' "$work/current"; then
            die 'refusing to activate a dormant nft table'
        fi
        if grep -Eq '^[[:space:]]*set bad_ipv[46][[:space:]]' "$work/current"; then
            die 'legacy or ambiguous nft sets present; see README migration before applying'
        fi
        if grep -Eq '^[[:space:]]*(set as_(src|dst|ssh|web)[46]|chain as_(input|output|forward))[[:space:]]' "$work/current"; then
            nft_action=refresh
            for dir in src dst ssh web; do
                if [[ $dir == ssh || $dir == web ]]; then
                    grep -Eq "^[[:space:]]*set as_${dir}[46][[:space:]]" "$work/current" || continue
                    services="$services $dir"
                fi
                for family in 4 6; do
                    name=as_$dir$family
                    nft -t list set inet "$NFT_TABLE" "$name" > "$work/set" || die "missing nft set: $name"
                    grep -Eq '^[[:space:]]*comment "autosecure:feed:v1";?[[:space:]]*$' "$work/set" || die "unowned nft set: $name"
                    # A second consumer could turn a port-specific feed into
                    # a broader block, even if our own input rule is intact.
                    if [[ $dir == ssh || $dir == web ]]; then
                        [[ $(grep -Ec "@$name([^[:alnum:]_]|$)" "$work/current") == 1 ]] || die "unexpected nft references: $name"
                    fi
                done
            done
            for name in input output forward; do
                nft list chain inet "$NFT_TABLE" "as_$name" > "$work/chain" || die "missing nft chain: as_$name"
                verify_hook "$name" "$work/chain" "$services"
            done
        fi
    fi
}

# Reuse apply's ownership and hook checks without generating or applying a plan.
probe_nft() {
    local nft_action=install services=''
    nft_inspect
    [[ $nft_action == refresh ]] || die 'managed nft table missing'
    nft -j list table inet "$NFT_TABLE" > "$work/live.tmp" || die 'cannot read nft elements'
    mv "$work/live.tmp" "$work/live.json"
}

show_status() {
    local NFT_TABLE=''
    export LC_ALL=C
    umask 077
    command -v python3 >/dev/null || die 'install Python 3 for network processing'
    trap cleanup EXIT
    work=$(mktemp -d "${TMPDIR:-/tmp}/autosecure.XXXXXXXX")
    if [[ -f $STATE_DIR/history.json ]] && command -v nft >/dev/null && command -v jq >/dev/null &&
        NFT_TABLE=$(jq -er '.current.policy | select(.backend=="nft") | .table' "$STATE_DIR/history.json" 2>/dev/null) &&
        [[ $NFT_TABLE =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
        (probe_nft) 2>/dev/null || :
    fi
    history_command status "$1"
}

verify_hook() {
    local dirs=src dir v
    if [[ $1 == input ]]; then dirs="src ${3-}"; fi
    if [[ $1 == output ]]; then dirs=dst; fi
    grep -Eq "^[[:space:]]*type filter hook $1 priority (filter|0); policy accept;[[:space:]]*$" "$2" || die "missing $1 hook"
    for dir in $dirs; do
        for v in 4 6; do
            awk -v rule="$(nft_match "$dir" "$v") counter drop comment \"autosecure:feed:v1\"" '
                { sub(/^[[:space:]]+/, ""); sub(/counter packets [0-9]+ bytes [0-9]+/, "counter") }
                $0 == rule { found++ }
                END { exit (found != 1) }
            ' "$2" || die "missing or ambiguous $1 IPv$v $dir rule"
        done
    done
}


# Only bare jumps are ours. Repair duplicates at the first jump's original
# position, deleting by exact spec (never by a potentially stale rule number).
_xt_hooks() {
    awk -v pos="$RULE_POSITION" -v out="$EGF" -v output="$1" '
        $1 == "-A" {
            n[$2]++
            if (NF != 4 || $3 != "-j") next
            if ($4 != "Autosecure" && !($2 == "OUTPUT" && $4 == "AutosecureOut")) next
            if (!count[$2]++) first[$2] = n[$2]
            jumps[$2,$4]++
        }
        function hook(chain, enabled, target,    jump,i) {
            if (enabled && count[chain] == 1 && jumps[chain,target]) return
            for (i = 0; i < jumps[chain,"Autosecure"]; i++) print "-D",chain,"-j Autosecure"
            for (i = 0; i < jumps[chain,"AutosecureOut"]; i++) print "-D",chain,"-j AutosecureOut"
            if (!enabled) return
            jump = " -j " target
            if (count[chain]) print "-I " chain " " first[chain] jump
            else if (pos == "top") print "-I " chain " 1" jump
            else print "-A " chain jump
        }
        END { hook("INPUT", 1, "Autosecure"); hook("FORWARD", 1, "Autosecure"); hook("OUTPUT", out, output) }
    '
}

_xt_family() {
    local feed=$1 v=$2 outbound=$3 xt=iptables family=inet output=Autosecure i
    : "${work:?private work directory required}"
    local hooks=$work/xt.hooks rules=$work/xt.rules batch=$work/xt.set
    if [[ $v == 6 ]]; then xt=ip6tables; family=inet6; fi
    local -a spec=(hash:net family "$family" maxelem 1048576)
    local -a feeds=("$feed") live=("AutosecureV$v") stage
    if [[ $outbound != "$feed" ]]; then
        # Never swap new source-only entries into a legacy set still used for dst.
        output=AutosecureOut
        live[0]=AutosecureInV$v
        if [[ $EGF == 1 ]]; then
            feeds[1]=$outbound
            live[1]=AutosecureOutV$v
        fi
    fi
    if [[ $DRY_RUN == 1 ]]; then
        printf '# Assuming no existing hooks; apply reconciles exact jumps via %s -S.\n' "$xt"
        : > "$hooks" || die 'Cannot initialize hook preview'
    else
        "$xt" -w "$XTABLES_WAIT" -S INPUT > "$hooks" || die "Cannot read $xt INPUT"
        "$xt" -w "$XTABLES_WAIT" -S FORWARD >> "$hooks" || die "Cannot read $xt FORWARD"
        "$xt" -w "$XTABLES_WAIT" -S OUTPUT >> "$hooks" || die "Cannot read $xt OUTPUT"
    fi

    # --noflush rebuilds just the declared chains. An empty family clears stale entries.
    printf '%s\n' '*filter' ':Autosecure - [0:0]' ':AutosecureAct - [0:0]' > "$rules" || die 'Cannot start rules'
    if [[ $output == AutosecureOut ]]; then
        printf '%s\n' ':AutosecureOut - [0:0]' >> "$rules" || die 'Cannot start outbound chain'
    fi
    _xt_hooks "$output" < "$hooks" >> "$rules" || die 'Cannot plan hooks'
    if [[ $IPSET_ENABLE == 1 ]]; then
        : > "$batch" || die 'Cannot start set batch'
        for i in "${!live[@]}"; do
            stage[i]=${live[i]}_$$_$RANDOM
            awk -v v="$v" -v stage="${stage[i]}" '
                NF && (index($0, ":") ? 6 : 4) == v { print "add",stage,$0 }
            ' < "${feeds[i]}" >> "$batch" || die "Cannot prepare ${live[i]}"
        done
        printf '%s\n' "-A Autosecure -m set --match-set ${live[0]} src -j AutosecureAct" >> "$rules" || die 'Cannot write inbound rule'
        if [[ $EGF == 1 ]]; then
            printf '%s\n' "-A $output -m set --match-set ${live[1]:-${live[0]}} dst -j AutosecureAct" >> "$rules" || die 'Cannot write outbound rule'
        fi
    else
        awk -v v="$v" -v out="$EGF" -v output="$output" '
            NF && (index($0, ":") ? 6 : 4) == v {
                if (FILENAME == ARGV[1]) print "-A Autosecure -s", $0, "-j AutosecureAct"
                if (out && FILENAME == ARGV[ARGC-1]) print "-A",output,"-d", $0, "-j AutosecureAct"
            }
        ' "${feeds[@]}" >> "$rules" || die "Cannot build $xt rules"
    fi
    printf '%s\n' '-A AutosecureAct -m limit --limit 3/minute -j LOG --log-prefix "[AUTOSECURE BLOCK] "' '-A AutosecureAct -j DROP' 'COMMIT' >> "$rules" || die 'Cannot finish rules'

    if [[ $DRY_RUN == 1 ]]; then
        local IFS=' '
        if [[ $IPSET_ENABLE == 1 ]]; then
            for i in "${!live[@]}"; do printf 'ipset create %s %s\n' "${stage[i]}" "${spec[*]}"; done
            printf "ipset -exist restore <<'SETS'\n"
            cat "$batch"
            printf 'SETS\n'
            for i in "${!live[@]}"; do printf 'ipset -exist create %s %s\n' "${live[i]}" "${spec[*]}"; done
            for i in "${!live[@]}"; do printf 'ipset swap %s %s\n' "${stage[i]}" "${live[i]}"; done
        fi
        printf "%s-restore --noflush -w %s <<'RULES'\n" "$xt" "$XTABLES_WAIT"
        cat "$rules"
        printf 'RULES\n'
        if [[ $IPSET_ENABLE == 1 ]]; then printf 'ipset destroy %s\n' "${stage[@]}"; fi
        return 0
    fi

    local created=0 swapped=0 error=''
    if [[ $IPSET_ENABLE == 1 ]]; then
        # Prepare every set before swapping any. Only clean up exclusive creates.
        for i in "${!live[@]}"; do
            if ! ipset create "${stage[i]}" "${spec[@]}"; then error="Cannot create ${stage[i]}"; break; fi
            created=$((created + 1))
        done
        if [[ -z $error ]] && ! ipset -exist restore < "$batch"; then error="Cannot load $xt sets"; fi
        if [[ -z $error ]]; then
            for i in "${!live[@]}"; do
                if ! ipset -exist create "${live[i]}" "${spec[@]}"; then error="Cannot create ${live[i]}"; break; fi
            done
        fi
        if [[ -z $error ]]; then
            for i in "${!live[@]}"; do
                if ! ipset swap "${stage[i]}" "${live[i]}"; then error="Cannot update ${live[i]}"; break; fi
                swapped=$((swapped + 1))
            done
        fi
    fi
    if [[ -z $error ]] && ! "$xt-restore" --noflush -w "$XTABLES_WAIT" < "$rules"; then error="$xt restore failed"; fi
    # Roll back every completed swap even if another rollback fails. Keep any
    # unrecovered old set for manual repair. Cleanup errors must not trigger undo.
    if [[ -n $error ]]; then
        for ((i=swapped-1; i>=0; i--)); do
            if ! ipset swap "${stage[i]}" "${live[i]}"; then
                error+="; rollback failed; old set retained as ${stage[i]}"
                unset 'stage[i]'
            fi
        done
    fi
    for ((i=0; i<created; i++)); do
        [[ -n ${stage[i]:-} ]] || continue
        if ! ipset destroy "${stage[i]}"; then
            error="${error:-$xt committed}; could not clean up ${stage[i]}"
        fi
    done
    if [[ -n $error ]]; then die "$error"; fi
}

# Caller supplies validated numeric addresses, a private work dir and the state lock.
xt_sync() {
    _xt_family "$1" 4 "${2-$1}"
    if [[ $IPV6_ENABLE == 1 ]]; then _xt_family "$1" 6 "${2-$1}"; fi
}

# shellcheck disable=SC2154 # work is the caller-provided private scratch directory.
# Inbound always; EGF adds host egress. Reserve the generated names/tags;
# serialize all writers (neither CLI offers compare-and-delete). No rollback.
# Supply canonical, non-overlapping networks/hosts. Rule order and established
# connections can affect coverage. Preserve STATE_DIR across runs and reloads.
_as_id() {
    local path=$STATE_DIR/$1.id value
    if [[ ! -e $path ]]; then
        value=$(od -An -N7 -tx1 /dev/urandom | tr -d '[:space:]') || die 'Cannot generate firewall ID'
        printf '%s\n' "$value" > "$path" || die 'Cannot store firewall ID'
    fi
    IFS= read -r value < "$path" || die 'Cannot read firewall ID'
    [[ $value =~ ^[0-9a-f]{14}$ ]] || die 'Invalid firewall ID'
    printf 'as%s\n' "$value"
}

_as_entries() {
    firewall-cmd "$@" --get-entries | awk '{for(i=1;i<=NF;i++) print $i}' | sort -u > "$work/current" || die 'Cannot inspect ipset'
}

_as_set() {
    local name=$1 wanted=$2 family=$3 match=$4 target=$5 prev=$STATE_DIR/$1.owned
    local net=inet rule mode
    [[ $family == 4 ]] || net=inet6
    rule="rule family=\"ipv$family\" $match ipset=\"$name\" drop"
    if [[ $DRY_RUN == 1 ]]; then
        [[ -s $wanted ]] || return 0
        printf 'firewall-cmd --permanent --new-ipset=%s --type=hash:net --family=%s --option=maxelem=1048576\n' "$name" "$net"
        printf 'firewall-cmd --permanent --ipset=%s --add-entries-from-file=%q\n' "$name" "$wanted"
        printf "firewall-cmd --permanent %s --add-rich-rule='%s'\n" "$target" "$rule"
        return 0
    fi
    if [[ " $persistent " != *" $name "* ]]; then
        [[ " $running " != *" $name "* && ! -e $prev ]] || die "Missing permanent set: $name"
        [[ -s $wanted ]] || return 0
        firewall-cmd --permanent --new-ipset="$name" --type=hash:net --family="$net" --option=maxelem=1048576 || die "Cannot create $name"
        : > "$prev" || die 'Cannot record set ownership'
    fi
    [[ -f $prev ]] || die "Unowned ipset: $name"
    # Check BOTH views first; do not adopt foreign entries even in a named set.
    for mode in permanent runtime; do
        if [[ $mode == permanent ]]; then set -- --permanent
        elif [[ " $running " == *" $name "* ]]; then set --
        else activation_needed=1; continue; fi
        _as_entries "$@" --ipset="$name"
        comm -23 "$work/current" "$prev" > "$work/foreign" || die 'Cannot check set ownership'
        [[ ! -s $work/foreign ]] || die "Untracked entries in $name ($mode); inspect before retrying"
        comm -23 "$work/current" "$wanted" > "$work/$mode.del" || die 'Cannot compare ipset'
        comm -13 "$work/current" "$wanted" > "$work/$mode.add" || die 'Cannot compare ipset'
    done
    for mode in permanent runtime; do
        if [[ $mode == permanent ]]; then set -- --permanent
        elif [[ " $running " == *" $name "* ]]; then set --
        else continue; fi
        if [[ -s $work/$mode.del ]]; then
            firewall-cmd "$@" --ipset="$name" --remove-entries-from-file="$work/$mode.del" || die "Cannot prune $name"
        fi
        if [[ -s $work/$mode.add ]]; then
            firewall-cmd "$@" --ipset="$name" --add-entries-from-file="$work/$mode.add" || die "Cannot populate $name"
        fi
        _as_entries "$@" --ipset="$name"
        cmp -s "$work/current" "$wanted" || die "Incomplete ipset update: $name"
        [[ -s $wanted ]] || continue
        if [[ $mode == runtime && $match == destination && $policy_live == 0 ]]; then continue; fi
        if firewall-cmd "$@" "$target" --query-rich-rule="$rule" >/dev/null; then continue; else
            [[ $? == 1 ]] || die "Cannot inspect rules for $name"
            firewall-cmd "$@" "$target" --add-rich-rule="$rule" || die "Cannot attach $name"
        fi
    done
    cp "$wanted" "$prev.new" || die 'Cannot stage ipset ownership'
    mv -f "$prev.new" "$prev" || die 'Cannot save ipset ownership'
}

_as_scope() {
    local ingress egress
    ingress=$(firewall-cmd "$@" --list-ingress-zones) || die 'Cannot inspect ingress zones'
    egress=$(firewall-cmd "$@" --list-egress-zones) || die 'Cannot inspect egress zones'
    [[ $ingress == HOST && $egress == "$FIREWALLD_ZONE" ]] || die 'Unexpected egress policy scope'
}

zone_sync() {
    local LC_ALL=C id=asEXAMPLE persistent running policies activation_needed=0 policy_live=0 family
    export LC_ALL
    if [[ $DRY_RUN == 0 ]]; then
        id=$(_as_id firewalld) || die 'No firewalld ID'
        persistent=$(firewall-cmd --permanent --get-ipsets) || die 'Cannot list permanent ipsets'
        running=$(firewall-cmd --get-ipsets) || die 'Cannot list runtime ipsets'
    fi
    if [[ $EGF == 1 && -s ${2:-$1} ]]; then
        if [[ $DRY_RUN == 1 ]]; then
            printf 'firewall-cmd --permanent --new-policy=%s\n' "$id"
            printf 'firewall-cmd --permanent --policy=%s --add-ingress-zone=HOST --add-egress-zone=%s\n' "$id" "$FIREWALLD_ZONE"
        else
            policies=$(firewall-cmd --permanent --get-policies) || die 'Cannot list permanent policies'
            if [[ " $policies " != *" $id "* ]]; then
                firewall-cmd --permanent --new-policy="$id" || die 'Cannot create egress policy'
                : > "$STATE_DIR/$id.policy" || die 'Cannot record egress policy'
                firewall-cmd --permanent --policy="$id" --add-ingress-zone=HOST || die 'Cannot bind HOST'
                firewall-cmd --permanent --policy="$id" --add-egress-zone="$FIREWALLD_ZONE" || die "Cannot bind $FIREWALLD_ZONE"
            fi
            [[ -f $STATE_DIR/$id.policy ]] || die 'Unowned egress policy'
            policies=$(firewall-cmd --get-policies) || die 'Cannot list runtime policies'
            _as_scope --permanent --policy="$id"
            if [[ " $policies " == *" $id "* ]]; then
                _as_scope --policy="$id"
                policy_live=1
            else activation_needed=1; fi
        fi
    fi
    : > "$work/empty"
    for family in 4 6; do
        awk -v f="$family" 'NF && (index($0,":")?6:4)==f {print}' "$1" | sort -u > "$work/feed$family" || die 'Cannot split feed'
        _as_set "${id}i$family" "$work/feed$family" "$family" source --zone="$FIREWALLD_ZONE"
        if [[ $EGF == 1 ]]; then
            awk -v f="$family" 'NF && (index($0,":")?6:4)==f {print}' "${2:-$1}" | sort -u > "$work/out$family" || die 'Cannot split egress feed'
            _as_set "${id}o$family" "$work/out$family" "$family" destination --policy="$id"
        else
            _as_set "${id}o$family" "$work/empty" "$family" destination --policy="$id"
        fi
    done
    [[ $activation_needed == 0 ]] || die 'Permanent firewalld changes staged, not fully live. Arrange an operator reload/restart, then rerun.'
}

# UFW: requires active English numbered output, comment and prepend support.
# Match tag AND entire rule. Never delete by specification (comments optional).
ufw_sync() {
    local LC_ALL=C tag=asEXAMPLE ip dir num line
    export LC_ALL
    if [[ $DRY_RUN == 1 ]]; then
        while IFS= read -r ip || [[ -n $ip ]]; do
            printf 'ufw prepend deny in from %s comment %s\n' "$ip" "$tag"
        done < "$1"
        if [[ $EGF == 1 ]]; then
            while IFS= read -r ip || [[ -n $ip ]]; do
                printf 'ufw prepend deny out to %s comment %s\n' "$ip" "$tag"
            done < "${2:-$1}"
        fi
        return 0
    fi
    tag=$(_as_id ufw) || die 'No UFW ID'
    ufw status numbered > "$work/status" || die 'Cannot inspect UFW'
    grep -qx 'Status: active' "$work/status" || die 'UFW inactive or unknown output'
    cat "${2:-$1}" > "$work/ufw.out" || die 'Cannot read UFW egress list'
    awk -v tag="$tag" -v out="$EGF" '
        function canon(ip) { if(index(ip,":")) sub(/\/128$/, "", ip); else sub(/\/32$/, "", ip); return ip }
        FILENAME==ARGV[1] { if(NF) want["in",canon($0)]=1; next }
        FILENAME==ARGV[2] { if(NF && out) want["out",canon($0)]=1; next }
        /^\[/ {
            n++
            if (!sub("^\\[ *" n "\\] +", "")) exit 1
            owned=(index($0,"#") && substr($0,index($0,"#"))=="# " tag)
            sub(/ +#.*/, ""); gsub(/ \(v6\)/, "")
            if ($1=="Anywhere" && $3!="OUT" && $3!="FWD") { d="in"; a=($3=="IN"?$4:$3) }
            else if ($NF=="Anywhere" && $3=="OUT") { d="out"; a=$1 }
            else next
            a=canon(a); found[d,a]=1
            if (owned && a~/^[0-9a-fA-F.:\/]+$/ && $2=="DENY" && (NF==3 || (NF==4 && $3==toupper(d))) && !want[d,a]) del[n]=1
            next
        }
        NF && !/^Status: active$/ && !/^ *To +Action +From *$/ && !/^ *-- +------ +---- *$/ {exit 1}
        END {
            for (i=n;i>0;i--) if(del[i]) print "del",i
            for (k in want) if(want[k] && !found[k]) {split(k,p,SUBSEP); print p[1],p[2]}
        }' "$1" "$work/ufw.out" "$work/status" > "$work/plan" || die 'Cannot plan UFW update'
    while read -r dir ip; do
        case $dir in
            del) num=$ip
                 line=$(grep -E "^\\[ *$num\\] " "$work/status") || die 'Unknown UFW rule number'
                 ufw status numbered > "$work/now" || die 'Cannot recheck UFW'
                 grep -Fxq -- "$line" "$work/now" || die 'UFW numbering changed'
                 ufw --force delete "$num" || die 'Cannot expire UFW rule' ;;
            in)  ufw prepend deny in from "$ip" comment "$tag" || die 'Cannot add UFW ingress rule' ;;
            out) ufw prepend deny out to "$ip" comment "$tag" || die 'Cannot add UFW egress rule' ;;
        esac
    done < "$work/plan"
}

# Keep the system PF ruleset under administrator control. A dedicated anchor
# must already be reachable; never reload pf.conf as part of a feed update.
pf_sync() {
    local out=${2-$1}
    {
        echo 'table <autosecure_bad_hosts> persist'
        if (( EGF )); then echo 'table <autosecure_bad_dst> persist'; fi
        echo 'block in quick from <autosecure_bad_hosts> to any'
        if (( EGF )); then echo 'block out quick from any to <autosecure_bad_dst>'; fi
    } > "$work/anchor"
    if (( DRY_RUN )); then
        printf '# pfctl -a %s -f (anchor rules)\n' "$PF_ANCHOR"
        cat "$work/anchor"
        printf '# pfctl -a %s -t autosecure_bad_hosts -T replace (entries)\n' "$PF_ANCHOR"
        cat "$1"
        if (( EGF )); then
            printf '# pfctl -a %s -t autosecure_bad_dst -T replace (entries)\n' "$PF_ANCHOR"
            cat "$out"
        fi
        return
    fi
    pfctl -s info | grep 'Status: Enabled' >/dev/null || die 'enable PF before applying'
    pfctl -sr | grep -F "anchor \"$PF_ANCHOR\"" >/dev/null || die 'configure the dedicated PF anchor first; see README'
    pfctl -a "$PF_ANCHOR" -nf "$work/anchor"
    pfctl -a "$PF_ANCHOR" -f "$work/anchor"
    if (( EGF )); then pfctl -a "$PF_ANCHOR" -t autosecure_bad_dst -T replace -f "$out"; fi
    pfctl -a "$PF_ANCHOR" -t autosecure_bad_hosts -T replace -f "$1"
}

csf_sync() {
    local file=$CSF_DENY_FILE out=${2-$1} warning=''
    # Plain csf.deny entries can block in both directions. Never promote a
    # source-only feed; withdraw old managed entries when egress is disabled.
    if (( ! EGF )); then
        warning='CSF cannot enforce inbound-only filtering; EGF=0 clears the managed block'
    elif (( $# > 1 )); then
        warning='CSF applies only bidirectional feeds; inbound-only feeds are skipped'
    fi
    if [[ -n $warning ]]; then
        printf 'autosecure: warning: %s\n' "$warning" >&2
        if (( DRY_RUN )); then printf '# warning: %s\n' "$warning"; fi
    fi
    {
        echo '# BEGIN AUTOSECURE'
        if (( EGF )); then awk '{print $0,"# autosecure"}' "$out"; fi
        echo '# END AUTOSECURE'
    } > "$work/block"
    if (( DRY_RUN )); then cat "$work/block"; echo 'would run: csf -r'; return; fi
    [[ -f $file && ! -L $file ]] || die 'expected a regular CSF deny file'
    cp -p "$file" "$work/original"
    # A missing end marker must never consume the rest of the operator file.
    awk '
        /^# BEGIN AUTOSECURE$/ { if (seen++) exit 1; active=1; next }
        /^# END AUTOSECURE$/ { if(!active) exit 1; active=0; next }
        !active {print}
        END {if(active) exit 1}
    ' "$work/original" > "$work/other" || die 'invalid CSF block delimiters'
    pending=$(mktemp "$file.XXXXXXXX")
    cp -p "$file" "$pending"
    cat "$work/other" "$work/block" > "$pending"
    cmp -s "$file" "$work/original" || die 'CSF file changed during refresh'
    mv -f "$pending" "$file"; pending=''
    if ! csf -r; then
        cp -p "$work/original" "$file"
        die 'CSF reload failed; restored original deny file'
    fi
}

ipfw_sync() {
    local name=$IPFW_TABLE num=$IPFW_RULE_NUM out=${2-$1} dst=$IPFW_TABLE
    local inbound="deny ip from table($name) to any in" outbound legacy
    local table stage addr entries refs missing=''
    local tables=("$name")
    # Preserve the single-table API only for legacy single-list callers.
    if (( $# > 1 && EGF )); then
        dst=${name}_out
        tables+=("$dst")
    fi
    [[ $name != all && ${#dst} -lt 64 ]] || die 'invalid or oversized ipfw table name'
    legacy="deny ip from any to table($name) out"
    outbound="deny ip from any to table($dst) out"
    if (( ! DRY_RUN )); then
        # FreeBSD permits duplicate numbers. Reject mixed slots, duplicate
        # rules and references outside our slot before touching either table.
        ipfw list > "$work/ipfw.rules" || die 'cannot inspect ipfw rules'
        awk -v n="$num" -v src="$name" -v dst="$dst" -v egf="$EGF" \
            -v ingress="$inbound" -v egress="$outbound" -v old="$legacy" -v separate="deny ip from any to table(${name}_out) out" '
            $1+0==n {
                $1=""; sub(/^ /, "")
                if (($0==old || $0==separate) && (!egf || $0!=egress)) exit 3
                if ($0==ingress && !seen_in++) {print; next}
                if (egf && $0==egress && !seen_out++) {print; next}
                exit 1
            }
            $0 ~ ("table\\((" src "|" dst ")[,)]") ||
            $0 ~ ("lookup [^ ]+ (" src "|" dst ")( |$)") {exit 1}
            END {if (seen_out && !seen_in) exit 1}
        ' "$work/ipfw.rules" > "$work/slot" || {
            if [[ $? == 3 ]]; then die 'remove old ipfw outbound rule explicitly first'; fi
            die 'ipfw rule number or table already in use'
        }
        for table in "${tables[@]}"; do
            if ipfw table "$table" info > "$work/ipfw.info" 2>/dev/null; then
                refs=$(grep -Fc "table($table)" "$work/slot") || die 'ipfw table exists without matching feed rules'
                awk -v expected="$refs" '$1=="references:" && $2+0!=expected {exit 1}' "$work/ipfw.info" || die 'ipfw table has other references'
            else
                missing="$missing $table "
            fi
        done
    fi
    for table in "${tables[@]}"; do
        stage="as_$$_$RANDOM"
        [[ $stage != "$name" && $stage != "$dst" ]] || die 'ipfw staging name collision'
        if [[ $table == "$name" ]]; then entries=$1; else entries=$out; fi
        if (( DRY_RUN )); then
            printf 'ipfw table %s create type addr\n' "$stage"
            awk -v t="$stage" '{print "ipfw table",t,"add",$0}' "$entries"
            printf 'ipfw table %s swap %s\nipfw table %s destroy\n' "$stage" "$table" "$stage"
        else
            if [[ $missing == *" $table "* ]]; then
                ipfw table "$table" create type addr || die 'cannot create ipfw table'
            fi
            ipfw table "$stage" create type addr || die 'cannot create ipfw staging table'
            while IFS= read -r addr; do
                if ! ipfw table "$stage" add "$addr" >/dev/null; then
                    ipfw table "$stage" destroy; die 'failed to prepare ipfw table'
                fi
            done < "$entries"
            if ! ipfw table "$stage" swap "$table"; then
                ipfw table "$stage" destroy; die 'ipfw swap failed'
            fi
            ipfw table "$stage" destroy
        fi
    done
    if (( DRY_RUN )); then
        printf '# if absent: ipfw -q add %s %s\n' "$num" "$inbound"
        if (( EGF )); then printf '# if absent: ipfw -q add %s %s\n' "$num" "$outbound"; fi
        return
    fi
    if [[ ! -s $work/slot ]]; then ipfw -q add "$num" deny ip from "table($name)" to any in; fi
    if (( EGF )) && ! grep -Fxq "$outbound" "$work/slot"; then
        ipfw -q add "$num" deny ip from any to "table($dst)" out
    fi
}

refresh() {
    case $FIREWALL_BACKEND in
        nft) nft_sync "$@" ;;
        iptables) xt_sync "$@" ;;
        firewalld|ufw)
            networks zones "$work" "$1" "${2:-$1}"
            if [[ $FIREWALL_BACKEND == ufw ]]; then ufw_sync "$work/canonical" "$work/egress"; else zone_sync "$work/canonical" "$work/egress"; fi ;;
        pf) pf_sync "$@" ;;
        ipfw) ipfw_sync "$@" ;;
        csf) csf_sync "$@" ;;
        *) die 'no firewall selected' ;;
    esac
}
entry_counts() {
    awk '/:/ {v6++} END {print NR, NR-v6, v6+0}' "$1"
}
preview() {
    local dest=$DRY_RUN_OUTPUT total v4 v6
    read -r total v4 v6 < <(entry_counts "$1")
    if [[ -z $dest ]]; then dest=$(mktemp "${TMPDIR:-/tmp}/autosecure-preview.XXXXXXXX"); fi
    {
        printf 'AUTOSECURE DRY RUN\ngenerated_at: %s\nbackend: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$FIREWALL_BACKEND"
        printf 'entries_total: %s\nentries_v4: %s\nentries_v6: %s\n' "$total" "$v4" "$v6"
        printf 'rule_position: %s\nipv6_enable: %s\nipset_enable: %s\negf: %s\n\n' "$RULE_POSITION" "$IPV6_ENABLE" "$IPSET_ENABLE" "$EGF"
        if [[ -n ${2:-} ]]; then printf 'outbound_entries: %s\n' "$(awk 'END {print NR}' "$2")"; fi
        if [[ -s $work/cins ]]; then
            printf '# CINS report only, not firewall rules\n'
            awk '{print "# CINS",$0}' "$work/cins"
        fi
        if (( DIFF )); then history_command diff || die 'cannot compare policies'; fi
        refresh "$@"
    } > "$dest"
    notice "Dry-run report written to $dest"
    notice 'No firewall changes were applied.'
    notice "Completed using backend: $FIREWALL_BACKEND (dry-run)."
    printf '%s\n' "$dest"
}
cleanup() {
    if [[ -n $snapshot ]]; then rm -f -- "$snapshot"; fi
    if [[ -n $pending ]]; then rm -f -- "$pending"; fi
    if [[ -n $work ]]; then rm -rf -- "$work"; fi
    if [[ -n $lock ]]; then rm -f -- "$lock/pid"; rmdir "$lock"; fi
    if [[ -n $lock_file ]]; then exec 9>&-; fi
}
run() {
    case ${1:-} in
        rollback) [[ $# == 1 ]] || die 'usage: autosecure rollback'; ROLLBACK=1; shift ;;
        why)
            [[ $# == 2 ]] || die 'usage: autosecure why <ip>'
            export LC_ALL=C
            command -v python3 >/dev/null || die 'install Python 3 for network processing'
            history_command why "$2"
            return ;;
        status)
            [[ $# == 1 || ( $# == 2 && $2 == --json ) ]] || die 'usage: autosecure status [--json]'
            if [[ $# == 2 ]]; then show_status json; else show_status text; fi
            return ;;
    esac
    while (( $# )); do
        case $1 in
            -h|--help) _print_help; return ;;
            -V|--version) printf 'autosecure %s\n' "${AUTOSECURE_VERSION:-dev}"; return ;;
            --diff) DIFF=1 ;;
            -q) QUIET=1 ;;
            -n|--dry-run) DRY_RUN=1 ;;
            -o|--dry-run-output) [[ -n ${2:-} ]] || die 'missing preview path'; DRY_RUN_OUTPUT=$2; DRY_RUN=1; shift ;;
            *) die 'invalid option; try --help' ;;
        esac
        shift
    done
    export LC_ALL=C
    umask 077
    _validate_settings
    (( ! DIFF || DRY_RUN )) || die '--diff requires --dry-run'
    if (( ! DRY_RUN && EUID != 0 )); then die 'use root for apply or --dry-run for preview'; fi
    (( ROLLBACK )) || command -v curl >/dev/null || command -v wget >/dev/null || die 'install curl or wget'
    command -v python3 >/dev/null || die 'install Python 3 for network processing'
    (( ROLLBACK )) || command -v jq >/dev/null || die 'install jq for Spamhaus DROP JSON'
    choose_backend
    if (( ROLLBACK )) && [[ $FIREWALL_BACKEND != nft ]]; then die 'rollback requires nft'; fi
    if (( ! QUIET )) && [[ -t 2 ]]; then _print_startup_header >&2; fi
    notice "Firewall backend: $FIREWALL_BACKEND"
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    if (( ! DRY_RUN )); then
        mkdir -p "$STATE_DIR"
        if command -v flock >/dev/null; then
            exec 9>"$STATE_DIR/refresh.lockfile" || die 'cannot open refresh lock'
            flock -n 9 || die 'another refresh may be running'
            lock_file=$STATE_DIR/refresh.lockfile
        else
            mkdir "$STATE_DIR/refresh.lock" || die 'another refresh may be running'
            lock=$STATE_DIR/refresh.lock
            printf '%s\n' "$$" > "$lock/pid" || true
        fi
    fi
    work=$(mktemp -d "${TMPDIR:-/tmp}/autosecure.XXXXXXXX")
    if (( ! ROLLBACK )); then collect; fi
    if (( DRY_RUN )); then preview "$work/list" "$work/outbound"; return; fi
    apply_policy
    if (( ROLLBACK )); then notice "Restored the previous nftables feed sets."; fi
    local total v4 v6
    read -r total v4 v6 < <(entry_counts "$work/list")
    notice "[$FIREWALL_BACKEND] Applied feed (entries: total=$total, ipv4=$v4, ipv6=$v6)."
    notice "Completed using backend: $FIREWALL_BACKEND."
}
if [[ ${BASH_SOURCE[0]:-$0} == "$0" ]]; then run "$@"; fi
