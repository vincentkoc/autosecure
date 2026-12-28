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
AUTOSECURE_EXTRA_FEEDS=${AUTOSECURE_EXTRA_FEEDS:-${EXTRA_FEEDS:-}}
CSF_DENY_FILE=${AUTOSECURE_CSF_DENY_FILE:-${CSF_DENY_FILE:-/etc/csf/csf.deny}}
IPFW_TABLE=${AUTOSECURE_IPFW_TABLE:-${IPFW_TABLE:-autosecure}}
IPFW_RULE_NUM=${AUTOSECURE_IPFW_RULE_NUM:-${IPFW_RULE_NUM:-100}}
PF_ANCHOR=${PF_ANCHOR:-autosecure}
NFT_TABLE=${NFT_TABLE:-autosecure}
DRY_RUN=0 QUIET=0 DRY_RUN_OUTPUT='' work='' lock='' pending=''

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
    _print_banner
    printf '🔑 autosecure - made with love by Vincent Koc\n'
    printf '\n'
}

_print_help() {
    _print_startup_header
    cat <<'EOF'
Usage: autosecure.sh [options]

Options:
  -q              Quiet mode (cron-friendly).
  -n, --dry-run   Generate rules preview only; do not apply firewall changes.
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
  AUTOSECURE_EXTRA_FEEDS=<url1,url2,...>
  AUTOSECURE_EGF=0|1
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
    local flag id
    for flag in "$IPV6_ENABLE" "$IPSET_ENABLE" "$EGF"; do
        [[ $flag == 0 || $flag == 1 ]] || die 'expected 0 or 1 for boolean options'
    done
    for id in "$NFT_TABLE" "$IPFW_TABLE" "$PF_ANCHOR"; do
        [[ $id =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die 'invalid table or anchor name'
    done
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
feed_sources() {
    cat <<'FEEDS'
https://www.spamhaus.org/drop/drop.txt
https://www.spamhaus.org/drop/dropv6.txt
https://feeds.dshield.org/block.txt
https://rules.emergingthreats.net/blockrules/compromised-ips.txt
https://lists.blocklist.de/lists/strongips.txt
https://www.binarydefense.com/banlist.txt
https://blocklist.greensnow.co/greensnow.txt
https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt
FEEDS
    _parse_extra_feeds
}
fetch_feed() {
    if command -v curl >/dev/null; then
        curl -q -fsSL --proto '=https' --max-time 45 --retry 1 -o "$2" -- "$1"
    else
        wget -q --https-only -T 45 -t 2 -O "$2" -- "$1"
    fi
}
collect() {
    local src i=0 label collected unique
    feed_sources > "$work/sources"
    notice "Feed sources configured: $(awk 'END {print NR}' "$work/sources")"
    : > "$work/raw"
    while IFS= read -r src; do
        i=$((i+1))
        [[ $src == https://* ]] || die "feed $i must use HTTPS"
        # Custom feed paths or query strings may be private. Only display built-ins.
        label='custom feed'
        if (( i <= 8 )); then label=${src#https://}; label=${label#www.}; fi
        notice "[$i] Downloading $label"
        if ! fetch_feed "$src" "$work/download"; then notice "[$i] Download failed. Skipping this source."; continue; fi
        notice "[$i] Parsing hosts in $label..."
        case $src in
            https://feeds.dshield.org/block.txt) _parse_dshield_file "$work/download" "$work/stats" ;;
            *) _parse_static_blocklist_file "$work/download" "$work/stats" ;;
        esac >> "$work/raw"
        notice "[$i] Stats: $(<"$work/stats")"
    done < "$work/sources"
    sort -u "$work/raw" > "$work/fresh"
    collected=$(awk 'END {print NR}' "$work/raw")
    unique=$(awk 'END {print NR}' "$work/fresh")
    notice "Feed summary: collected=$collected, unique=$unique, deduped=$((collected - unique))"
    if [[ -s $work/fresh ]]; then
        filter_family "$work/fresh" > "$work/list"
    else
        : > "$work/list"
    fi
    if [[ ! -s $work/list ]]; then
        [[ -s $STATE_DIR/blocked_ips.txt ]] || die 'no usable feeds or cache; firewall unchanged'
        _parse_static_blocklist_file "$STATE_DIR/blocked_ips.txt" | filter_family - > "$work/list"
        [[ -s $work/list ]] || die 'no valid cached entries for selected families'
        notice 'using previous cache'
        : > "$work/fresh"
    fi
}
filter_family() { awk -v six="$IPV6_ENABLE" 'six || !/:/' "$1"; }

# nft owns four sets, not the surrounding table. Base chains are created
# once. Emptying the two destination sets disables egress without touching
# the hooks. Never issue a table/chain flush, even on initial installation.
nft_plan() {
    local table="inet $NFT_TABLE" key family hook dir field proto
    if [[ $2 != refresh ]]; then
        if [[ $2 == install ]]; then printf 'create table %s\n' "$table"; fi
        for hook in input forward output; do
            printf 'create chain %s as_%s { type filter hook %s priority 0; policy accept; }\n' "$table" "$hook" "$hook"
        done
    fi
    for family in 4 6; do
        proto=ip; if [[ $family == 6 ]]; then proto=ip6; fi
        for dir in src dst; do
            key="as_${dir}${family}"
            if [[ $2 != refresh ]]; then
                printf 'create set %s %s { type ipv%s_addr; flags interval; auto-merge; comment "autosecure:feed:v1"; }\n' "$table" "$key" "$family"
                for hook in input forward output; do
                    if [[ $hook == output ]]; then
                        [[ $dir == dst ]] || continue; field=daddr
                    else
                        [[ $dir == src ]] || continue; field=saddr
                    fi
                    printf 'add rule %s as_%s %s %s @%s counter drop comment "autosecure:feed:v1"\n' "$table" "$hook" "$proto" "$field" "$key"
                done
            else
                printf 'flush set %s %s\n' "$table" "$key"
            fi
            if [[ $dir == dst && $EGF == 0 ]]; then continue; fi
            awk -v six="$family" -v target="$table $key" '
                (index($0, ":") ? 6 : 4) == six {
                    if (!n) printf "add element %s { ",target
                    printf "%s%s", n ? ", " : "", $0
                    if (++n == 512) { print " }"; n=0 }
                }
                END { if(n) print " }" }
            ' "$1"
        done
    done
}
nft_sync() {
    local nft_action=install name
    if (( DRY_RUN )); then
        printf '# Initial installation (no state probed)\n'; nft_plan "$1" install
        printf '# Subsequent refresh instead of installation\n'; nft_plan "$1" refresh
        return
    fi
    nft list tables > "$work/tables"
    if grep -Fxq "table inet $NFT_TABLE" "$work/tables"; then
        nft_action=attach
        nft -t list table inet "$NFT_TABLE" > "$work/current"
        if grep -Eq '^[[:space:]]*flags .*dormant' "$work/current"; then
            die 'refusing to activate a dormant nft table'
        fi
        if grep -Eq '^[[:space:]]*set bad_ipv[46][[:space:]]' "$work/current"; then
            die 'legacy or ambiguous nft sets present; see README migration before applying'
        fi
        if grep -Eq '^[[:space:]]*(set as_(src|dst)[46]|chain as_(input|output|forward))[[:space:]]' "$work/current"; then
            nft_action=refresh
            for name in as_src4 as_dst4 as_src6 as_dst6; do
                nft -t list set inet "$NFT_TABLE" "$name" > "$work/set"
                grep -Eq '^[[:space:]]*comment "autosecure:feed:v1";?[[:space:]]*$' "$work/set" || die "unowned nft set: $name"
            done
            for name in input output forward; do
                nft list chain inet "$NFT_TABLE" "as_$name" > "$work/chain"
                verify_hook "$name" "$work/chain"
            done
        fi
    fi
    nft_plan "$1" "$nft_action" > "$work/transaction"
    nft -f "$work/transaction"
}
verify_hook() {
    local dir=src addr=saddr proto=ip v
    if [[ $1 == output ]]; then dir=dst; addr=daddr; fi
    grep -Fq "type filter hook $1 " "$2" || die "missing $1 hook"
    for v in 4 6; do
        if [[ $v == 6 ]]; then proto=ip6; fi
        grep -Eq "$proto $addr @as_$dir$v .*drop comment \"autosecure:feed:v1\"" "$2" || die "missing $1 IPv$v feed rule"
    done
}


# Only bare jumps are ours. Repair duplicates at the first jump's original
# position, deleting by exact spec (never by a potentially stale rule number).
_xt_hooks() {
    awk -v pos="$RULE_POSITION" -v out="$EGF" '
        $1 == "-A" {
            n[$2]++
            if (NF == 4 && $3 == "-j" && $4 == target[$2] && !count[$2]++)
                first[$2] = n[$2]
        }
        function hook(chain, enabled,    jump,i) {
            jump = " -j " target[chain]
            if (enabled && count[chain] == 1) return
            for (i = 0; i < count[chain]; i++) print "-D " chain jump
            if (!enabled) return
            if (count[chain]) print "-I " chain " " first[chain] jump
            else if (pos == "top") print "-I " chain " 1" jump
            else print "-A " chain jump
        }
        BEGIN { target["INPUT"] = "Autosecure"; target["FORWARD"] = "Autosecure"; target["OUTPUT"] = "Autosecure" }
        END { hook("INPUT", 1); hook("FORWARD", 1); hook("OUTPUT", out) }
    '
}

_xt_family() {
    local feed=$1 v=$2 xt=iptables family=inet live=AutosecureV$2
    : "${work:?private work directory required}"
    local hooks=$work/xt.hooks rules=$work/xt.rules batch=$work/xt.set
    local stage=${live}_$$_$RANDOM
    if [[ $v == 6 ]]; then xt=ip6tables; family=inet6; fi
    local -a spec=(hash:net family "$family" maxelem 1048576)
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
    _xt_hooks < "$hooks" >> "$rules" || die 'Cannot plan hooks'
    if [[ $IPSET_ENABLE == 1 ]]; then
        awk -v v="$v" -v stage="$stage" '
            NF && (index($0, ":") ? 6 : 4) == v {
                print "add",stage,$0
            }
        ' < "$feed" > "$batch" || die "Cannot prepare $live"
        printf '%s\n' "-A Autosecure -m set --match-set $live src -j AutosecureAct" >> "$rules" || die 'Cannot write inbound rule'
        if [[ $EGF == 1 ]]; then
            printf '%s\n' "-A Autosecure -m set --match-set $live dst -j AutosecureAct" >> "$rules" || die 'Cannot write outbound rule'
        fi
    else
        awk -v v="$v" -v out="$EGF" '
            NF && (index($0, ":") ? 6 : 4) == v {
                print "-A Autosecure -s", $0, "-j AutosecureAct"
                if (out) print "-A Autosecure -d", $0, "-j AutosecureAct"
            }
        ' < "$feed" >> "$rules" || die "Cannot build $xt rules"
    fi
    printf '%s\n' '-A AutosecureAct -m limit --limit 3/minute -j LOG --log-prefix "[AUTOSECURE BLOCK] "' '-A AutosecureAct -j DROP' >> "$rules"
    printf 'COMMIT\n' >> "$rules" || die 'Cannot finish rules'

    if [[ $DRY_RUN == 1 ]]; then
        local IFS=' '
        if [[ $IPSET_ENABLE == 1 ]]; then
            printf 'ipset create %s %s\n' "$stage" "${spec[*]}"
            printf "ipset -exist restore <<'SETS'\n"
            cat "$batch"
            printf 'SETS\nipset -exist create %s %s\n' "$live" "${spec[*]}"
            printf 'ipset swap %s %s\n' "$stage" "$live"
        fi
        printf "%s-restore --noflush -w %s <<'RULES'\n" "$xt" "$XTABLES_WAIT"
        cat "$rules"
        printf 'RULES\n'
        if [[ $IPSET_ENABLE == 1 ]]; then printf 'ipset destroy %s\n' "$stage"; fi
        return 0
    fi

    if [[ $IPSET_ENABLE == 1 ]]; then
        # Exclusive create: never clean up a colliding or pre-existing staging set.
        ipset create "$stage" "${spec[@]}" || die "Cannot create $stage"
        if ! ipset -exist restore < "$batch" || ! ipset -exist create "$live" "${spec[@]}" ||
           ! ipset swap "$stage" "$live"; then
            ipset destroy "$stage" || die "Update failed; could not clean up $stage"
            die "Cannot update $live"
        fi
    fi
    if ! "$xt-restore" --noflush -w "$XTABLES_WAIT" < "$rules"; then
        if [[ $IPSET_ENABLE == 1 ]]; then
            ipset swap "$stage" "$live" || die "$xt restore and rollback failed; old set retained as $stage"
            ipset destroy "$stage" || die "$xt restore failed; could not clean up $stage"
        fi
        die "$xt restore failed"
    fi
    if [[ $IPSET_ENABLE == 1 ]]; then
        ipset destroy "$stage" || die "$xt committed; could not clean up $stage"
    fi
}

# Caller supplies validated numeric addresses, a private work dir and the state lock.
xt_sync() {
    _xt_family "$1" 4
    if [[ $IPV6_ENABLE == 1 ]]; then _xt_family "$1" 6; fi
}

# firewalld rejects overlapping networks. Both zone backends use Python's
# standard library for canonical membership (including IPv6 and host masks).
canonical_networks() {
    python3 - "$1" <<'PYTHON'
import ipaddress as ip, sys
families = {4: [], 6: []}
with open(sys.argv[1], encoding="ascii") as feed:
    for line in feed:
        net = ip.ip_network(line.strip(), strict=False)
        families[net.version].append(net)
for group in families.values():
    for net in ip.collapse_addresses(group):
        if net.prefixlen == 0:
            sys.exit("refusing a default route")
        print(net.network_address if net.num_addresses == 1 else net)
PYTHON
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
    [[ $ingress == HOST && $egress == public ]] || die 'Unexpected egress policy scope'
}

zone_sync() {
    local LC_ALL=C id=asEXAMPLE persistent running policies activation_needed=0 policy_live=0 family
    export LC_ALL
    if [[ $DRY_RUN == 0 ]]; then
        id=$(_as_id firewalld) || die 'No firewalld ID'
        persistent=$(firewall-cmd --permanent --get-ipsets) || die 'Cannot list permanent ipsets'
        running=$(firewall-cmd --get-ipsets) || die 'Cannot list runtime ipsets'
    fi
    if [[ $EGF == 1 && -s $1 ]]; then
        if [[ $DRY_RUN == 1 ]]; then
            printf 'firewall-cmd --permanent --new-policy=%s\n' "$id"
            printf 'firewall-cmd --permanent --policy=%s --add-ingress-zone=HOST --add-egress-zone=public\n' "$id"
        else
            policies=$(firewall-cmd --permanent --get-policies) || die 'Cannot list permanent policies'
            if [[ " $policies " != *" $id "* ]]; then
                firewall-cmd --permanent --new-policy="$id" || die 'Cannot create egress policy'
                firewall-cmd --permanent --policy="$id" --add-ingress-zone=HOST || die 'Cannot bind HOST'
                firewall-cmd --permanent --policy="$id" --add-egress-zone=public || die 'Cannot bind public'
                : > "$STATE_DIR/$id.policy" || die 'Cannot record egress policy'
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
        _as_set "${id}i$family" "$work/feed$family" "$family" source --zone=public
        if [[ $EGF == 1 ]]; then
            _as_set "${id}o$family" "$work/feed$family" "$family" destination --policy="$id"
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
            if [[ $EGF == 1 ]]; then printf 'ufw prepend deny out to %s comment %s\n' "$ip" "$tag"; fi
        done < "$1"
        return 0
    fi
    tag=$(_as_id ufw) || die 'No UFW ID'
    ufw status numbered > "$work/status" || die 'Cannot inspect UFW'
    grep -qx 'Status: active' "$work/status" || die 'UFW inactive or unknown output'
    awk -v tag="$tag" -v out="$EGF" '
        function canon(ip) { if(index(ip,":")) sub(/\/128$/, "", ip); else sub(/\/32$/, "", ip); return ip }
        FILENAME==ARGV[1] { if(NF) { want["in",canon($0)]=1; if(out) want["out",canon($0)]=1 }; next }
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
        }' "$1" "$work/status" > "$work/plan" || die 'Cannot plan UFW update'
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
    {
        printf 'table <autosecure_bad_hosts> persist\nblock in quick from <autosecure_bad_hosts> to any\n'
        if (( EGF )); then printf 'block out quick from any to <autosecure_bad_hosts>\n'; fi
    } > "$work/anchor"
    if (( DRY_RUN )); then
        printf '# pfctl -a %s -f (anchor rules)\n' "$PF_ANCHOR"
        cat "$work/anchor"
        printf '# pfctl -a %s -t autosecure_bad_hosts -T replace (entries)\n' "$PF_ANCHOR"
        cat "$1"
        return
    fi
    pfctl -s info | grep 'Status: Enabled' >/dev/null || die 'enable PF before applying'
    pfctl -sr | grep -F "anchor \"$PF_ANCHOR\"" >/dev/null || die 'configure the dedicated PF anchor first; see README'
    pfctl -a "$PF_ANCHOR" -nf "$work/anchor"
    pfctl -a "$PF_ANCHOR" -f "$work/anchor"
    pfctl -a "$PF_ANCHOR" -t autosecure_bad_hosts -T replace -f "$1"
}

csf_sync() {
    local file=$CSF_DENY_FILE
    {
        echo '# BEGIN AUTOSECURE'
        awk '{print $0,"# autosecure"}' "$1"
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
    local name=$IPFW_TABLE num=$IPFW_RULE_NUM stage="as_$$_$RANDOM" addr
    local inbound="deny ip from table($name) to any in" outbound="deny ip from any to table($name) out"
    if (( DRY_RUN )); then
        printf 'ipfw table %s create type addr\n' "$stage"
        awk -v t="$stage" '{print "ipfw table",t,"add",$0}' "$1"
        printf 'ipfw table %s swap %s\nipfw table %s destroy\n' "$stage" "$name" "$stage"
        printf '# if absent: ipfw -q add %s %s\n' "$num" "$inbound"
        if (( EGF )); then printf '# if absent: ipfw -q add %s %s\n' "$num" "$outbound"; fi
        return
    fi
    # Numbers are not unique on FreeBSD. Never remove rules by number.
    ipfw list > "$work/ipfw.rules"
    awk -v n="$num" '$1+0==n { $1=""; sub(/^ /,""); print }' "$work/ipfw.rules" > "$work/slot"
    if [[ -s $work/slot ]]; then
        grep -Fxq "$inbound" "$work/slot" || die 'ipfw rule number already in use'
        if (( ! EGF )) && grep -Fxq "$outbound" "$work/slot"; then die 'remove old ipfw outbound rule explicitly first'; fi
    fi
    if ! ipfw table "$name" info >/dev/null 2>&1; then
        ipfw table "$name" create type addr
    elif [[ ! -s $work/slot ]]; then
        die 'ipfw table exists without matching feed rules'
    fi
    ipfw table "$stage" create type addr
    while IFS= read -r addr; do
        if ! ipfw table "$stage" add "$addr" >/dev/null; then
            ipfw table "$stage" destroy; die 'failed to prepare ipfw table'
        fi
    done < "$1"
    if ! ipfw table "$stage" swap "$name"; then
        ipfw table "$stage" destroy; die 'ipfw swap failed'
    fi
    ipfw table "$stage" destroy
    if [[ ! -s $work/slot ]]; then ipfw -q add "$num" deny ip from "table($name)" to any in; fi
    if (( EGF )) && ! grep -Fxq "$outbound" "$work/slot"; then
        ipfw -q add "$num" deny ip from any to "table($name)" out
    fi
}

refresh() {
    case $FIREWALL_BACKEND in
        nft) nft_sync "$1" ;;
        iptables) xt_sync "$1" ;;
        firewalld|ufw)
            canonical_networks "$1" > "$work/canonical"
            if [[ $FIREWALL_BACKEND == ufw ]]; then ufw_sync "$work/canonical"; else zone_sync "$work/canonical"; fi ;;
        pf) pf_sync "$1" ;;
        ipfw) ipfw_sync "$1" ;;
        csf) csf_sync "$1" ;;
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
        refresh "$1"
    } > "$dest"
    notice "Dry-run report written to $dest"
    notice 'No firewall changes were applied.'
    notice "Completed using backend: $FIREWALL_BACKEND (dry-run)."
    printf '%s\n' "$dest"
}
cleanup() {
    if [[ -n $pending ]]; then rm -f -- "$pending"; fi
    if [[ -n $work ]]; then rm -rf -- "$work"; fi
    if [[ -n $lock ]]; then rmdir "$lock"; fi
}
run() {
    while (( $# )); do
        case $1 in
            -h|--help) _print_help; return ;;
            -V|--version) printf 'autosecure %s\n' "${AUTOSECURE_VERSION:-dev}"; return ;;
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
    if (( ! DRY_RUN && EUID != 0 )); then die 'use root for apply or --dry-run for preview'; fi
    command -v curl >/dev/null || command -v wget >/dev/null || die 'install curl or wget'
    choose_backend
    if (( ! QUIET )) && [[ -t 2 ]]; then _print_startup_header >&2; fi
    notice "Firewall backend: $FIREWALL_BACKEND"
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    if (( ! DRY_RUN )); then
        mkdir -p "$STATE_DIR"
        mkdir "$STATE_DIR/refresh.lock" || die 'another refresh may be running'
        lock=$STATE_DIR/refresh.lock
    fi
    work=$(mktemp -d "${TMPDIR:-/tmp}/autosecure.XXXXXXXX")
    collect
    if (( DRY_RUN )); then preview "$work/list"; return; fi
    if (( QUIET )); then refresh "$work/list" >/dev/null; else refresh "$work/list"; fi
    if [[ -s $work/fresh ]]; then
        pending=$(mktemp "$STATE_DIR/cache.XXXXXXXX")
        cp "$work/fresh" "$pending"
        mv -f "$pending" "$STATE_DIR/blocked_ips.txt"; pending=''
    fi
    local total v4 v6
    read -r total v4 v6 < <(entry_counts "$work/list")
    notice "[$FIREWALL_BACKEND] Applied feed (entries: total=$total, ipv4=$v4, ipv6=$v6)."
    notice "Completed using backend: $FIREWALL_BACKEND."
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then run "$@"; fi
