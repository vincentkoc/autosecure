# Publish a list Autosecure can read

You don't need a plugin. Publish a complete snapshot over HTTPS, with one IPv4 or IPv6 address or network per line. Use this for **inbound, all-port** blocks only. A custom feed cannot express ports, outbound rules, actions, priorities or expiration times. CSF cannot enforce inbound-only feeds.

```text
# Example only: documentation addresses
192.0.2.7
198.51.100.0/24
2001:db8::12
2001:db8:1::/64
```

Use plain ASCII addresses and network-aligned CIDRs. Put comments on their own lines starting with `#` or `;`. Don't include extra columns, hostnames, default routes, zone IDs or shell commands. Keep an operational list private unless you have permission to redistribute the data, including any attribution required by its sources.

## Before publishing

From a pinned Autosecure checkout, run this offline against a local file. Exit 0 means the candidate passed the format and coverage checks, **not** that its contents are trustworthy. The optional second file is the last published snapshot.

```sh
bash scripts/check-feed.sh candidate.txt
bash scripts/check-feed.sh candidate.txt previous.txt
```

The checker rejects partial rows that the more permissive runtime parser might skip or truncate. It uses the same network limits as a refresh, including the change guard when a baseline is supplied. A consumer with a different cached baseline can still reject the update. Investigate sudden changes rather than splitting a list to evade limits.

For example, if your own program emits a JSON array of address strings, this Bash publishing step stages and validates the result before replacing the served file on the same filesystem:

```bash
set -euo pipefail
out=public/deny.txt  # existing HTTPS document root
stage=$(mktemp "${out}.XXXXXX")
trap 'rm -f "$stage"' EXIT
jq -er 'if type == "array" and all(.[]; type == "string" and (test("[[:space:]#;]") | not) and length > 0) then .[] else error("expected address strings") end' export.json > "$stage"
previous=()
if [[ -f $out ]]; then previous+=("$out"); fi
bash scripts/check-feed.sh "$stage" "${previous[@]}"
chmod 0644 "$stage"  # for a public list only
mv -f "$stage" "$out"
```

An empty list is **not** a revocation. On an empty, rejected or unavailable download, clients can reuse their unexpired cache (48 hours by default). To retire a source, remove its URL from consumer configuration and review the next refresh. Don't use scheduled imports for time-critical revocation.

## Existing exporters

- [CrowdSec Blocklist Mirror](https://docs.crowdsec.net/u/bouncers/blocklist-mirror/): `plain_text` already emits individual addresses; aggregation can emit CIDRs. Use only an authorized HTTPS endpoint for long-lived, host-wide decisions. Prefer the [native bouncer](../README.md#optional-run-alongside-crowdsec) for temporary decisions. Do not expose an internal mirror just to use Autosecure.
- [FireHOL](https://github.com/firehol/blocklist-ipsets): check the raw `.netset` or `.ipset` file, not the HTML page. Review the intended use first. A client-side destination list is not an inbound list. Broad bogon lists can exceed coverage limits or include your own networks.
- [Fail2ban](https://github.com/fail2ban/fail2ban/blob/master/fail2ban/protocol.py): `get <JAIL> banip` supports a newline separator, but a jail's service and expiry are lost in text. Keep short-lived or service-specific bans in Fail2ban.

## Consumer preview

Use a stable HTTPS URL with no embedded credentials, spaces or commas. The client adds this to its usual feeds. Use your actual backend and exceptions, and enable IPv6 if needed:

```sh
AUTOSECURE_EXTRA_FEEDS=https://feeds.example.org/deny.txt \
AUTOSECURE_IPV6_ENABLE=1 autosecure --dry-run -o ./preview.txt
```

Inspect the custom feed's download statistics for skipped or cached data and check the preview before considering an apply. A successful preview can use other feeds even if yours failed. Protect admin and VPN access with [exceptions](../README.md#configuration).
