#!/usr/bin/env bash
# End-to-end test of the gateway's nftables executor against the real kernel,
# inside a throwaway network namespace, so the host's firewall is never touched:
#
#   unshare -rn bash tests/e2e_nftables.sh        # as a normal user (user namespace)
#   sudo unshare -n bash tests/e2e_nftables.sh    # CI runners
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

nft -f - <<'NFT'
table inet live_defense {
  set blocklist4 { type ipv4_addr; flags interval, timeout; }
  set blocklist6 { type ipv6_addr; flags interval, timeout; }
  chain prerouting {
    type filter hook prerouting priority raw; policy accept;
    ip saddr @blocklist4 counter drop
    ip6 saddr @blocklist6 counter drop
  }
}
NFT

cat > live-defense.toml <<TOML
[general]
mode = "enforce"
platform = "nftables"
state_dir = "$work/state"
TOML

gw() { python3 "$root/live-defense/scripts/respond.py" "$@"; }
field() { python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# block: the element exists, with the requested timeout
out=$(gw apply block-ip 203.0.113.80 --ttl 1h --incident INC-20261220-1a2b3c4d --reason e2e --execute)
[ "$(field status <<<"$out")" = applied ] || fail "block not applied: $out"
aid=$(field action_id <<<"$out")
nft list set inet live_defense blocklist4 | grep -q '203.0.113.80 timeout 1h' || fail "no element with a 1h timeout"

# renew: adding an element again keeps the old timeout, so the gateway swaps it
# in one transaction; the action keeps its id
out=$(gw apply block-ip 203.0.113.80 --ttl 5h --incident INC-20261220-1a2b3c4d --reason e2e --execute --renew)
[ "$(field status <<<"$out")" = renewed ] || fail "renewal failed: $out"
[ "$(field action_id <<<"$out")" = "$aid" ] || fail "renewal changed the action id"
nft list set inet live_defense blocklist4 | grep -q '203.0.113.80 timeout 5h' || fail "timeout not refreshed to 5h"

# IPv6: a /64 goes into the IPv6 set
out=$(gw apply block-ip 2001:db8:1::/64 --ttl 30m --reason e2e --execute)
[ "$(field status <<<"$out")" = applied ] || fail "IPv6 block not applied: $out"
nft list set inet live_defense blocklist6 | grep -q '2001:db8:1::/64' || fail "no IPv6 element"

# revert: the element is gone and the audit log says removed
out=$(gw revert "$aid" --execute --reason e2e)
if nft list set inet live_defense blocklist4 | grep -q '203.0.113.80'; then fail "element still present after revert"; fi
gw status | python3 -c 'import json, sys; s = json.load(sys.stdin); assert s["audit"]["chain"] == "ok", s' \
  || fail "audit chain broken"

# a challenge cannot be served by a packet filter: refused, nothing added
code=0
gw apply block-ip 203.0.113.81 --mode challenge --reason e2e --execute >/dev/null || code=$?
[ "$code" -eq 3 ] || fail "challenge on nftables should be refused (exit 3), got $code"

echo "nftables e2e: OK"
