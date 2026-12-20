# Other platforms

The gateway executes on Vercel and nftables. Everywhere else it runs in
**manual mode**: it still checks the policy, assigns an id and an expiry, and
writes the audit log, and a person (or the agent, with the right tools) makes
the change and records it.

## Contents

- [Where to block](#where-to-block)
- [Manual mode](#manual-mode)
- [nftables](#nftables)
- [nginx](#nginx)
- [fail2ban](#fail2ban)
- [CrowdSec](#crowdsec)
- [Cloudflare](#cloudflare)
- [AWS WAF](#aws-waf)
- [Kubernetes](#kubernetes)

## Where to block

Block at the outermost layer that sees the real client address. With
Cloudflare in front of Vercel, block at Cloudflare: Vercel only sees
Cloudflare. With a load balancer in front of a server, nftables on the server
sees the load balancer, so block at the load balancer or in nginx (which can
read the forwarded address).

## Manual mode

`[general] platform = "manual"` in `live-defense.toml`.

```bash
python3 scripts/respond.py apply block-ip 203.0.113.20 --mode deny --ttl 6h --incident INC-… --reason "sqli"
# → plan.manual says what to change; plan.conditions has the exact values
# make the change on the platform, with the action id in its note or comment
python3 scripts/respond.py record A-… --status applied --ref "<platform id of the entry>"
python3 scripts/respond.py expire        # lists what is due; remove it, then:
python3 scripts/respond.py record A-… --status removed
```

Put the action id (`A-…`) in the entry's comment wherever the platform allows
one, so entries can be traced back after a lost state directory.

## nftables

For a server that clients reach directly (no proxy or CDN in front). The
gateway adds each blocked address to a set with a timeout, and the kernel
removes it when the time is up, even if the watcher is down.

Definition, for example `/etc/nftables.d/live-defense.nft`, loaded with
`nft -f` and included from `/etc/nftables.conf` so it survives reboots:

```text
table inet live_defense {
  set blocklist4 { type ipv4_addr; flags interval, timeout; }
  set blocklist6 { type ipv6_addr; flags interval, timeout; }
  chain prerouting {
    type filter hook prerouting priority raw; policy accept;
    ip saddr @blocklist4 counter drop
    ip6 saddr @blocklist6 counter drop
  }
}
```

The prerouting hook drops before routing, so it also covers ports published
by Docker containers, whose traffic never passes the `input` hook.

Policy:

```toml
[general]
platform = "nftables"

[nftables]
binary = "nft"
family = "inet"
table = "live_defense"
set4 = "blocklist4"
set6 = "blocklist6"
```

What the gateway does on nftables:

| Step | Command it runs |
|---|---|
| block | `nft add element inet live_defense blocklist4 { 203.0.113.80 timeout 21600s }`, then `nft get element …` to verify |
| renew (`--renew`) | one `nft -f` transaction: add, delete, add with the new timeout. Adding an existing element keeps its old timeout, and as one transaction a failed renewal changes nothing |
| revert | `nft delete element …` |
| expire | nothing to do: the set timeout already removed it |

The executor only handles `block-ip` with `--mode deny`; a challenge is
refused, since a firewall cannot serve one. Rate limits and patterns get a
manual plan: apply them in nginx and record them.

`nft` needs `CAP_NET_ADMIN`. Run the watcher as a dedicated user in a systemd
unit with `AmbientCapabilities=CAP_NET_ADMIN` and
`CapabilityBoundingSet=CAP_NET_ADMIN`, rather than as root. That capability
covers the whole ruleset, so keep the unit's other permissions tight.

Check what is blocked: `nft list set inet live_defense blocklist4`.

## nginx

**Client address.** Behind a load balancer or CDN, trust its forwarded header
only from its own addresses, or every client can claim any IP:

```nginx
set_real_ip_from 10.0.0.0/8;          # your load balancer's range
real_ip_header   X-Forwarded-For;
real_ip_recursive on;
```

**Blocks** (manual mode). Keep the list in its own file, one line per action:

```nginx
# /etc/nginx/live-defense-deny.conf
deny 203.0.113.20;   # A-20261220T101500Z-1a2b3c until 2026-12-20T16:15:00Z
```

```nginx
server {
    include /etc/nginx/live-defense-deny.conf;
    # ...
}
```

Apply with `nginx -t && nginx -s reload`. nginx has no expiry: remove the
line when `expire` lists the action.

**Rate limits:**

```nginx
limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;

location = /api/auth/login {
    limit_req zone=login burst=5 nodelay;
    limit_req_status 429;
    # proxy_pass ...
}
```

## fail2ban

A reflex layer for nginx on a single server: it bans from log patterns without
waiting for the agent. Stock jails that fit: `nginx-http-auth`,
`nginx-limit-req` (bans clients that keep hitting `limit_req`) and
`nginx-botsearch`. Enable them in `/etc/fail2ban/jail.local` with a
`bantime`, and `bantime.increment = true` for repeat offenders.

Manual mode with fail2ban:

```bash
fail2ban-client set nginx-botsearch banip 203.0.113.20
fail2ban-client set nginx-botsearch unbanip 203.0.113.20
fail2ban-client status nginx-botsearch
```

A manual ban lasts the jail's `bantime`, so pick a jail whose bantime matches
the action's TTL, or unban when `expire` lists it.

## CrowdSec

CrowdSec parses logs, applies community scenarios and shares signals; bouncers
enforce the decisions (nginx, firewall, Cloudflare). Manual mode maps onto
decisions directly, with the expiry built in:

```bash
cscli decisions add --ip 203.0.113.20 --duration 6h --type ban --reason "live-defense A-…"
cscli decisions add --range 198.51.100.0/24 --duration 1h --type captcha --reason "live-defense A-…"
cscli decisions list
cscli decisions delete --ip 203.0.113.20
```

`captcha` needs a bouncer that supports it. Never add allowlists on the
agent's initiative.

## Cloudflare

When Cloudflare is in front (of Vercel or anything else), contain there.

- **Single addresses**: IP Access Rules,
  `POST /client/v4/zones/{zone_id}/firewall/access_rules/rules` with
  `{"mode": "block", "configuration": {"target": "ip", "value": "203.0.113.20"}, "notes": "live-defense A-…"}`
  (`managed_challenge` instead of `block` for shared addresses). Remove with
  `DELETE …/access_rules/rules/{rule_id}` when it expires. Never use mode
  `whitelist`.
- **Many addresses**: an IP list referenced by one custom rule
  (`ip.src in $live_defense_block`, action Block), with items added and
  removed through the Lists API.
- **Rate limiting rules** for login and expensive routes.
- **Under Attack mode** (zone security level `under_attack`) is the
  equivalent of attack mode: tier 2, with an end time someone owns.
- Use an API token limited to the zone and to firewall and WAF edits.

## AWS WAF

An IP set referenced by a Block rule in the web ACL. Updates replace the
whole address list and need the current lock token:

```bash
aws wafv2 get-ip-set --name live-defense-block --scope REGIONAL --id "$IP_SET_ID"
# → Addresses (the current list) and LockToken
aws wafv2 update-ip-set --name live-defense-block --scope REGIONAL --id "$IP_SET_ID" \
  --addresses "${CURRENT[@]}" 203.0.113.20/32 --lock-token "$LOCK_TOKEN"
```

- Always send the current list plus the change. A `WAFOptimisticLockException`
  means someone else changed the set: read it again and retry.
- Addresses are CIDR (`/32` for one IPv4 address, `/128` for IPv6).
- CloudFront web ACLs use `--scope CLOUDFRONT` with `--region us-east-1`.
- Rate-based rules cover floods and login abuse.
- There is no expiry: remove the address when `expire` lists the action.

## Kubernetes

- **Keep the client address**: `externalTrafficPolicy: Local` on the load
  balancer Service, or PROXY protocol between the load balancer and the
  ingress. Otherwise every request seems to come from a node.
- **ingress-nginx** (retired by the Kubernetes project in 2026; plan a move to
  a maintained controller): `use-forwarded-headers` and `proxy-real-ip-cidr` in
  its ConfigMap for the client address; the annotations
  `nginx.ingress.kubernetes.io/denylist-source-range: "203.0.113.20/32"` and
  `nginx.ingress.kubernetes.io/limit-rpm: "60"` per Ingress.
- With a Gateway API implementation, use its own policy resources for source
  blocks and rate limits.
- Better still, block in front of the cluster (CDN or cloud WAF), so blocked
  traffic never reaches it.
