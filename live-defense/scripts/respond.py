#!/usr/bin/env python3
"""live-defense gateway: the one door through which the agent changes a firewall.

Every containment step is checked against the policy (live-defense.toml),
written to an append-only, hash-chained audit log, and given an expiry. The
gateway prints the exact call to make (Vercel MCP tool, REST or CLI) and, with
--execute and credentials, makes the call itself and verifies the result.

By construction it never emits bypass/allow rules, never disables the firewall
or a managed rule, and never removes an entry it did not create.

Commands
  check  ACTION ...                    validate and show the plan; writes nothing
  apply  ACTION ... [--execute] [--approved-by NAME] [--renew]
  record ACTION_ID --status applied|failed|removed [--ref ID] [--detail TEXT]
  expire [--execute]                   list (or remove) actions whose time is up
  revert ACTION_ID [--execute]         remove one action early (allowed under the kill switch)
  status                               mode, budget, live actions, audit-chain check

Actions: block-ip, rate-limit, deny-pattern, attack-mode, managed-rule, rollback

Environment
  LIVE_DEFENSE_POLICY    policy file (else ./live-defense.toml, else built-in dry-run defaults)
  LIVE_DEFENSE_HEADLESS  set it, to any value, for unattended runs: --approved-by, --policy,
                         record and revert are refused, so text in the logs cannot talk the
                         agent into approving itself or lifting a block
  VERCEL_TOKEN           lets --execute call the Vercel REST API and verify the result
  LIVE_DEFENSE_NOW       pins the clock (tests, replays)

Exit status: 0 ok · 1 error · 2 usage · 3 refused by policy · 4 needs human approval
Needs Python 3.11+ (tomllib) to read a policy file.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

try:
    import fcntl
except ImportError:          # Windows: no advisory lock; run one gateway at a time
    fcntl = None
try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None

VERSION = "1"
OK, ERROR, USAGE, REFUSED, APPROVAL = 0, 1, 2, 3, 4
ACTIONS = ("block-ip", "rate-limit", "deny-pattern", "attack-mode", "managed-rule", "rollback")
ALWAYS_APPROVAL = {"rollback"}          # changing which code serves production is never automatic
LIVE = ("authorized", "applied")        # an authorized action may already be in place
HARD_MAX_TTL = 30 * 86400
ATTACK_MODE_MAX_TTL = 86400             # Vercel's own limit
PERSIST = ("1m", "5m", "15m", "30m", "1h")
CRS_GROUPS = ("sd", "ma", "lfi", "rfi", "rce", "php", "gen", "xss", "sqli", "sf", "java")
RULESETS = {"owasp": "owasp", "bot_protection": "bot-protection", "ai_bots": "ai-bots"}   # API id -> CLI name

DEFAULT_POLICY = {
    "general": {"mode": "dry-run", "platform": "vercel", "state_dir": ".live-defense", "kill_switch": ""},
    "autonomy": {"auto": ["block-ip", "rate-limit", "deny-pattern"],
                 "approval": ["attack-mode", "managed-rule", "rollback"]},
    "limits": {"default_ttl": "1h", "max_ttl": "24h", "max_auto_actions_per_hour": 10,
               "max_active_actions": 100, "min_ipv4_prefix": 24, "min_ipv6_prefix": 48,
               "min_rate_limit": 5, "allow_private_targets": False, "live_paths": [], "live_user_agents": []},
    "protected": {"ips": []},
    "vercel": {"project_id": "", "team_id": "", "hostname": "*"},
    "nftables": {"binary": "nft", "family": "inet", "table": "live_defense", "set4": "blocklist4",
                 "set6": "blocklist6"},
}

# Requests that must keep working whatever the agent decides. A path-only or
# user-agent-only rule that matches one of these is refused as too broad.
PATH_CANARIES = ["/", "/index.html", "/login", "/api", "/api/health", "/search", "/products/42",
                 "/blog/hello-world", "/_next/static/chunks/main.js", "/favicon.ico", "/robots.txt",
                 "/sitemap.xml"]
UA_CANARIES = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
    "WhatsApp/2.24.1.0 A",
]
QUERY_CANARIES = ["", "1", "42", "hello", "o'neil", "café", "new york", "2024-01-01", "a@b.com", "price_asc", "pt-BR"]

INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10")]

_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
INCIDENT_RX = re.compile(r"^INC-[A-Za-z0-9-]{1,48}$")
APPROVER_RX = re.compile(r"^[\w .@'-]{1,64}$")
REF_RX = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
JA4_RX = re.compile(r"^[tqd]\d{2}[di]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")
NAME_RX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$")
HOST_RX = re.compile(r"^(\*|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)$")
# ipaddress properties that mark an address no internet client can have
SPECIAL_FLAGS = ("is_loopback", "is_multicast", "is_unspecified", "is_link_local", "is_reserved")


class Refused(Exception):
    """The policy says no (exit 3)."""


class NeedsApproval(Exception):
    """Allowed only with a named human approver (exit 4)."""


class GatewayError(Exception):
    """Something broke: bad policy, I/O, API failure (exit 1)."""


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def utcnow():
    """Current time; LIVE_DEFENSE_NOW (ISO-8601) pins it for tests and replays."""
    pinned = os.environ.get("LIVE_DEFENSE_NOW")
    if pinned:
        return parse_iso(pinned)
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def parse_iso(text):
    d = dt.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def iso(d):
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def parse_duration(text):
    m = re.fullmatch(r"\s*(\d+)\s*([smhd])\s*", str(text or ""))
    if not m or int(m.group(1)) == 0:
        raise GatewayError("durations look like 30m, 6h or 1d (got %r)" % text)
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def human_duration(seconds):
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % seconds


def sanitize(text, limit=200):
    """Free text from the agent may quote attacker data: strip controls, bound it."""
    if text is None:
        return None
    s = _UNSAFE.sub(" ", str(text))
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit] + ("…" if len(s) > limit else "")


def is_internal(net):
    return any(net.version == n.version and net.overlaps(n) for n in INTERNAL_NETS)


def parse_network(text):
    try:
        net = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        raise Refused("%r is not an IP address or CIDR range" % sanitize(text, 60))
    if net.version == 6 and net.prefixlen >= 96 and net.network_address.ipv4_mapped:
        net = ipaddress.ip_network("%s/%d" % (net.network_address.ipv4_mapped, net.prefixlen - 96))
    return net


def ip_value(net):
    """How Vercel and nft want it: a bare address for one host, CIDR otherwise."""
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


# --------------------------------------------------------------------------
# Policy
# --------------------------------------------------------------------------
def load_policy(path=None):
    path = path or os.environ.get("LIVE_DEFENSE_POLICY") or (
        "live-defense.toml" if os.path.exists("live-defense.toml") else None)
    pol = copy.deepcopy(DEFAULT_POLICY)
    base = os.getcwd()
    source = "built-in defaults (dry-run)"
    if path:
        if not tomllib:
            raise GatewayError("reading %s needs Python 3.11+ (tomllib)" % path)
        try:
            with open(path, "rb") as fh:
                data = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise GatewayError("cannot read policy %s: %s" % (path, exc))
        for section, defaults in DEFAULT_POLICY.items():
            given = data.get(section) or {}
            if not isinstance(given, dict):
                raise GatewayError("[%s] must be a table" % section)
            for key, value in given.items():
                if key in defaults:
                    pol[section][key] = value
        source = os.path.abspath(path)
        base = os.path.dirname(source)

    g, lim = pol["general"], pol["limits"]
    if g["mode"] not in ("dry-run", "enforce"):
        raise GatewayError('[general].mode must be "dry-run" or "enforce"')
    if g["platform"] not in ("vercel", "nftables", "manual"):
        raise GatewayError('[general].platform must be "vercel", "nftables" or "manual"')
    for key in ("auto", "approval"):
        bad = [a for a in pol["autonomy"][key] if a not in ACTIONS]
        if bad:
            raise GatewayError("[autonomy].%s has unknown actions: %s" % (key, ", ".join(map(str, bad))))
    for key in ("max_auto_actions_per_hour", "max_active_actions", "min_ipv4_prefix", "min_ipv6_prefix",
                "min_rate_limit"):
        if not isinstance(lim[key], int) or isinstance(lim[key], bool) or lim[key] < 0:
            raise GatewayError("[limits].%s must be a non-negative integer" % key)
    if not 8 <= lim["min_ipv4_prefix"] <= 32 or not 16 <= lim["min_ipv6_prefix"] <= 128:
        raise GatewayError("[limits] min_ipv4_prefix must be 8-32 and min_ipv6_prefix 16-128")
    pol["_default_ttl"] = parse_duration(lim["default_ttl"])
    pol["_max_ttl"] = min(parse_duration(lim["max_ttl"]), HARD_MAX_TTL)
    try:
        pol["_protected"] = [ipaddress.ip_network(str(p), strict=False) for p in pol["protected"]["ips"]]
    except ValueError as exc:
        raise GatewayError("[protected].ips: %s" % exc)
    v = pol["vercel"]
    if not HOST_RX.match(str(v["hostname"]).lower()):
        raise GatewayError("[vercel].hostname must be * or a host name")
    for key in ("project_id", "team_id"):
        if v[key] and not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", str(v[key])):
            raise GatewayError("[vercel].%s looks wrong" % key)
    nft = pol["nftables"]
    for key in ("family", "table", "set4", "set6"):
        if not NAME_RX.match(str(nft[key])):
            raise GatewayError("[nftables].%s must be a plain identifier" % key)
    if not (re.fullmatch(r"[A-Za-z0-9_.-]+", str(nft["binary"])) or os.path.isabs(str(nft["binary"]))):
        raise GatewayError("[nftables].binary must be a command name or an absolute path")

    state = g["state_dir"] if os.path.isabs(g["state_dir"]) else os.path.join(base, g["state_dir"])
    kill = g["kill_switch"] or os.path.join(state, "STOP")
    pol["_state_dir"] = state
    pol["_kill"] = kill if os.path.isabs(kill) else os.path.join(base, kill)
    pol["_source"] = source
    return pol


# --------------------------------------------------------------------------
# Audit log: append-only JSON lines, each line carries a hash of the previous
# one so silent edits are detectable (status reports a broken chain).
# --------------------------------------------------------------------------
class Audit:
    def __init__(self, state_dir):
        self.dir = state_dir
        self.path = os.path.join(state_dir, "audit.jsonl")

    def _ensure(self):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)

    @contextlib.contextmanager
    def lock(self):
        self._ensure()
        fd = os.open(os.path.join(self.dir, ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if fcntl:
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            if fcntl:
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def lines(self):
        try:
            with open(self.path, encoding="utf-8") as fh:
                return [ln.rstrip("\n") for ln in fh if ln.strip()]
        except FileNotFoundError:
            return []

    def events(self):
        out = []
        for ln in self.lines():
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
        return out

    def append(self, event):
        self._ensure()
        lines = self.lines()
        event = dict(event, prev=hashlib.sha256(lines[-1].encode()).hexdigest()[:16] if lines else "0" * 16)
        line = json.dumps(event, ensure_ascii=False, sort_keys=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        return event

    def verify_chain(self):
        prev = "0" * 16
        for n, ln in enumerate(self.lines(), 1):
            try:
                got = json.loads(ln).get("prev")
            except json.JSONDecodeError:
                return "line %d is not JSON" % n
            if got != prev:
                return "broken at line %d (edited, deleted or reordered)" % n
            prev = hashlib.sha256(ln.encode()).hexdigest()[:16]
        return "ok"


def replay(events):
    """Fold the log into the current state of every action."""
    acts = {}
    for e in events:
        aid, kind = e.get("action_id"), e.get("event")
        if not aid:
            continue
        if kind == "authorized":
            acts[aid] = {k: e.get(k) for k in ("action_id", "action", "target", "tier", "platform", "params",
                                                "incident", "reason", "expires_at", "approved_by")}
            acts[aid].update(status="authorized", ref=None, authorized_at=e.get("ts"))
        elif aid in acts:
            a = acts[aid]
            if kind == "applied":
                a["status"], a["ref"] = "applied", e.get("ref") or a["ref"]
            elif kind in ("failed", "removed"):
                a["status"] = kind
                a["ref"] = e.get("ref") or a["ref"]
            elif kind == "renewed":
                a["expires_at"] = e.get("expires_at")
    return acts


def auto_actions_since(events, since):
    n = 0
    for e in events:
        if e.get("event") in ("authorized", "renewed") and e.get("tier") == 1 and not e.get("approved_by"):
            try:
                if parse_iso(e["ts"]) > since:
                    n += 1
            except (KeyError, ValueError):
                continue
    return n


# --------------------------------------------------------------------------
# Validation: turn arguments into a spec, or refuse
# --------------------------------------------------------------------------
def spec_block_ip(args, pol, warnings):
    net = parse_network(args.target)
    lim = pol["limits"]
    floor = lim["min_ipv4_prefix"] if net.version == 4 else lim["min_ipv6_prefix"]
    if net.prefixlen < floor:
        raise Refused("%s is broader than /%d ([limits].min_ipv%d_prefix): a range that wide takes real "
                      "users with it; use a rule or rate limit instead" % (net, floor, net.version))
    if any(getattr(net, flag) for flag in SPECIAL_FLAGS):
        raise Refused("%s is a special-purpose address and never a real client" % net)
    if is_internal(net) and not lim["allow_private_targets"]:
        raise Refused("%s is internal: on the internet edge this is a proxy or your own infrastructure; "
                      "fix client-IP attribution (set [limits].allow_private_targets only on a host firewall)" % net)
    for p in pol["_protected"]:
        if p.version == net.version and p.overlaps(net):
            raise Refused("%s overlaps protected %s ([protected].ips): investigate, never block" % (net, p))
    if pol["general"]["platform"] == "nftables" and args.mode == "challenge":
        raise Refused("nftables can only drop: use --mode deny, or challenge at the CDN")
    if net.version == 6 and net.prefixlen == 128:
        warnings.append("IPv6 clients often rotate inside their /64; if the source keeps changing, block the /64")
    return {"action": "block-ip", "target": str(net), "ttl": True,
            "params": {"ip": ip_value(net), "mode": args.mode, "version": net.version}}


def _check_path(value, flag):
    if not value or not value.startswith("/") or len(value) > 200 or _UNSAFE.search(value) or " " in value:
        raise Refused("%s must be a URL path starting with / (no spaces or control characters, ≤200 chars)" % flag)
    return value


def _check_regex(value, flag):
    if not value or len(value) > 200 or _UNSAFE.search(value):
        raise Refused("%s must be a short regular expression (≤200 chars)" % flag)
    try:
        return re.compile(value)
    except re.error as exc:
        raise Refused("%s is not a valid regular expression: %s" % (flag, exc))


def spec_rate_limit(args, pol, warnings):
    path = _check_path(args.path, "--path")
    op = {"prefix": "pre", "exact": "eq", "regex": "re"}[args.match]
    rx = _check_regex(path, "--path") if op == "re" else None
    if args.limit < max(1, pol["limits"]["min_rate_limit"]) or args.limit > 10_000_000:
        raise Refused("--limit must be between [limits].min_rate_limit (%d) and 10000000"
                      % pol["limits"]["min_rate_limit"])
    if not 10 <= args.window <= 3600:
        raise Refused("--window must be 10-3600 seconds (Vercel's range)")
    whole_site = (op == "pre" and path == "/") or (rx is not None and rx.search("/"))
    if whole_site and args.limit / args.window < 1.0:
        raise Refused("a whole-site limit below 60 requests/minute per client breaks normal browsing")
    if args.then == "deny":
        warnings.append("--then deny turns the limit into a block for the window: rate_limit (429) is gentler")
    conds = [{"type": "path", "op": op, "value": path}]
    if args.method:
        conds.append({"type": "method", "op": "eq", "value": args.method})
    target = "rate-limit %s %s %s %s" % (args.method or "*", op, path, args.key)
    return {"action": "rate-limit", "target": target, "ttl": True,
            "params": {"conditions": conds, "limit": args.limit, "window": args.window, "key": args.key,
                       "then": args.then}}


def spec_deny_pattern(args, pol, warnings):
    conds, narrowing = [], []
    path_flags = [(f, v) for f, v in (("--path-prefix", args.path_prefix), ("--path-exact", args.path_exact),
                                      ("--path-regex", args.path_regex)) if v]
    if len(path_flags) > 1:
        raise Refused("give at most one of --path-prefix, --path-exact, --path-regex")
    path_test = None
    if path_flags:
        flag, value = path_flags[0]
        if flag == "--path-regex":
            rx = _check_regex(value, flag)
            conds.append({"type": "path", "op": "re", "value": value})
            path_test = lambda p: bool(rx.search(p))  # noqa: E731
        else:
            _check_path(value, flag)
            op = "pre" if flag == "--path-prefix" else "eq"
            conds.append({"type": "path", "op": op, "value": value})
            path_test = (lambda p: p.startswith(value)) if op == "pre" else (lambda p: p == value)
    if args.ua_substring:
        ua = args.ua_substring
        if len(ua.strip()) < 4 or len(ua) > 200 or _UNSAFE.search(ua):
            raise Refused("--ua-substring must be 4-200 printable characters")
        live = UA_CANARIES + [str(u) for u in pol["limits"]["live_user_agents"]]
        hit = next((u for u in live if ua.lower() in u.lower()), None)
        if hit:
            raise Refused("--ua-substring %r also matches a normal client (%s…): too broad" % (ua, hit[:60]))
        conds.append({"type": "user_agent", "op": "sub", "value": ua})
        narrowing.append("user agent")
    if args.ja4:
        if not JA4_RX.match(args.ja4):
            raise Refused("--ja4 must be a JA4 fingerprint like t13d1516h2_8daaf6152771_02713d6af862")
        conds.append({"type": "ja4_digest", "op": "eq", "value": args.ja4})
        narrowing.append("ja4")
    if args.query_regex or args.query_key:
        if not (args.query_regex and args.query_key):
            raise Refused("--query-regex needs --query-key (the parameter name): Vercel matches one parameter")
        if not re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,64}", args.query_key):
            raise Refused("--query-key must be a plain parameter name")
        qrx = _check_regex(args.query_regex, "--query-regex")
        hit = next((q for q in QUERY_CANARIES if qrx.search(q)), None)
        if hit is not None:
            raise Refused("--query-regex also matches the ordinary value %r: too broad" % hit)
        conds.append({"type": "query", "op": "re", "key": args.query_key, "value": args.query_regex})
        narrowing.append("query")
    if not conds:
        raise Refused("give at least one condition (--path-*, --ua-substring, --ja4, --query-key/--query-regex)")
    if path_test and not narrowing and args.mode != "log":
        live = PATH_CANARIES + [str(p) for p in pol["limits"]["live_paths"]]
        hit = next((p for p in live if path_test(p)), None)
        if hit:
            raise Refused("the path condition also matches %r, which real users request: narrow it, "
                          "or add --ua-substring/--ja4/--query-*" % hit)
        if not args.confirm_unused_path:
            raise Refused("a path-only rule blocks everyone on that path: confirm from the logs that the app "
                          "never serves it (only 404s) and pass --confirm-unused-path, or add a narrowing condition")
    if args.persist and args.mode == "log":
        raise Refused("--persist only applies to deny or challenge")
    tier2 = bool(args.ja4) and args.mode != "log"
    if tier2:
        warnings.append("a JA4 fingerprint is shared by every client on the same TLS stack: human approval required")
    return {"action": "deny-pattern", "target": "deny-pattern " + json.dumps(conds, sort_keys=True), "ttl": True,
            "tier2": tier2, "params": {"conditions": conds, "mode": args.mode, "persist": args.persist}}


def spec_attack_mode(args, pol, warnings):
    return {"action": "attack-mode", "target": "attack-mode", "ttl": True, "max_ttl": ATTACK_MODE_MAX_TTL,
            "params": {}}


def spec_managed_rule(args, pol, warnings):
    if bool(args.group) == bool(args.ruleset):
        raise Refused("give exactly one of --group (an OWASP group) or --ruleset")
    if args.group and args.mode == "challenge":
        raise Refused("OWASP groups take log or deny")
    if args.mode == "deny":
        warnings.append("start managed rules in log mode for a while: deny can block real requests")
    if args.group:
        return {"action": "managed-rule", "target": "crs:" + args.group, "ttl": False,
                "params": {"group": args.group, "mode": args.mode}}
    return {"action": "managed-rule", "target": "ruleset:" + args.ruleset, "ttl": False,
            "params": {"ruleset": args.ruleset, "mode": args.mode}}


def spec_rollback(args, pol, warnings):
    if not re.fullmatch(r"dpl_[A-Za-z0-9]{6,64}", args.deployment or ""):
        raise Refused("--deployment must be a deployment id like dpl_AbC123…")
    return {"action": "rollback", "target": "rollback " + args.deployment, "ttl": False,
            "params": {"deployment": args.deployment}}


SPECS = {"block-ip": spec_block_ip, "rate-limit": spec_rate_limit, "deny-pattern": spec_deny_pattern,
         "attack-mode": spec_attack_mode, "managed-rule": spec_managed_rule, "rollback": spec_rollback}


def resolve_tier(spec, pol):
    a = spec["action"]
    auto, approval = pol["autonomy"]["auto"], pol["autonomy"]["approval"]
    if a not in auto and a not in approval:
        raise Refused("%s is not enabled in [autonomy] (add it to auto or approval)" % a)
    if a in ALWAYS_APPROVAL or spec.get("tier2") or a in approval:
        return 2
    return 1


def resolve_ttl(spec, args, pol, warnings):
    if not spec["ttl"]:
        return None
    asked = parse_duration(args.ttl) if getattr(args, "ttl", None) else pol["_default_ttl"]
    cap = min(pol["_max_ttl"], spec.get("max_ttl", HARD_MAX_TTL))
    if asked > cap:
        warnings.append("ttl %s capped to %s" % (human_duration(asked), human_duration(cap)))
        asked = cap
    return asked


def find_duplicate(spec, live):
    for a in live:
        if a["action"] != spec["action"]:
            continue
        if a["target"] == spec["target"]:
            return a, "same"
        if spec["action"] == "block-ip":
            try:
                if parse_network(spec["target"]).subnet_of(parse_network(a["target"])):
                    return a, "covered"
            except (Refused, TypeError):
                continue
    return None, None


def decide(spec, tier, pol, events, now, approved_by, renew):
    """Raise Refused / NeedsApproval, or return the live action a renewal extends."""
    if os.path.exists(pol["_kill"]):
        raise Refused("kill switch engaged (%s exists): no new actions until a human removes it" % pol["_kill"])
    live = [a for a in replay(events).values() if a["status"] in LIVE]
    dup, how = find_duplicate(spec, live)
    renewal = None
    if dup and how == "covered":
        raise Refused("already covered by %s (%s) until %s" % (dup["action_id"], dup["target"], dup["expires_at"]))
    if dup:
        if not renew:
            raise Refused("already live as %s until %s: pass --renew to extend it" % (dup["action_id"], dup["expires_at"]))
        if (dup.get("params") or {}).get("mode") != spec["params"].get("mode"):
            raise Refused("%s uses mode %s: revert it before applying a different mode"
                          % (dup["action_id"], (dup.get("params") or {}).get("mode")))
        if not spec["ttl"]:
            raise Refused("%s has no expiry to extend" % spec["action"])
        renewal = dup
    if renewal is None and len(live) >= pol["limits"]["max_active_actions"]:
        raise NeedsApproval("%d actions are live ([limits].max_active_actions): review before adding more" % len(live))
    if tier == 2 and not approved_by:
        raise NeedsApproval("%s is a tier-2 action: a human must approve it (--approved-by NAME)" % spec["action"])
    if tier == 1 and not approved_by:
        used = auto_actions_since(events, now - dt.timedelta(hours=1))
        cap = pol["limits"]["max_auto_actions_per_hour"]
        if used >= cap:
            raise NeedsApproval("automatic budget spent: %d of %d actions in the last hour" % (used, cap))
    return renewal


# --------------------------------------------------------------------------
# Plans: the exact call for each platform
# --------------------------------------------------------------------------
def scope(pol):
    v = pol["vercel"]
    project = v["project_id"] or "<project_id>"
    team = v["team_id"] or None
    query = urllib.parse.urlencode(dict({"projectId": project}, **({"teamId": team} if team else {})))
    return project, team, query


def custom_rule(spec, aid, tag):
    p = spec["params"]
    if spec["action"] == "rate-limit":
        mitigate = {"action": "rate_limit", "actionDuration": None,
                    "rateLimit": {"algo": "fixed_window", "window": p["window"], "limit": p["limit"],
                                  "keys": [p["key"]], "action": p["then"]}}
    else:
        mitigate = {"action": p["mode"], "actionDuration": p["persist"] or None}
    return {"name": ("live-defense %s %s" % (aid, spec["action"]))[:160], "description": tag[:256],
            "active": True, "conditionGroup": [{"conditions": p["conditions"]}], "action": {"mitigate": mitigate}}


def vercel_plan(spec, pol, aid, tag, expires, ttl):
    project, team, query = scope(pol)
    extra = {"teamId": team} if team else {}
    a, p = spec["action"], spec["params"]
    verify = {"tool": "mcp__Vercel__get_firewall_config",
              "arguments": dict({"projectId": project, "configVersion": "active"}, **extra)}
    if a in ("block-ip", "rate-limit", "deny-pattern", "managed-rule"):
        if a == "block-ip":
            body = {"action": "ip.insert", "id": None,
                    "value": {"ip": p["ip"], "hostname": pol["vercel"]["hostname"], "action": p["mode"], "notes": tag}}
            cli = ["vercel firewall ip-blocks block %s --notes %s%s" % (
                p["ip"], shlex.quote(tag),
                "" if pol["vercel"]["hostname"] == "*" else " --hostname " + pol["vercel"]["hostname"])]
            if p["mode"] != "deny":
                cli = []        # the CLI only stages deny blocks: use the MCP or REST call for challenge
            verify["expect"] = "an ips[] entry whose notes contain %s; its id is the ref to record" % aid
        elif a == "managed-rule":
            if "group" in p:
                body = {"action": "crs.update", "id": p["group"], "value": {"active": True, "action": p["mode"]}}
                cli = ["vercel firewall managed-rulesets update owasp --group %s --action %s" % (p["group"], p["mode"])]
                verify["expect"] = "crs.%s is active with action %s" % (p["group"], p["mode"])
            else:
                body = {"action": "managedRules.update", "id": p["ruleset"],
                        "value": {"active": True, "action": p["mode"]}}
                cli = ["vercel firewall managed-rulesets update %s --action %s" % (RULESETS[p["ruleset"]], p["mode"])]
                verify["expect"] = "managedRules.%s is active with action %s" % (p["ruleset"], p["mode"])
            verify["before"] = "read and keep the current state first: record it with --detail 'prior: …'"
        else:
            value = custom_rule(spec, aid, tag)
            body = {"action": "rules.insert", "id": None, "value": value}
            cli = ["vercel firewall rules add --data %s" % shlex.quote(json.dumps(value, separators=(",", ":")))]
            verify["expect"] = "a rules[] entry whose name contains %s; its id is the ref to record" % aid
        if cli:
            cli += ["vercel firewall diff      # review: publish applies EVERY pending draft change",
                    "vercel firewall publish"]
        return {"mcp": {"tool": "mcp__Vercel__update_firewall_config",
                        "arguments": dict({"projectId": project, "requestBody": body}, **extra)},
                "rest": {"method": "PATCH", "path": "/v1/security/firewall/config?" + query, "body": body},
                "cli": cli, "verify": verify}
    if a == "attack-mode":
        until = int(expires.timestamp() * 1000)
        body = {"projectId": project, "attackModeEnabled": True, "attackModeActiveUntil": until}
        ttl = human_duration(ttl)
        return {"mcp": {"tool": "mcp__Vercel__update_attack_challenge_mode",
                        "arguments": dict({"requestBody": body}, **extra)},
                "rest": {"method": "POST", "path": "/v1/security/attack-mode" + ("?teamId=" + team if team else ""),
                         "body": body},
                "cli": ["vercel firewall attack-mode enable --duration %s" % (ttl if ttl in ("1h", "6h", "24h") else
                                                                               "1h   # CLI offers 1h, 6h or 24h")],
                "verify": {"tool": "mcp__Vercel__get_active_attack_status", "expect": "attack mode enabled",
                           "note": "Vercel turns it off by itself at attackModeActiveUntil"}}
    if a == "rollback":
        args = dict({"projectId": project, "deploymentId": p["deployment"],
                     "description": "live-defense %s" % aid}, **extra)
        return {"mcp": {"tool": "mcp__Vercel__request_rollback", "arguments": args},
                "cli": ["vercel rollback %s" % p["deployment"]],
                "verify": {"note": "confirm production now serves %s, then re-test the exploited route" % p["deployment"]}}
    raise GatewayError("no Vercel plan for %s" % a)


def vercel_undo(act, pol):
    project, team, query = scope(pol)
    extra = {"teamId": team} if team else {}
    a, aid, ref = act["action"], act["action_id"], act.get("ref")
    if a in ("block-ip", "rate-limit", "deny-pattern"):
        kind = "ip" if a == "block-ip" else "rules"
        body = {"action": "%s.remove" % kind, "id": ref or "<id of the %s[] entry tagged %s>" % (
            "ips" if kind == "ip" else "rules", aid), "value": None}
        return {"mcp": {"tool": "mcp__Vercel__update_firewall_config",
                        "arguments": dict({"projectId": project, "requestBody": body}, **extra)},
                "rest": {"method": "PATCH", "path": "/v1/security/firewall/config?" + query, "body": body},
                "check_first": "the entry you remove must carry %s in its %s" % (aid, "notes" if kind == "ip" else "name")}
    if a == "attack-mode":
        body = {"projectId": project, "attackModeEnabled": False}
        return {"mcp": {"tool": "mcp__Vercel__update_attack_challenge_mode",
                        "arguments": dict({"requestBody": body}, **extra)},
                "rest": {"method": "POST", "path": "/v1/security/attack-mode" + ("?teamId=" + team if team else ""),
                         "body": body},
                "note": "ends on its own at the expiry; revert only to end it early"}
    if a == "managed-rule":
        return {"manual": "restore the prior state recorded with this action by hand; the gateway never turns "
                          "managed protection off on its own"}
    return {"manual": "promote the previous production deployment again (vercel promote) after review"}


def nft_argv(pol, ip, version, verb, ttl=None):
    n = pol["nftables"]
    element = "{ %s%s }" % (ip, " timeout %ds" % ttl if ttl else "")
    return [n["binary"], verb, "element", n["family"], n["table"], n["set4"] if version == 4 else n["set6"], element]


def nft_plan(spec, pol, ttl):
    if spec["action"] != "block-ip":
        return manual_plan(spec)
    p = spec["params"]
    argv = nft_argv(pol, p["ip"], p["version"], "add", ttl)
    return {"argv": argv, "cli": [shlex.join(argv)],
            "verify": {"argv": nft_argv(pol, p["ip"], p["version"], "get")},
            "note": "the set's timeout expires the block by itself, even if expire never runs"}


def manual_plan(spec):
    hints = {
        "block-ip": "add the address to your edge/WAF blocklist with an expiry (see references/other-platforms.md)",
        "rate-limit": "add a per-client limit on that route (nginx limit_req, Cloudflare rate limiting rule, AWS WAF rate-based rule)",
        "deny-pattern": "add a WAF rule with exactly these conditions, log mode first if unsure",
        "attack-mode": "switch on your CDN's under-attack / challenge-all mode with an end time",
        "managed-rule": "enable the matching managed/OWASP rule group in log mode, then deny",
        "rollback": "redeploy the last known-good release",
    }
    return {"manual": hints[spec["action"]], "conditions": spec["params"]}


def build_plan(spec, pol, aid, tag, expires, ttl):
    platform = pol["general"]["platform"]
    if platform == "vercel":
        return vercel_plan(spec, pol, aid, tag, expires, ttl)
    if platform == "nftables":
        return nft_plan(spec, pol, ttl)
    return manual_plan(spec)


def undo_plan(act, pol):
    platform = act.get("platform") or pol["general"]["platform"]
    if platform == "vercel":
        return vercel_undo(act, pol)
    if platform == "nftables" and act["action"] == "block-ip":
        p = act.get("params") or {}
        return {"argv": nft_argv(pol, p.get("ip"), p.get("version"), "delete"),
                "note": "the set timeout removes it anyway at expiry"}
    return {"manual": "undo the %s you applied by hand for %s" % (act["action"], act["action_id"])}


# --------------------------------------------------------------------------
# Executors
# --------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):     # never forward the token elsewhere
        return None


class VercelAPI:
    def __init__(self, pol):
        self.base = os.environ.get("VERCEL_API_BASE", "https://api.vercel.com").rstrip("/")
        parts = urllib.parse.urlsplit(self.base)
        local = parts.hostname in ("127.0.0.1", "localhost", "::1")
        if not (parts.scheme == "https" and parts.hostname == "api.vercel.com") and not (
                local and parts.scheme in ("http", "https")):
            raise GatewayError("VERCEL_API_BASE must be https://api.vercel.com (or a localhost test server)")
        self.token = os.environ.get("VERCEL_TOKEN")
        if not self.token:
            raise GatewayError("--execute needs VERCEL_TOKEN in the environment; otherwise run the MCP call and record it")
        if not pol["vercel"]["project_id"]:
            raise GatewayError("set [vercel].project_id in the policy")
        handlers = [_NoRedirect()] + ([urllib.request.ProxyHandler({})] if local else [])
        self.opener = urllib.request.build_opener(*handlers)
        _, self.team, self.query = scope(pol)
        self.project = pol["vercel"]["project_id"]

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token, "Content-Type": "application/json",
            "User-Agent": "live-defense-gateway/" + VERSION})
        try:
            with self.opener.open(req, timeout=30) as resp:        # nosec B310: scheme and host checked above
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read(2000).decode("utf-8", "replace")
            try:
                detail = json.loads(detail).get("error", {}).get("message") or detail
            except (json.JSONDecodeError, AttributeError):
                pass
            raise GatewayError("Vercel API %s %s → HTTP %d: %s" % (method, path.split("?")[0], exc.code,
                                                                   sanitize(detail, 300)))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GatewayError("Vercel API unreachable: %s" % sanitize(str(exc), 200))
        return json.loads(raw) if raw.strip() else None

    def patch(self, body):
        return self.call("PATCH", "/v1/security/firewall/config?" + self.query, body)

    def active(self):
        cfg = self.call("GET", "/v1/security/firewall/config/active?" + self.query) or {}
        return cfg["active"] if isinstance(cfg.get("active"), dict) else cfg

    def attack_mode(self, body):
        return self.call("POST", "/v1/security/attack-mode" + ("?teamId=" + self.team if self.team else ""), body)


def tagged(entry, aid, kind):
    text = (entry.get("notes") or "") if kind == "ip" else "%s %s" % (entry.get("name") or "", entry.get("description") or "")
    return aid in text


def find_entry(cfg, aid, kind, ref=None):
    entries = cfg.get("ips" if kind == "ip" else "rules") or []
    if ref:
        for e in entries:
            if e.get("id") == ref:
                return e
    for e in entries:
        if tagged(e, aid, kind):
            return e
    return None


def execute_vercel(spec, plan, pol, aid):
    api = VercelAPI(pol)
    a = spec["action"]
    if a in ("block-ip", "rate-limit", "deny-pattern"):
        kind = "ip" if a == "block-ip" else "rules"
        api.patch(plan["rest"]["body"])
        cfg = api.active()
        entry = find_entry(cfg, aid, kind)
        if not entry:
            return "failed", None, ("not found in the ACTIVE config after the write: it may sit in an unpublished "
                                    "draft. Review the draft in the dashboard; do not publish other people's changes.")
        return "applied", str(entry.get("id")), "verified in active config version %s" % cfg.get("version")
    if a == "managed-rule":
        p = spec["params"]
        before = api.active()
        prior = (before.get("crs") or {}).get(p["group"]) if "group" in p else \
            (before.get("managedRules") or {}).get(p["ruleset"])
        api.patch(plan["rest"]["body"])
        after = api.active()
        now = (after.get("crs") or {}).get(p["group"]) if "group" in p else (after.get("managedRules") or {}).get(p["ruleset"])
        if not (isinstance(now, dict) and now.get("active") and now.get("action", p["mode"]) == p["mode"]):
            return "failed", None, "managed rule not active with action %s after the write" % p["mode"]
        return "applied", spec["target"], "verified; prior state: %s" % json.dumps(prior, sort_keys=True)
    if a == "attack-mode":
        resp = api.attack_mode(plan["rest"]["body"]) or {}
        if resp.get("attackModeEnabled") is True:
            return "applied", "attack-mode", "enabled until %s" % plan["rest"]["body"]["attackModeActiveUntil"]
        return "failed", None, "the API did not confirm attack mode"
    raise GatewayError("the gateway does not run %s itself: make the MCP call after approval, then record it" % a)


def remove_vercel(act, pol):
    api = VercelAPI(pol)
    a, aid = act["action"], act["action_id"]
    if a == "attack-mode":
        resp = api.attack_mode({"projectId": api.project, "attackModeEnabled": False}) or {}
        if resp.get("attackModeEnabled") is False:
            return "removed", "attack-mode", "attack mode off"
        return "failed", None, "the API did not confirm attack mode is off"
    if a not in ("block-ip", "rate-limit", "deny-pattern"):
        raise GatewayError("%s is not undone automatically: %s" % (a, vercel_undo(act, pol).get("manual")))
    kind = "ip" if a == "block-ip" else "rules"
    cfg = api.active()
    entry = find_entry(cfg, aid, kind, act.get("ref"))
    if entry is None:
        return "removed", act.get("ref"), "not present in the active config (already gone)"
    if not tagged(entry, aid, kind):
        raise Refused("entry %s does not carry %s: it was not created by this action, leaving it alone"
                      % (sanitize(entry.get("id"), 60), aid))
    api.patch({"action": ("ip" if kind == "ip" else "rules") + ".remove", "id": entry["id"], "value": None})
    if find_entry(api.active(), aid, kind, entry["id"]):
        return "failed", entry["id"], "still present after removal"
    return "removed", str(entry["id"]), "verified gone from the active config"


def run_argv(argv, stdin=None):
    exe = argv[0] if os.path.isabs(argv[0]) else shutil.which(argv[0])
    if not exe:
        raise GatewayError("%s not found on PATH" % argv[0])
    # argv list, no shell; every element is a validated IP or a policy identifier.
    proc = subprocess.run([exe] + argv[1:], input=stdin, capture_output=True, text=True, timeout=20, check=False)  # nosec B603  # nosemgrep
    return proc.returncode, sanitize(proc.stderr or proc.stdout, 300)


def execute_nft(spec, plan, pol, aid):
    if spec["action"] != "block-ip":
        raise GatewayError("the nftables executor only blocks addresses; do the rest by hand and record it")
    code, err = run_argv(plan["argv"])
    if code != 0:
        return "failed", None, "nft add failed: %s" % err
    code, err = run_argv(plan["verify"]["argv"])
    if code != 0:
        return "failed", None, "nft get did not find the element: %s" % err
    p = spec["params"]
    return "applied", "nft:%s:%s" % (pol["nftables"]["set4" if p["version"] == 4 else "set6"], p["ip"]), "verified with nft get"


def nft_renew_batch(pol, p, ttl):
    """Swap the element's timeout in one transaction: add (a no-op when it is
    there), delete, add with the new timeout. Adding an existing element keeps
    its old timeout, and a separate delete-then-add would leave the address
    unblocked if the add failed; in one batch, all of it happens or none."""
    n = pol["nftables"]
    where = "%s %s %s" % (n["family"], n["table"], n["set4"] if p["version"] == 4 else n["set6"])
    return "add element %s { %s timeout %ds }\ndelete element %s { %s }\nadd element %s { %s timeout %ds }\n" % (
        where, p["ip"], ttl, where, p["ip"], where, p["ip"], ttl)


def renew_nft(spec, plan, pol, ttl):
    p = spec["params"]
    code, err = run_argv([pol["nftables"]["binary"], "-f", "-"], stdin=nft_renew_batch(pol, p, ttl))
    if code != 0:
        return "failed", None, "nft renewal batch failed, nothing changed: %s" % err
    code, err = run_argv(plan["verify"]["argv"])
    if code != 0:
        return "failed", None, "nft get did not find the element: %s" % err
    return "applied", "nft:%s:%s" % (pol["nftables"]["set4" if p["version"] == 4 else "set6"], p["ip"]), \
        "renewed in one nft transaction, verified with nft get"


def remove_nft(act, pol):
    p = act.get("params") or {}
    code, err = run_argv(nft_argv(pol, p.get("ip"), p.get("version"), "delete"))
    if code != 0 and not re.search(r"no such file|does not exist|not found", err or "", re.IGNORECASE):
        return "failed", act.get("ref"), "nft delete failed: %s" % err
    return "removed", act.get("ref"), "deleted" if code == 0 else "already expired by the set timeout"


EXECUTE = {"vercel": execute_vercel, "nftables": execute_nft}


def preflight(pol, spec):
    """Fail before authorizing when --execute cannot possibly work."""
    platform = pol["general"]["platform"]
    if platform == "vercel":
        if spec["action"] == "rollback":
            raise GatewayError("the gateway does not roll back deployments itself: apply without --execute, "
                               "make the MCP call after approval, then record it")
        VercelAPI(pol)
    elif platform == "nftables":
        if spec["action"] != "block-ip":
            raise GatewayError("the nftables executor only blocks addresses: apply without --execute")
        binary = pol["nftables"]["binary"]
        if not (os.path.isabs(binary) or shutil.which(binary)):
            raise GatewayError("%s not found on PATH" % binary)
    else:
        raise GatewayError("platform %s has no executor: apply without --execute, act by hand, then record" % platform)
REMOVE = {"vercel": remove_vercel, "nftables": remove_nft}


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
def base_event(kind, **fields):
    return dict({"ts": iso(utcnow()), "event": kind, "gateway": VERSION}, **fields)


def cmd_check_apply(args, pol):
    applying = args.command == "apply"
    if args.incident and not INCIDENT_RX.match(args.incident):
        raise GatewayError("--incident must look like INC-20261220-1a2b3c4d")
    approved_by = getattr(args, "approved_by", None)
    if approved_by and not APPROVER_RX.match(approved_by):
        raise GatewayError("--approved-by must be the approving person's name (letters, digits, . @ - ' and spaces)")
    if applying and not args.reason:
        raise GatewayError("apply needs --reason (why, in a sentence; stays in the local audit log)")
    reason = sanitize(args.reason)
    warnings, now = [], utcnow()
    audit = Audit(pol["_state_dir"])
    out = {"command": args.command, "action": args.action, "mode": pol["general"]["mode"],
           "platform": pol["general"]["platform"], "policy": pol["_source"]}
    common = {"action": args.action, "incident": args.incident, "reason": reason, "platform": out["platform"],
              "mode": out["mode"]}
    try:
        spec = SPECS[args.action](args, pol, warnings)
        tier = resolve_tier(spec, pol)
    except Refused as exc:
        out.update(status="refused", reasons=[str(exc)], warnings=warnings)
        if applying:
            audit.append(base_event("refused", target=sanitize(getattr(args, "target", None), 80), detail=str(exc), **common))
        return out, REFUSED
    ttl = resolve_ttl(spec, args, pol, warnings)
    expires = now + dt.timedelta(seconds=ttl) if ttl else None
    aid = "A-%s-%s" % (now.strftime("%Y%m%dT%H%M%SZ"), secrets.token_hex(3))
    tag = "live-defense %s until %s%s" % (aid, iso(expires) or "removed-by-hand", " " + args.incident if args.incident else "")
    if pol["general"]["platform"] == "vercel" and not pol["vercel"]["project_id"]:
        warnings.append("[vercel].project_id is not set: the plan shows a placeholder")
    plan = build_plan(spec, pol, aid, tag, expires, ttl)
    out.update(action_id=aid, tier=tier, target=spec["target"], expires_at=iso(expires), tag=tag, plan=plan,
               warnings=warnings)
    common.update(action_id=aid, target=spec["target"], tier=tier, params=spec["params"])

    if applying and args.execute and pol["general"]["mode"] == "enforce":
        preflight(pol, spec)
    with audit.lock():
        events = audit.events()
        try:
            renewal = decide(spec, tier, pol, events, now, approved_by, getattr(args, "renew", False))
        except Refused as exc:
            out.update(status="refused", reasons=[str(exc)])
            if applying:
                audit.append(base_event("refused", detail=str(exc), **common))
            return out, REFUSED
        except NeedsApproval as exc:
            out.update(status="needs-approval", reasons=[str(exc)],
                       next="ask a human; once they approve, rerun apply with --approved-by \"<their name>\"")
            if applying:
                audit.append(base_event("needs-approval", detail=str(exc), expires_at=iso(expires), **common))
            return out, APPROVAL
        if not applying:
            out.update(status="ok", next="apply would authorize this (mode: %s)" % pol["general"]["mode"],
                       note="preview only: apply assigns its own action id; execute only a plan printed by apply")
            if renewal:
                out["renews"] = renewal["action_id"]
            return out, OK
        if pol["general"]["mode"] == "dry-run":
            audit.append(base_event("dry-run", expires_at=iso(expires), approved_by=approved_by, **common))
            out.update(status="dry-run", next="dry-run: do NOT execute this plan. Set [general].mode = \"enforce\" to act.")
            return out, OK
        if renewal:
            rid = renewal["action_id"]          # a renewal extends the live action; it keeps that id
            tag = "live-defense %s until %s%s" % (rid, iso(expires), " " + args.incident if args.incident else "")
            plan = build_plan(spec, pol, rid, tag, expires, ttl)
            renewed = base_event("renewed", expires_at=iso(expires), approved_by=approved_by,
                                 **dict(common, action_id=rid))
            out.update(status="renewed", action_id=rid, tag=tag, plan=plan)
            if not native_expiry(spec["action"], pol["general"]["platform"]):
                audit.append(renewed)
                out.update(plan=None, next="nothing to call: the audit log now holds the later expiry "
                                           "(the firewall note keeps the first one)")
                return out, OK
            if pol["general"]["platform"] == "nftables":
                out["plan"] = dict(plan, argv=None, cli=["nft -f - <<'EOF'\n%sEOF" % nft_renew_batch(pol, spec["params"], ttl)])
            out["next"] = "make the plan's call so the platform's own timer matches the new expiry"
            if not args.execute:
                audit.append(renewed)
                return out, OK
            try:
                if pol["general"]["platform"] == "nftables":
                    status, ref, detail = renew_nft(spec, plan, pol, ttl)
                else:
                    status, ref, detail = EXECUTE[pol["general"]["platform"]](spec, plan, pol, rid)
            except GatewayError as exc:
                status, ref, detail = "failed", None, str(exc)
            ok = status == "applied"
            # Only a renewal that happened moves the expiry; a failed one leaves the
            # live action as it was, so it must not be logged as "failed" either.
            audit.append(renewed if ok else base_event("renew-failed", action_id=rid, action=args.action,
                                                         detail=detail, by="gateway"))
            out.update(status="renewed" if ok else "renew-failed", detail=detail, refreshed=ok,
                       next="done: the platform now ends it at %s" % iso(expires) if ok else
                            "the platform kept the old expiry; read detail, then retry or let it run out")
            return out, OK if ok else ERROR
        audit.append(base_event("authorized", expires_at=iso(expires), approved_by=approved_by, **common))

    out["undo"] = undo_plan(dict(common, expires_at=iso(expires), ref=None), pol)
    record = "python3 scripts/respond.py record %s --status applied --ref <id from the verify step>" % aid
    if not args.execute:
        out.update(status="authorized", record=record,
                   next="make the plan's call exactly as printed, verify it, then run the record command "
                        "(or --status failed with --detail)")
        return out, OK
    executor = EXECUTE.get(pol["general"]["platform"])
    if not executor:
        out.update(status="authorized", record=record, next="no executor for this platform: do it by hand, then record")
        return out, OK
    try:
        status, ref, detail = executor(spec, plan, pol, aid)
    except GatewayError as exc:
        status, ref, detail = "failed", None, str(exc)
    audit.append(base_event(status, action_id=aid, action=args.action, ref=ref, detail=detail, by="gateway"))
    out.update(status=status, ref=ref, detail=detail)
    return out, OK if status == "applied" else ERROR


def cmd_record(args, pol):
    if args.ref and not REF_RX.match(args.ref):
        raise GatewayError("--ref must be the firewall entry id (letters, digits, _ . : / -)")
    audit = Audit(pol["_state_dir"])
    with audit.lock():
        acts = replay(audit.events())
        act = acts.get(args.action_id)
        if not act:
            raise GatewayError("no authorized action %s in %s" % (args.action_id, audit.path))
        if args.status == "applied" and act["status"] not in ("authorized", "applied"):
            raise GatewayError("%s is %s: cannot mark it applied" % (args.action_id, act["status"]))
        ev = audit.append(base_event(args.status, action_id=args.action_id, action=act["action"],
                                     ref=args.ref, detail=sanitize(args.detail, 300), by="agent"))
    return {"status": "recorded", "event": ev}, OK


def due_actions(pol, now):
    acts = replay(Audit(pol["_state_dir"]).events())
    due = []
    for a in acts.values():
        if a["status"] in LIVE and a.get("expires_at") and parse_iso(a["expires_at"]) <= now:
            due.append(a)
    return due


def native_expiry(action, platform):
    """Vercel ends attack mode by itself; an nft set timeout drops the element."""
    return (action == "attack-mode" and platform == "vercel") or (action == "block-ip" and platform == "nftables")


def remove_action(act, pol, execute, why):
    """Remove one action (expiry or revert) and log the outcome."""
    audit = Audit(pol["_state_dir"])
    item = {"action_id": act["action_id"], "action": act["action"], "target": act["target"],
            "expires_at": act.get("expires_at"), "undo": undo_plan(act, pol)}
    platform = act.get("platform") or pol["general"]["platform"]
    if why == "expired" and native_expiry(act["action"], platform):
        audit.append(base_event("removed", action_id=act["action_id"], action=act["action"], ref=act.get("ref"),
                                detail="expired on the platform's own timer", by="gateway"))
        item.update(status="removed", detail="expired on the platform's own timer")
        return item
    remover = REMOVE.get(platform)
    if not execute or not remover:
        item.update(status="due" if why == "expired" else "revert-requested",
                    record="python3 scripts/respond.py record %s --status removed --ref <id>" % act["action_id"],
                    next="run the undo call (check the tag first), verify, then record")
        return item
    try:
        status, ref, detail = remover(act, pol)
    except (GatewayError, Refused) as exc:
        status, ref, detail = "failed", act.get("ref"), str(exc)
    audit.append(base_event(status, action_id=act["action_id"], action=act["action"], ref=ref,
                            detail="%s: %s" % (why, detail), by="gateway"))
    item.update(status=status, detail=detail)
    return item


def cmd_expire(args, pol):
    now = utcnow()
    results = [remove_action(a, pol, args.execute, "expired") for a in due_actions(pol, now)]
    failed = any(r["status"] == "failed" for r in results)
    return {"now": iso(now), "due": len(results), "results": results,
            "note": None if results else "nothing has expired"}, ERROR if failed else OK


def cmd_revert(args, pol):
    acts = replay(Audit(pol["_state_dir"]).events())
    act = acts.get(args.action_id)
    if not act:
        raise GatewayError("no action %s in the audit log" % args.action_id)
    if act["status"] not in LIVE:
        return {"status": act["status"], "note": "%s is not live" % args.action_id}, OK
    Audit(pol["_state_dir"]).append(base_event("revert-requested", action_id=act["action_id"], action=act["action"],
                                                detail=sanitize(args.reason), by="agent"))
    item = remove_action(act, pol, args.execute, "reverted")
    return item, ERROR if item["status"] == "failed" else OK


def cmd_status(args, pol):
    audit = Audit(pol["_state_dir"])
    events = audit.events()
    now = utcnow()
    acts = replay(events)
    live = [dict(a, overdue=bool(a.get("expires_at") and parse_iso(a["expires_at"]) <= now))
            for a in acts.values() if a["status"] in LIVE]
    pending = [e for e in events if e.get("event") == "needs-approval" and e.get("ts")
               and parse_iso(e["ts"]) > now - dt.timedelta(hours=24)]
    return {"policy": pol["_source"], "mode": pol["general"]["mode"], "platform": pol["general"]["platform"],
            "kill_switch": {"path": pol["_kill"], "engaged": os.path.exists(pol["_kill"])},
            "budget": {"auto_actions_last_hour": auto_actions_since(events, now - dt.timedelta(hours=1)),
                       "max_per_hour": pol["limits"]["max_auto_actions_per_hour"]},
            "live": live, "overdue": sum(1 for a in live if a["overdue"]),
            "awaiting_approval_24h": [{k: e.get(k) for k in ("ts", "action_id", "action", "target", "detail")}
                                      for e in pending],
            "audit": {"path": audit.path, "events": len(events), "chain": audit.verify_chain()}}, OK


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------
def add_action_args(name, p):
    if name == "block-ip":
        p.add_argument("target", help="IP address or CIDR range")
        p.add_argument("--mode", choices=["deny", "challenge"], default="deny")
        p.add_argument("--ttl", help="e.g. 1h, 6h, 24h (default from [limits].default_ttl)")
    elif name == "rate-limit":
        p.add_argument("--path", required=True)
        p.add_argument("--match", choices=["prefix", "exact", "regex"], default="prefix")
        p.add_argument("--method", choices=["GET", "POST", "PUT", "PATCH", "DELETE"])
        p.add_argument("--limit", type=int, required=True, help="requests per window per client")
        p.add_argument("--window", type=int, default=60, help="seconds, 10-3600")
        p.add_argument("--key", choices=["ip", "ja4"], default="ip")
        p.add_argument("--then", choices=["rate_limit", "challenge", "deny", "log"], default="rate_limit")
        p.add_argument("--ttl")
    elif name == "deny-pattern":
        p.add_argument("--path-prefix")
        p.add_argument("--path-exact")
        p.add_argument("--path-regex")
        p.add_argument("--confirm-unused-path", action="store_true",
                       help="assert the app never serves this path (logs show only 404s)")
        p.add_argument("--ua-substring")
        p.add_argument("--ja4")
        p.add_argument("--query-key")
        p.add_argument("--query-regex")
        p.add_argument("--mode", choices=["deny", "challenge", "log"], default="deny")
        p.add_argument("--persist", choices=PERSIST, help="keep acting on a matching client for this long")
        p.add_argument("--ttl")
    elif name == "attack-mode":
        p.add_argument("--ttl", help="at most 24h")
    elif name == "managed-rule":
        p.add_argument("--group", choices=CRS_GROUPS)
        p.add_argument("--ruleset", choices=sorted(RULESETS))
        p.add_argument("--mode", choices=["log", "deny", "challenge"], default="log")
    elif name == "rollback":
        p.add_argument("--deployment", required=True, help="the deployment to roll back TO (dpl_…)")


def build_parser():
    ap = argparse.ArgumentParser(prog="respond.py", description=__doc__.split("\n\n")[0],
                                 epilog=__doc__.split("\n\n", 1)[1], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--policy", help="live-defense.toml (default: $LIVE_DEFENSE_POLICY or ./live-defense.toml)")
    sub = ap.add_subparsers(dest="command", required=True)
    for cmd in ("check", "apply"):
        cp = sub.add_parser(cmd, help="validate only" if cmd == "check" else "authorize (and optionally execute)")
        actions = cp.add_subparsers(dest="action", required=True)
        for name in ACTIONS:
            p = actions.add_parser(name)
            p.add_argument("--policy", default=argparse.SUPPRESS)
            p.add_argument("--incident", help="incident id from detect.py (INC-…)")
            p.add_argument("--reason", help="one sentence; stays in the local audit log")
            if cmd == "apply":
                p.add_argument("--execute", action="store_true", help="make the call (needs credentials)")
                p.add_argument("--approved-by", help="name of the human who approved (tier 2, or over budget)")
                p.add_argument("--renew", action="store_true", help="extend the live identical action")
            else:
                p.set_defaults(execute=False, approved_by=None, renew=False)
            add_action_args(name, p)
    rp = sub.add_parser("record", help="log the outcome of a call you made")
    rp.add_argument("action_id")
    rp.add_argument("--status", choices=["applied", "failed", "removed"], required=True)
    rp.add_argument("--ref", help="firewall entry id from the verify step")
    rp.add_argument("--detail")
    rp.add_argument("--policy", default=argparse.SUPPRESS)
    ep = sub.add_parser("expire", help="list or remove actions past their expiry")
    ep.add_argument("--execute", action="store_true")
    ep.add_argument("--policy", default=argparse.SUPPRESS)
    vp = sub.add_parser("revert", help="remove one action early")
    vp.add_argument("action_id")
    vp.add_argument("--execute", action="store_true")
    vp.add_argument("--reason")
    vp.add_argument("--policy", default=argparse.SUPPRESS)
    sp = sub.add_parser("status", help="mode, budget, live actions, audit chain")
    sp.add_argument("--policy", default=argparse.SUPPRESS)
    return ap


HEADLESS = "LIVE_DEFENSE_HEADLESS"


def headless_refusal(args):
    """An unattended agent reads attacker-written logs with nobody watching.
    While the variable is present, whatever its value (a command can set it
    empty, it cannot remove it), the steps only a person should take are off:
    approving, lifting a block early, editing the record, swapping the policy."""
    if HEADLESS not in os.environ:
        return None
    if args.command in ("revert", "record"):
        return "%s is for a person in a session; in a headless run actions end by expiring" % args.command
    if getattr(args, "approved_by", None):
        return "approvals are not accepted in a headless run: tier-2 steps wait for a person in a session"
    if getattr(args, "policy", None):
        return ("--policy is not accepted in a headless run: the policy comes from $LIVE_DEFENSE_POLICY "
                "or ./live-defense.toml")
    return None


def main(argv=None):
    args = build_parser().parse_args(argv)
    refusal = headless_refusal(args)
    if refusal:
        with contextlib.suppress(GatewayError, OSError):   # an attempt is evidence; log it if we can
            audit = Audit(load_policy(None)["_state_dir"])
            with audit.lock():
                audit.append(base_event("refused", command=args.command, detail=refusal, headless=True))
        print(json.dumps({"status": "refused", "reasons": [refusal], "headless": True}, indent=2))
        return REFUSED
    try:
        pol = load_policy(args.policy)
        handler = {"check": cmd_check_apply, "apply": cmd_check_apply, "record": cmd_record,
                   "expire": cmd_expire, "revert": cmd_revert, "status": cmd_status}[args.command]
        out, code = handler(args, pol)
    except GatewayError as exc:
        out, code = {"status": "error", "error": str(exc)}, ERROR
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
