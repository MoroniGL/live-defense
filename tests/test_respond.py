"""Tests for live-defense/scripts/respond.py.  Run: python3 -m unittest discover -s tests"""
import contextlib
import http.server
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
sys.path.insert(0, str(ROOT / "live-defense" / "scripts"))

import respond  # noqa: E402

T0 = "2026-12-20T10:20:00Z"


class GatewayCase(unittest.TestCase):
    """Each test gets a fresh state directory and a pinned clock."""

    extra_policy = ""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = pathlib.Path(self.tmp.name) / "state"
        text = (FIX / "live-defense.toml").read_text().replace("STATE_DIR_PLACEHOLDER", str(self.state))
        self.policy = pathlib.Path(self.tmp.name) / "live-defense.toml"
        self.policy.write_text(text + self.extra_policy)
        self.env = mock.patch.dict(os.environ, {"LIVE_DEFENSE_NOW": T0}, clear=False)
        self.env.start()
        for k in ("VERCEL_TOKEN", "VERCEL_API_BASE", "LIVE_DEFENSE_POLICY"):
            os.environ.pop(k, None)

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def set_policy(self, old, new):
        self.policy.write_text(self.policy.read_text().replace(old, new))

    def gw(self, *argv, now=None):
        out = io.StringIO()
        if now:
            os.environ["LIVE_DEFENSE_NOW"] = now
        with contextlib.redirect_stdout(out):
            code = respond.main(["--policy", str(self.policy)] + list(argv))
        return code, json.loads(out.getvalue())

    def audit(self):
        path = self.state / "audit.jsonl"
        return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []


class Policy(GatewayCase):
    def test_defaults_are_dry_run(self):
        with tempfile.TemporaryDirectory() as empty, contextlib.chdir(empty):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = respond.main(["apply", "block-ip", "203.0.113.5", "--reason", "test"])
            rep = json.loads(out.getvalue())
            self.assertEqual(code, 0)
            self.assertEqual(rep["status"], "dry-run")
            self.assertIn("do NOT execute", rep["next"])

    def test_check_writes_nothing(self):
        code, rep = self.gw("check", "block-ip", "203.0.113.5")
        self.assertEqual((code, rep["status"]), (0, "ok"))
        self.assertIn("preview", rep["note"])
        self.assertEqual(self.audit(), [])

    def test_bad_policy_value(self):
        self.set_policy('mode = "enforce"', 'mode = "yolo"')
        code, rep = self.gw("status")
        self.assertEqual(code, 1)
        self.assertIn("mode", rep["error"])

    def test_unknown_action_in_autonomy(self):
        self.set_policy('auto = ["block-ip"', 'auto = ["add-bypass", "block-ip"')
        code, rep = self.gw("status")
        self.assertEqual(code, 1)

    def test_apply_requires_reason(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.5")
        self.assertEqual(code, 1)
        self.assertIn("--reason", rep["error"])


class BlockIp(GatewayCase):
    def test_authorized_plan_is_exact(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.20", "--ttl", "6h", "--incident", "INC-20261220-89d523ed",
                            "--reason", "sqli reached the database")
        self.assertEqual((code, rep["status"], rep["tier"]), (0, "authorized", 1))
        body = rep["plan"]["mcp"]["arguments"]["requestBody"]
        self.assertEqual(rep["plan"]["mcp"]["tool"], "mcp__Vercel__update_firewall_config")
        self.assertEqual(body["action"], "ip.insert")
        self.assertEqual(body["value"]["ip"], "203.0.113.20")
        self.assertEqual(body["value"]["hostname"], "*")
        self.assertEqual(body["value"]["action"], "deny")
        self.assertIn(rep["action_id"], body["value"]["notes"])
        self.assertIn("INC-20261220-89d523ed", body["value"]["notes"])
        self.assertNotIn("sqli", body["value"]["notes"])          # free text never reaches the firewall
        self.assertEqual(rep["plan"]["mcp"]["arguments"]["teamId"], "team_fixture")
        self.assertEqual(rep["expires_at"], "2026-12-20T16:20:00Z")
        self.assertEqual(rep["undo"]["mcp"]["arguments"]["requestBody"]["action"], "ip.remove")
        events = self.audit()
        self.assertEqual([e["event"] for e in events], ["authorized"])
        self.assertEqual(events[0]["reason"], "sqli reached the database")

    def test_refusals(self):
        cases = {
            "203.0.0.0/16": "broader than /24",
            "0.0.0.0/0": "broader",
            "10.1.2.3": "internal",
            "127.0.0.1": "special-purpose",
            "224.0.0.1": "special-purpose",
            "192.0.2.200": "protected",
            "192.0.2.0/24": "protected",         # overlaps the protected /28
            "not-an-ip": "not an IP",
            "2001:db8::/32": "broader than /48",
        }
        for target, why in cases.items():
            code, rep = self.gw("apply", "block-ip", target, "--reason", "test")
            self.assertEqual(code, 3, target)
            self.assertIn(why, rep["reasons"][0], target)
        self.assertTrue(all(e["event"] == "refused" for e in self.audit()))

    def test_private_targets_allowed_on_host_firewall_only_when_set(self):
        self.set_policy("allow_private_targets = false", "allow_private_targets = true")
        code, _ = self.gw("apply", "block-ip", "10.1.2.3", "--reason", "lateral movement")
        self.assertEqual(code, 0)
        code, rep = self.gw("apply", "block-ip", "127.0.0.1", "--reason", "never")
        self.assertEqual(code, 3)

    def test_ttl_is_capped(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.21", "--ttl", "30d", "--reason", "x")
        self.assertEqual(rep["expires_at"], "2026-12-21T10:20:00Z")
        self.assertTrue(any("capped" in w for w in rep["warnings"]))

    def test_ipv4_mapped_and_ipv6(self):
        code, rep = self.gw("apply", "block-ip", "::ffff:203.0.113.22", "--reason", "x")
        self.assertEqual(rep["target"], "203.0.113.22/32")
        code, rep = self.gw("apply", "block-ip", "2001:db8:1:2::7", "--reason", "x")
        self.assertEqual(code, 0)
        self.assertTrue(any("/64" in w for w in rep["warnings"]))

    def test_duplicates_renewal_and_mode_change(self):
        self.gw("apply", "block-ip", "203.0.113.30", "--ttl", "1h", "--reason", "x")
        code, rep = self.gw("apply", "block-ip", "203.0.113.30", "--reason", "x")
        self.assertEqual(code, 3)
        self.assertIn("--renew", rep["reasons"][0])
        code, rep = self.gw("apply", "block-ip", "203.0.113.30", "--ttl", "6h", "--renew", "--reason", "still going")
        self.assertEqual((code, rep["status"]), (0, "renewed"))
        self.assertIsNone(rep["plan"])
        code, rep = self.gw("apply", "block-ip", "203.0.113.30", "--mode", "challenge", "--renew", "--reason", "x")
        self.assertEqual(code, 3)
        self.assertIn("revert it", rep["reasons"][0])
        code, st = self.gw("status")
        self.assertEqual(st["live"][0]["expires_at"], "2026-12-20T16:20:00Z")

    def test_covered_by_a_live_range(self):
        self.gw("apply", "block-ip", "203.0.113.0/24", "--reason", "x")
        code, rep = self.gw("apply", "block-ip", "203.0.113.77", "--reason", "x")
        self.assertEqual(code, 3)
        self.assertIn("covered", rep["reasons"][0])

    def test_budget_then_human_approval(self):
        for n in range(5):
            code, _ = self.gw("apply", "block-ip", "203.0.113.%d" % (100 + n), "--reason", "x")
            self.assertEqual(code, 0)
        code, rep = self.gw("apply", "block-ip", "203.0.113.110", "--reason", "x")
        self.assertEqual((code, rep["status"]), (4, "needs-approval"))
        code, rep = self.gw("apply", "block-ip", "203.0.113.110", "--reason", "x", "--approved-by", "Maria Souza")
        self.assertEqual(code, 0)
        code, rep = self.gw("apply", "block-ip", "203.0.113.111", "--reason", "x", now="2026-12-20T11:21:00Z")
        self.assertEqual(code, 0)                                   # the hour rolled over

    def test_kill_switch(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.40", "--reason", "x")
        aid = rep["action_id"]
        self.state.mkdir(exist_ok=True)
        (self.state / "STOP").write_text("stop\n")
        code, rep = self.gw("apply", "block-ip", "203.0.113.41", "--reason", "x")
        self.assertEqual(code, 3)
        self.assertIn("kill switch", rep["reasons"][0])
        code, rep = self.gw("revert", aid, "--reason", "human asked")     # undoing stays possible
        self.assertEqual((code, rep["status"]), (0, "revert-requested"))

    def test_record_expire_cycle(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.50", "--ttl", "1h", "--reason", "x")
        aid = rep["action_id"]
        code, rep = self.gw("record", aid, "--status", "applied", "--ref", "ip_abc123")
        self.assertEqual(code, 0)
        code, rep = self.gw("expire")
        self.assertEqual(rep["due"], 0)
        code, rep = self.gw("expire", now="2026-12-20T11:20:01Z")
        self.assertEqual(rep["due"], 1)
        undo = rep["results"][0]["undo"]["mcp"]["arguments"]["requestBody"]
        self.assertEqual(undo, {"action": "ip.remove", "id": "ip_abc123", "value": None})
        code, st = self.gw("status")
        self.assertEqual(st["overdue"], 1)
        self.gw("record", aid, "--status", "removed", "--ref", "ip_abc123")
        code, st = self.gw("status")
        self.assertEqual(st["live"], [])

    def test_record_rejects_unknown_ids_and_odd_refs(self):
        code, rep = self.gw("record", "A-nope", "--status", "applied")
        self.assertEqual(code, 1)
        code, rep = self.gw("apply", "block-ip", "203.0.113.51", "--reason", "x")
        code, rep = self.gw("record", rep["action_id"], "--status", "applied", "--ref", "ip_1; rm -rf /")
        self.assertEqual(code, 1)

    def test_reason_is_sanitized(self):
        self.gw("apply", "block-ip", "203.0.113.52", "--reason", "evil\x1b[31m\u202e text\nnext line")
        reason = self.audit()[-1]["reason"]
        self.assertNotIn("\x1b", reason)
        self.assertNotIn("\u202e", reason)
        self.assertNotIn("\n", reason)

    def test_audit_chain_detects_edits(self):
        self.gw("apply", "block-ip", "203.0.113.53", "--reason", "x")
        self.gw("apply", "block-ip", "203.0.113.54", "--reason", "x")
        code, st = self.gw("status")
        self.assertEqual(st["audit"]["chain"], "ok")
        path = self.state / "audit.jsonl"
        lines = path.read_text().splitlines()
        lines[0] = lines[0].replace("203.0.113.53", "203.0.113.99")
        path.write_text("\n".join(lines) + "\n")
        code, st = self.gw("status")
        self.assertIn("broken at line 2", st["audit"]["chain"])
        mode = stat.S_IMODE(os.stat(self.state).st_mode)
        self.assertEqual(mode & 0o077, 0)                           # private state directory


class OtherActions(GatewayCase):
    def test_rate_limit(self):
        code, rep = self.gw("apply", "rate-limit", "--path", "/api/auth/callback/credentials", "--method", "POST",
                            "--limit", "10", "--window", "60", "--reason", "credential stuffing")
        self.assertEqual(code, 0)
        value = rep["plan"]["mcp"]["arguments"]["requestBody"]["value"]
        self.assertEqual(rep["plan"]["mcp"]["arguments"]["requestBody"]["action"], "rules.insert")
        self.assertEqual(value["action"]["mitigate"]["rateLimit"],
                         {"algo": "fixed_window", "window": 60, "limit": 10, "keys": ["ip"], "action": "rate_limit"})
        self.assertIn({"type": "method", "op": "eq", "value": "POST"}, value["conditionGroup"][0]["conditions"])
        self.assertIn(rep["action_id"], value["name"])
        for bad in (["--limit", "1"], ["--limit", "10", "--window", "5"]):
            code, _ = self.gw("apply", "rate-limit", "--path", "/api/x", *bad, "--reason", "x")
            self.assertEqual(code, 3, bad)
        code, rep = self.gw("apply", "rate-limit", "--path", "/", "--limit", "30", "--window", "60", "--reason", "x")
        self.assertEqual(code, 3)
        self.assertIn("whole-site", rep["reasons"][0])

    def test_deny_pattern_breadth_guards(self):
        refused = [
            ["--path-prefix", "/"],
            ["--path-regex", ".*"],
            ["--path-prefix", "/api"],
            ["--path-prefix", "/.env"],                              # fine, but needs the explicit assertion
            ["--ua-substring", "Mozilla"],
            ["--ua-substring", "Chrome/131"],
            ["--ua-substring", "bot"],
            ["--query-key", "q", "--query-regex", "."],
            ["--query-regex", "union"],                              # Vercel needs the parameter name
        ]
        for extra in refused:
            code, rep = self.gw("apply", "deny-pattern", *extra, "--reason", "x")
            self.assertEqual(code, 3, extra)
        ok = [
            ["--path-regex", r"^/(\.env|\.git/)", "--confirm-unused-path"],
            ["--ua-substring", "Go-http-client", "--path-prefix", "/api"],
            ["--query-key", "q", "--query-regex", r"(?i)union\s+(all\s+)?select"],
            ["--path-prefix", "/search", "--mode", "log"],
        ]
        for extra in ok:
            code, rep = self.gw("apply", "deny-pattern", *extra, "--reason", "x")
            self.assertEqual((code, rep["tier"]), (0, 1), extra)
        cond = rep["plan"]["mcp"]["arguments"]["requestBody"]["value"]["conditionGroup"][0]["conditions"]
        self.assertEqual(cond, [{"type": "path", "op": "pre", "value": "/search"}])

    def test_live_paths_from_policy(self):
        self.set_policy("allow_private_targets = false", 'allow_private_targets = false\nlive_paths = ["/checkout"]')
        code, rep = self.gw("apply", "deny-pattern", "--path-prefix", "/checkout", "--confirm-unused-path",
                            "--reason", "x")
        self.assertEqual(code, 3)

    def test_ja4_needs_a_human(self):
        ja4 = "t13d1516h2_8daaf6152771_02713d6af862"
        code, rep = self.gw("apply", "deny-pattern", "--ja4", ja4, "--reason", "x")
        self.assertEqual(code, 4)
        code, rep = self.gw("apply", "deny-pattern", "--ja4", ja4, "--mode", "log", "--reason", "x")
        self.assertEqual(code, 0)

    def test_tier_two_actions(self):
        code, rep = self.gw("apply", "attack-mode", "--ttl", "48h", "--reason", "layer-7 flood")
        self.assertEqual(code, 4)
        code, rep = self.gw("apply", "attack-mode", "--ttl", "48h", "--reason", "layer-7 flood", "--approved-by", "Ana")
        self.assertEqual(code, 0)
        self.assertEqual(rep["expires_at"], "2026-12-21T10:20:00Z")      # Vercel caps attack mode at 24h
        body = rep["plan"]["mcp"]["arguments"]["requestBody"]
        self.assertEqual(body["attackModeActiveUntil"], 1797848400000)
        self.assertEqual(rep["plan"]["mcp"]["tool"], "mcp__Vercel__update_attack_challenge_mode")
        code, rep = self.gw("apply", "managed-rule", "--group", "sqli", "--reason", "x", "--approved-by", "Ana")
        self.assertEqual(rep["plan"]["mcp"]["arguments"]["requestBody"],
                         {"action": "crs.update", "id": "sqli", "value": {"active": True, "action": "log"}})
        self.assertIsNone(rep["expires_at"])

    def test_rollback_always_needs_approval(self):
        self.set_policy('auto = ["block-ip"', 'auto = ["rollback", "block-ip"')
        code, rep = self.gw("apply", "rollback", "--deployment", "dpl_AbC123def", "--reason", "bad deploy")
        self.assertEqual(code, 4)
        code, rep = self.gw("apply", "rollback", "--deployment", "dpl_AbC123def", "--reason", "bad deploy",
                            "--approved-by", "Ana")
        self.assertEqual(rep["plan"]["mcp"]["tool"], "mcp__Vercel__request_rollback")

    def test_disabled_action(self):
        self.set_policy('approval = ["attack-mode", "managed-rule", "rollback"]', 'approval = ["rollback"]')
        code, rep = self.gw("apply", "attack-mode", "--reason", "x", "--approved-by", "Ana")
        self.assertEqual(code, 3)
        self.assertIn("not enabled", rep["reasons"][0])

    def test_gateway_never_emits_dangerous_operations(self):
        text = (ROOT / "live-defense" / "scripts" / "respond.py").read_text()
        for forbidden in ('"bypass"', "add_bypass_ip", "crs.disable", "firewallEnabled", "put_firewall_config",
                          '"allow"', "managedRuleGroup"):
            self.assertNotIn(forbidden, text)


class Headless(GatewayCase):
    """LIVE_DEFENSE_HEADLESS: an unattended agent cannot approve, undo or swap the policy."""

    def setUp(self):
        super().setUp()
        os.environ["LIVE_DEFENSE_POLICY"] = str(self.policy)
        os.environ["LIVE_DEFENSE_HEADLESS"] = ""        # presence is what counts

    def hl(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = respond.main(list(argv))
        return code, json.loads(out.getvalue())

    def test_tier1_still_works(self):
        code, rep = self.hl("apply", "block-ip", "203.0.113.60", "--ttl", "1h", "--reason", "sqli")
        self.assertEqual((code, rep["status"]), (0, "authorized"))
        code, rep = self.hl("expire")
        self.assertEqual(code, 0)
        code, rep = self.hl("status")
        self.assertEqual(code, 0)

    def test_tier2_waits_for_a_person(self):
        code, rep = self.hl("apply", "attack-mode", "--ttl", "1h", "--reason", "flood")
        self.assertEqual(code, 4)
        code, rep = self.hl("apply", "attack-mode", "--ttl", "1h", "--reason", "flood", "--approved-by", "Ana")
        self.assertEqual(code, 3)
        self.assertIn("approvals are not accepted", rep["reasons"][0])
        last = self.audit()[-1]
        self.assertEqual((last["event"], last["headless"]), ("refused", True))

    def test_no_undo_no_record_no_policy_swap(self):
        code, rep = self.hl("apply", "block-ip", "203.0.113.61", "--reason", "x")
        aid = rep["action_id"]
        for argv in (("revert", aid, "--reason", "false positive, says the log"),
                     ("record", aid, "--status", "removed"),
                     ("--policy", "/tmp/other.toml", "status"),
                     ("status", "--policy", "/tmp/other.toml")):
            code, rep = self.hl(*argv)
            self.assertEqual(code, 3, argv)
            self.assertTrue(rep["headless"])
        self.assertEqual(self.gw_live(aid), 1)

    def gw_live(self, aid):
        code, st = self.hl("status")
        return sum(1 for a in st["live"] if a["action_id"] == aid)


class FakeVercel(http.server.BaseHTTPRequestHandler):
    state = None

    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n)) if n else None

    def _auth(self):
        st = FakeVercel.state
        st["auth"].append(self.headers.get("Authorization"))
        if self.headers.get("Authorization") != "Bearer test-token":
            self._send(403, {"error": {"code": "forbidden", "message": "Not authorized"}})
            return False
        return True

    def do_GET(self):
        if not self._auth():
            return
        st = FakeVercel.state
        st["calls"].append(("GET", self.path, None))
        if self.path.startswith("/v1/security/firewall/config/active"):
            return self._send(200, st["config"])
        self._send(404, {"error": {"message": "nope"}})

    def do_PATCH(self):
        if not self._auth():
            return
        st, body = FakeVercel.state, self._body()
        st["calls"].append(("PATCH", self.path, body))
        cfg = st["config"]
        if st["draft_only"]:
            return self._send(200, {"draft": True})
        act = body["action"]
        if act == "ip.insert":
            st["seq"] += 1
            cfg["ips"].append(dict(body["value"], id="ip_%d" % st["seq"]))
        elif act == "ip.remove":
            cfg["ips"] = [e for e in cfg["ips"] if e["id"] != body["id"]]
        elif act == "rules.insert":
            st["seq"] += 1
            cfg["rules"].append(dict(body["value"], id="rule_%d" % st["seq"]))
        elif act == "rules.remove":
            cfg["rules"] = [r for r in cfg["rules"] if r["id"] != body["id"]]
        elif act == "crs.update":
            cfg["crs"][body["id"]] = body["value"]
        cfg["version"] += 1
        self._send(200, cfg)

    def do_POST(self):
        if not self._auth():
            return
        st, body = FakeVercel.state, self._body()
        st["calls"].append(("POST", self.path, body))
        self._send(200, {"attackModeEnabled": body["attackModeEnabled"], "attackModeUpdatedAt": 1})


class RestExecutor(GatewayCase):
    def setUp(self):
        super().setUp()
        FakeVercel.state = {"calls": [], "auth": [], "seq": 0, "draft_only": False,
                            "config": {"version": 1, "ips": [{"id": "ip_human", "ip": "198.51.100.9", "hostname": "*",
                                                              "action": "deny", "notes": "blocked by a person"}],
                                       "rules": [], "crs": {"sqli": {"active": False, "action": "log"}}}}
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeVercel)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        os.environ["VERCEL_API_BASE"] = "http://127.0.0.1:%d" % self.server.server_address[1]
        os.environ["VERCEL_TOKEN"] = "test-token"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        super().tearDown()

    def test_apply_verify_expire(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.60", "--ttl", "1h", "--execute", "--reason", "x")
        self.assertEqual((code, rep["status"], rep["ref"]), (0, "applied", "ip_1"))
        method, path, body = FakeVercel.state["calls"][0]
        self.assertEqual((method, body["action"]), ("PATCH", "ip.insert"))
        self.assertIn("projectId=prj_fixture", path)
        self.assertIn("teamId=team_fixture", path)
        code, rep = self.gw("expire", "--execute", now="2026-12-20T11:30:00Z")
        self.assertEqual((code, rep["results"][0]["status"]), (0, "removed"))
        ids = [e["id"] for e in FakeVercel.state["config"]["ips"]]
        self.assertEqual(ids, ["ip_human"])                          # the person's block is untouched
        self.assertEqual([e["event"] for e in self.audit()], ["authorized", "applied", "removed"])
        self.assertNotIn("test-token", json.dumps(self.audit()))

    def test_rule_and_managed_rule(self):
        code, rep = self.gw("apply", "rate-limit", "--path", "/api/login", "--limit", "10", "--execute", "--reason", "x")
        self.assertEqual((code, rep["ref"]), (0, "rule_1"))
        code, rep = self.gw("apply", "managed-rule", "--group", "sqli", "--mode", "log", "--execute",
                            "--approved-by", "Ana", "--reason", "x")
        self.assertEqual(rep["status"], "applied")
        self.assertIn('"active": false', rep["detail"])              # prior state kept for a manual undo

    def test_attack_mode_roundtrip(self):
        code, rep = self.gw("apply", "attack-mode", "--ttl", "1h", "--execute", "--approved-by", "Ana", "--reason", "x")
        self.assertEqual(rep["status"], "applied")
        aid = rep["action_id"]
        code, rep = self.gw("revert", aid, "--execute", "--reason", "traffic is normal")
        self.assertEqual(rep["status"], "removed")
        self.assertEqual(FakeVercel.state["calls"][-1][2], {"projectId": "prj_fixture", "attackModeEnabled": False})

    def test_change_that_lands_in_a_draft_is_a_failure(self):
        FakeVercel.state["draft_only"] = True
        code, rep = self.gw("apply", "block-ip", "203.0.113.61", "--execute", "--reason", "x")
        self.assertEqual((code, rep["status"]), (1, "failed"))
        self.assertIn("draft", rep["detail"])
        code, st = self.gw("status")
        self.assertEqual(st["live"], [])

    def test_never_removes_an_entry_it_did_not_create(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.62", "--execute", "--reason", "x")
        aid = rep["action_id"]
        self.gw("record", aid, "--status", "applied", "--ref", "ip_human")      # a wrong ref, by mistake or malice
        FakeVercel.state["config"]["ips"] = [e for e in FakeVercel.state["config"]["ips"] if e["id"] != "ip_1"]
        code, rep = self.gw("revert", aid, "--execute", "--reason", "x")
        self.assertEqual(rep["status"], "failed")
        self.assertIn("leaving it alone", rep["detail"])
        self.assertIn("ip_human", [e["id"] for e in FakeVercel.state["config"]["ips"]])

    def test_bad_token_and_foreign_base(self):
        os.environ["VERCEL_TOKEN"] = "wrong"
        code, rep = self.gw("apply", "block-ip", "203.0.113.63", "--execute", "--reason", "x")
        self.assertEqual(rep["status"], "failed")
        self.assertIn("HTTP 403", rep["detail"])
        self.assertNotIn("wrong", json.dumps(rep))
        os.environ["VERCEL_API_BASE"] = "https://attacker.example"
        code, rep = self.gw("apply", "block-ip", "203.0.113.64", "--execute", "--reason", "x")
        self.assertEqual(code, 1)
        self.assertIn("VERCEL_API_BASE", rep["error"])

    def test_missing_token_fails_before_authorizing(self):
        os.environ.pop("VERCEL_TOKEN")
        code, rep = self.gw("apply", "block-ip", "203.0.113.65", "--execute", "--reason", "x")
        self.assertEqual(code, 1)
        self.assertEqual(self.audit(), [])


class NftablesExecutor(GatewayCase):
    def setUp(self):
        super().setUp()
        self.log = pathlib.Path(self.tmp.name) / "nft.log"
        fake = pathlib.Path(self.tmp.name) / "nft"
        self.fail_batch = pathlib.Path(self.tmp.name) / "fail-batch"
        fake.write_text("#!/bin/sh\n"
                        "if [ \"$1\" = -f ]; then cat >> {log}; [ -e {fb} ] && exit 1; exit 0; fi\n"
                        "printf '%s\\n' \"$*\" >> {log}\nexit 0\n".format(log=self.log, fb=self.fail_batch))
        fake.chmod(0o755)
        text = self.policy.read_text().replace('platform = "vercel"', 'platform = "nftables"')
        self.policy.write_text(text + '\n[nftables]\nbinary = "%s"\n' % fake)

    def test_block_with_native_timeout(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.70", "--ttl", "2h", "--execute", "--reason", "x")
        self.assertEqual((code, rep["status"]), (0, "applied"))
        calls = self.log.read_text().splitlines()
        self.assertEqual(calls[0], "add element inet live_defense blocklist4 { 203.0.113.70 timeout 7200s }")
        self.assertEqual(calls[1], "get element inet live_defense blocklist4 { 203.0.113.70 }")
        code, rep = self.gw("apply", "block-ip", "2001:db8::1", "--execute", "--reason", "x")
        self.assertIn("blocklist6 { 2001:db8::1 timeout 3600s }", self.log.read_text())
        code, rep = self.gw("expire", now="2026-12-20T13:00:00Z")
        self.assertTrue(all(r["status"] == "removed" for r in rep["results"]))   # the set timeout did it

    def test_challenge_is_refused(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.71", "--mode", "challenge", "--reason", "x")
        self.assertEqual(code, 3)

    def test_renewal_refreshes_the_timeout_atomically(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.72", "--ttl", "1h", "--execute", "--reason", "x")
        aid = rep["action_id"]
        code, rep = self.gw("apply", "block-ip", "203.0.113.72", "--ttl", "3h", "--renew", "--execute", "--reason", "x")
        self.assertEqual((code, rep["status"], rep["action_id"]), (0, "renewed", aid))
        self.assertIn(aid, rep["tag"])
        calls = self.log.read_text().splitlines()
        self.assertEqual(calls[-4:-1], [                    # one nft -f batch, then the verify
            "add element inet live_defense blocklist4 { 203.0.113.72 timeout 10800s }",
            "delete element inet live_defense blocklist4 { 203.0.113.72 }",
            "add element inet live_defense blocklist4 { 203.0.113.72 timeout 10800s }"])
        self.assertTrue(calls[-1].startswith("get element"))
        code, st = self.gw("status")
        self.assertEqual(st["live"][0]["expires_at"], "2026-12-20T13:20:00Z")

    def test_failed_renewal_keeps_the_live_action(self):
        code, rep = self.gw("apply", "block-ip", "203.0.113.73", "--ttl", "1h", "--execute", "--reason", "x")
        self.fail_batch.write_text("")
        code, rep = self.gw("apply", "block-ip", "203.0.113.73", "--ttl", "3h", "--renew", "--execute", "--reason", "x")
        self.assertEqual((code, rep["status"], rep["refreshed"]), (1, "renew-failed", False))
        code, st = self.gw("status")
        live = [a for a in st["live"] if a["target"] == "203.0.113.73/32"]
        self.assertEqual((len(live), live[0]["expires_at"]), (1, "2026-12-20T11:20:00Z"))


if __name__ == "__main__":
    unittest.main()
