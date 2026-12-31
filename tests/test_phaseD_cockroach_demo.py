"""Phase D: hosted cockroach fork demo — prebuilt demos only.

The endpoint must never become a code-execution service: visitors
send a demo id from a server-side allowlist and nothing else.
Source/plan/RPC fields are rejected, execution (when forge exists
on the host) is sandboxed/capped/single-flight/cached, and when
forge is absent (Render free tier) the recorded transcript is
served with an honest "L3 (recorded)" label plus live re-derivation
of plan, generated test, hash and L2 simulation.
"""
import io
import json
import os
import sys
import tarfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import app
import cockroach_demo as cd


class DemoModule(unittest.TestCase):
    def setUp(self):
        cd._cache.clear()
        cd._last_exec_at = 0.0

    def test_demos_are_fixed_and_valid(self):
        self.assertEqual(sorted(cd.DEMOS),
                         ["unguarded-mint", "unprotected-initialize"])
        for demo in cd.DEMOS.values():
            ok, errs = cd.cockroach_fork.validate_plan(demo["plan"])
            self.assertTrue(ok, errs)
            self.assertTrue(demo["plan"]["safe_contract"],
                            "L3 requires a negative control")

    def test_recorded_transcript_matches_repo_demos(self):
        recorded = cd._load_recorded()["demos"]
        for did, demo in cd.DEMOS.items():
            digest, _ = cd.demo_hash(demo)
            self.assertEqual(recorded[did]["demo_sha256"], digest)
            self.assertEqual(recorded[did]["tier"], "L3")
            self.assertTrue(recorded[did]["exploit_pass"])
            self.assertTrue(recorded[did]["negative_control_pass"])

    def test_recorded_mode_is_honest(self):
        with mock.patch.dict(os.environ,
                             {"HABITSCANNER_NO_FORGE": "1"}):
            out = cd.run_demo("unguarded-mint")
        self.assertEqual(out["execution"], "recorded")
        self.assertEqual(out["tier"], "L3-recorded")
        self.assertFalse(out["live_execution"])
        self.assertTrue(out["recorded_claims"]["recorded"])
        self.assertTrue(out["recorded_claims"]
                        ["negative_control_pass"])
        self.assertTrue(out["live_claims"])
        self.assertIn("not re-executed here", out["tier_label"])
        self.assertNotIn("executed on this server", out["tier_label"])
        self.assertTrue(out["recorded_hash_match"])
        self.assertTrue(out["plan_valid"])
        self.assertIn("testExploit", out["generated_test"])
        self.assertEqual(out["simulation"]["tier"], "L2")
        self.assertFalse(out["simulation"]["live_attack"])

    def test_stale_recorded_transcript_claims_no_proof(self):
        stale = {"demos": {"unguarded-mint": {
            "demo_sha256": "0" * 64, "tier": "L3",
            "verdict": "fork-proven", "exploit_pass": True,
            "negative_control_pass": True}}}
        with mock.patch.dict(os.environ,
                             {"HABITSCANNER_NO_FORGE": "1"}), \
                mock.patch.object(cd, "_load_recorded",
                                  return_value=stale):
            out = cd.run_demo("unguarded-mint")
        self.assertEqual(out["tier"], "L2")
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertFalse(out["recorded_hash_match"])

    def test_cache_and_unknown_demo(self):
        with mock.patch.dict(os.environ,
                             {"HABITSCANNER_NO_FORGE": "1"}):
            first = cd.run_demo("unguarded-mint")
            second = cd.run_demo("unguarded-mint")
        self.assertFalse(first["cached"])
        self.assertTrue(second["cached"])
        with self.assertRaises(KeyError):
            cd.run_demo("../../etc/passwd")

    def test_status_executes_nothing_and_labels_mode(self):
        with mock.patch.dict(os.environ,
                             {"HABITSCANNER_NO_FORGE": "1"}):
            st = cd.status()
        self.assertEqual(st["mode"], "recorded")
        self.assertFalse(st["forge_present"])
        self.assertEqual(len(st["demos"]), 2)
        self.assertIn("recorded", st["honesty"])

    def test_forge_fetch_is_opt_in_only(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HABITSCANNER_FETCH_FORGE", None)
            with mock.patch.object(cd.urllib.request, "urlopen") as u:
                self.assertFalse(cd.warm_forge_async())
                u.assert_not_called()

    def test_forge_fetch_rejects_bad_sha(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            data = b"#!/bin/sh\necho pwned\n"
            info = tarfile.TarInfo("forge")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        payload = buf.getvalue()

        class Resp:
            def __enter__(self):
                return io.BytesIO(payload)

            def __exit__(self, *a):
                return False
        with mock.patch.object(cd.urllib.request, "urlopen",
                               return_value=Resp()):
            with self.assertRaises(ValueError):
                cd._fetch_forge()


def _fake_forge(tmp, body):
    path = os.path.join(tmp, "forge")
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\n" + body)
    os.chmod(path, 0o755)
    return path


class SandboxedExecution(unittest.TestCase):
    def test_env_is_scrubbed_and_offline(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            forge = _fake_forge(
                td, 'echo "ARGS:$@"\nenv\n'
                    'echo "[PASS] testExploit"\n'
                    'echo "[PASS] testNegativeControl"\n')
            with mock.patch.dict(os.environ, {
                    "HABITSCANNER_FORK_RPC": "https://secret.example",
                    "SOME_API_KEY": "hunter2"}):
                out = cd.run_live(cd.DEMOS["unguarded-mint"],
                                  forge=forge, timeout=10)
        self.assertEqual(out["tier"], "L3")
        self.assertIn("--offline", out["forge_tail"])
        self.assertNotIn("secret.example", out["forge_tail"])
        self.assertNotIn("hunter2", out["forge_tail"])
        self.assertNotIn("HABITSCANNER_FORK_RPC", out["forge_tail"])

    def test_timeout_kills_process_group(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            forge = _fake_forge(td, "sleep 30\n")
            t0 = time.monotonic()
            out = cd.run_live(cd.DEMOS["unguarded-mint"],
                              forge=forge, timeout=2)
            self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertEqual(out["tier"], "L2")
        self.assertIn("timeout", out["reason"])

    def test_output_is_truncated(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            forge = _fake_forge(
                td, "python3 -c \"print('x'*100000)\"\n")
            out = cd.run_live(cd.DEMOS["unguarded-mint"],
                              forge=forge, timeout=10)
        self.assertLessEqual(len(out["forge_tail"]),
                             cd.OUTPUT_TAIL_CHARS)


@unittest.skipUnless(cd.forge_bin(), "forge not installed")
class LiveForge(unittest.TestCase):
    def setUp(self):
        cd._cache.clear()
        cd._last_exec_at = 0.0

    def test_both_demos_l3_live(self):
        for did in cd.DEMOS:
            out = cd.run_demo(did)
            self.assertEqual(out["execution"], "live-forge", out)
            self.assertEqual(out["tier"], "L3", out)
            self.assertIn("executed on this server",
                          out["tier_label"])
            self.assertTrue(out["negative_control_pass"])


class DemoHttp(unittest.TestCase):
    def setUp(self):
        cd._cache.clear()
        cd._last_exec_at = 0.0
        app._demo_rate_hits.clear()
        self.server = app.HabitHTTPServer(("127.0.0.1", 0), app.Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def req(self, method, path, body=None, headers=None, raw=None):
        data = raw if raw is not None else (
            json.dumps(body).encode() if body is not None else None)
        r = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=data,
            headers={"Content-Type": "application/json",
                     **(headers or {})})
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_get_lists_without_executing(self):
        with mock.patch.object(cd, "run_live") as live:
            code, body = self.req("GET", "/api/cockroach-demo")
        self.assertEqual(code, 200)
        self.assertEqual(len(body["demos"]), 2)
        live.assert_not_called()

    def test_post_demo_recorded_mode(self):
        with mock.patch.dict(os.environ,
                             {"HABITSCANNER_NO_FORGE": "1"}):
            code, body = self.req("POST", "/api/cockroach-demo",
                                  {"demo": "unprotected-initialize"})
        self.assertEqual(code, 200)
        self.assertEqual(body["execution"], "recorded")
        self.assertIn("recorded", body["tier_label"])

    def test_arbitrary_code_fields_rejected(self):
        for payload in (
                {"demo": "unguarded-mint", "source": "contract X{}"},
                {"demo": "unguarded-mint", "plan": {}},
                {"demo": "unguarded-mint",
                 "rpc": "https://evil.example"},
                {"demo": "unguarded-mint", "address": "0x" + "1" * 40},
                {"source": "contract X{}"},
                {"demo": "unguarded-mint", "timeout": 9999}):
            code, body = self.req("POST", "/api/cockroach-demo", payload)
            self.assertEqual(code, 400, payload)
            self.assertIn("rejected_fields", body)

    def test_unknown_and_malformed_demo(self):
        for payload in ({"demo": "nope"}, {"demo": 42}, {},
                        ["unguarded-mint"], "unguarded-mint"):
            code, _ = self.req("POST", "/api/cockroach-demo", payload)
            self.assertEqual(code, 400, payload)

    def test_body_cap_is_tight(self):
        code, _ = self.req("POST", "/api/cockroach-demo",
                           raw=b'{"demo":"unguarded-mint","pad":"'
                               + b"x" * 5000 + b'"}')
        self.assertEqual(code, 413)

    def test_cross_site_origin_rejected(self):
        code, _ = self.req(
            "POST", "/api/cockroach-demo", {"demo": "unguarded-mint"},
            headers={"Origin": "https://evil.example"})
        self.assertEqual(code, 403)

    def test_rate_limit_bucket(self):
        with mock.patch.object(app, "_DEMO_RATE_PER_MIN", 2), \
                mock.patch.dict(os.environ,
                                {"HABITSCANNER_NO_FORGE": "1"}):
            codes = [self.req("POST", "/api/cockroach-demo",
                              {"demo": "unguarded-mint"})[0]
                     for _ in range(3)]
        self.assertEqual(codes, [200, 200, 429])

    def test_health_reports_demo_mode(self):
        code, body = self.req("GET", "/api/health")
        self.assertEqual(code, 200)
        self.assertEqual(body["cockroach_demo"]["demos"],
                         sorted(cd.DEMOS))

    def test_ui_section_matches_allowlist(self):
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/", timeout=10) as r:
            html = r.read().decode()
        for did in cd.DEMOS:
            self.assertIn(f'data-demo="{did}"', html)
            self.assertIn(f'id="demo-out-{did}"', html)
        self.assertIn("L3 (recorded)", html)
        self.assertIn("/api/cockroach-demo", html)


if __name__ == "__main__":
    unittest.main()
