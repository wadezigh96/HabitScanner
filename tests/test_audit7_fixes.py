"""Audit-7: cockroach verdict scoring, independent second pass,
server hardening (header deadline, Host/Origin, MCP envelope)."""
import json
import os
import socket
import threading
import unittest
from unittest import mock

import app
import cockroach_agent as cock
import mcp_server


def F(fid="x", sev="high", conf="high", line=1):
    return app.finding(fid, "t", sev, conf, "evidence line", "why",
                       "fix", line=line)


def CR(verdict, fid="x", line=1, **kw):
    r = {"finding_id": fid, "source_line": line, "verdict": verdict}
    r.update(kw)
    return {"results": [r]}


class TestVerdictScoring(unittest.TestCase):
    def test_confirmed_heavier_blocked_lighter(self):
        base = app.summarize("evm", [F()])["score"]
        conf = app.summarize("evm", [F()], {"cockroach": CR("confirmed")})
        blocked = app.summarize("evm", [F()], {"cockroach": CR("blocked")})
        incon = app.summarize("evm", [F()],
                              {"cockroach": CR("inconclusive")})
        self.assertLess(conf["score"], base)
        self.assertGreater(blocked["score"], base)
        self.assertEqual(incon["score"], base)
        self.assertEqual(conf["findings"][0]["cockroach_verdict"],
                         "confirmed")
        self.assertIn("scoring", conf["meta"])

    def test_worst_verdict_wins(self):
        cr = {"results": [
            {"finding_id": "x", "source_line": 1, "verdict": "blocked"},
            {"finding_id": "x", "source_line": 1,
             "verdict": "confirmed"}]}
        r = app.summarize("evm", [F()], {"cockroach": cr})
        self.assertEqual(r["findings"][0]["cockroach_verdict"],
                         "confirmed")

    def test_unmatched_chain_confirmed_penalised_probe_not(self):
        base = app.summarize("evm", [F(sev="low")])["score"]
        chain = app.summarize("evm", [F(sev="low")], {"cockroach": {
            "results": [{"finding_id": None, "verdict": "confirmed",
                         "chain": ["acquire", "mint"]}]}})
        probe = app.summarize("evm", [F(sev="low")], {"cockroach": {
            "results": [{"finding_id": None, "verdict": "confirmed"}]}})
        self.assertLess(chain["score"], base)
        self.assertEqual(probe["score"], base)

    def test_grade_cap_still_applies_when_blocked(self):
        r = app.summarize("evm", [F(sev="critical")],
                          {"cockroach": CR("blocked")})
        self.assertLessEqual(r["score"], 54)


GUARDED_MINT = """
contract T {
  address public owner;
  function mint(address t, uint a) public {
    require(msg.sender == owner, "no");
    _mint(t, a);
  }
}
"""
FREE_MINT = """
contract T {
  function mint(address t, uint a) public { _mint(t, a); }
}
"""
PARAM_GUARD = """
contract T {
  function mint(address t, uint a, address admin) public {
    require(msg.sender == admin, "no");
    _mint(t, a);
  }
}
"""


class TestSecondPass(unittest.TestCase):
    def test_second_pass_reads_guards_independently(self):
        sp = cock.second_pass(GUARDED_MINT)
        self.assertTrue(sp[0]["guarded"])
        self.assertIn("mint", sp[0]["sinks"])
        sp = cock.second_pass(FREE_MINT)
        self.assertFalse(sp[0]["guarded"])
        # parameter-bound check binds nobody
        sp = cock.second_pass(PARAM_GUARD)
        self.assertFalse(sp[0]["guarded"])

    def test_veto_downgrades_confirmed_with_guard(self):
        results = [{"finding_id": "unguarded-mint", "family": "mint",
                    "target_function": "mint", "verdict": "confirmed",
                    "source_line": 4, "steps": [1, 2, 3],
                    "evidence": "primary claim", "chain": []}]
        info = cock._second_pass_phase(GUARDED_MINT, results, None)
        self.assertEqual(results[0]["verdict"], "inconclusive")
        self.assertEqual(results[0]["second_pass"], "disagree-veto")
        self.assertEqual(info["vetoed"], 1)

    def test_discovery_free_mint_and_safe_clean(self):
        out = cock.probe_source(FREE_MINT, [], language="solidity")
        self.assertGreaterEqual(out["summary"]["confirmed"], 1)
        self.assertIn("second_pass", out)
        out = cock.probe_source(GUARDED_MINT, [], language="solidity")
        self.assertEqual(out["summary"]["confirmed"], 0)


class TestMcpEnvelope(unittest.TestCase):
    def test_strict_envelope(self):
        for bad in ({"id": 1, "method": "ping"},
                    {"jsonrpc": "1.0", "id": 1, "method": "ping"},
                    {"jsonrpc": "2.0", "id": True, "method": "ping"},
                    {"jsonrpc": "2.0", "id": None, "method": "ping"},
                    {"jsonrpc": "2.0", "id": 1.5, "method": "ping"},
                    {"jsonrpc": "2.0", "id": 1, "method": 42},
                    [{"jsonrpc": "2.0", "id": 1, "method": "ping"}]):
            r = mcp_server.handle_mcp(bad)
            self.assertEqual(r["error"]["code"], -32600, bad)
        r = mcp_server.handle_mcp(
            {"jsonrpc": "2.0", "id": "abc", "method": "ping"})
        self.assertEqual(r["result"], {})
        # notification still never executed/answered
        self.assertIsNone(mcp_server.handle_mcp(
            {"jsonrpc": "2.0", "method": "tools/call",
             "params": {"name": "scan_solidity_source",
                        "arguments": {"source": "contract T{}"}}}))

    def test_tools_call_params_validated(self):
        r = mcp_server.handle_mcp(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"arguments": {}}})
        self.assertEqual(r["error"]["code"], -32602)
        r = mcp_server.handle_mcp(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "x", "arguments": [1]}})
        self.assertEqual(r["error"]["code"], -32602)


class _ServerCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = app.HabitHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def raw(self, request_bytes, timeout=5):
        with socket.create_connection(("127.0.0.1", self.port),
                                      timeout=timeout) as s:
            s.sendall(request_bytes)
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
            return data


class TestHostOrigin(_ServerCase):
    def test_allowed_hosts_env(self):
        with mock.patch.dict(os.environ,
                             {"HABIT_ALLOWED_HOSTS": "example.com"}):
            data = self.raw(b"GET /api/health HTTP/1.1\r\n"
                            b"Host: evil.example\r\n\r\n")
            self.assertIn(b"421", data.split(b"\r\n")[0])
            data = self.raw(b"GET /api/health HTTP/1.1\r\n"
                            b"Host: example.com:8443\r\n\r\n")
            self.assertIn(b"200", data.split(b"\r\n")[0])

    def test_duplicate_host_and_bad_origin(self):
        data = self.raw(b"GET /api/health HTTP/1.1\r\nHost: a\r\n"
                        b"Host: b\r\n\r\n")
        self.assertIn(b"421", data.split(b"\r\n")[0])
        body = b"{}"
        data = self.raw(
            b"POST /api/scan HTTP/1.1\r\nHost: x.example\r\n"
            b"Origin: null\r\nContent-Type: application/json\r\n"
            b"Content-Length: 2\r\n\r\n" + body)
        self.assertIn(b"403", data.split(b"\r\n")[0])


class TestHeaderDeadline(_ServerCase):
    def test_slowloris_headers_cut_by_total_deadline(self):
        import time
        with mock.patch.dict(
                os.environ, {"HABIT_HEADER_DEADLINE_SECONDS": "0.6"}):
            t0 = time.monotonic()
            with socket.create_connection(("127.0.0.1", self.port),
                                          timeout=5) as s:
                s.sendall(b"GET /api/health HTTP/1.1\r\nHost: x\r\n")
                # drip one header byte at a time, well under any
                # per-recv timeout, past the total deadline
                try:
                    for _ in range(30):
                        s.sendall(b"X")
                        time.sleep(0.1)
                except OSError:
                    pass
                s.settimeout(5)
                try:
                    while s.recv(4096):
                        pass
                except OSError:
                    pass
            self.assertLess(time.monotonic() - t0, 4.0)


if __name__ == "__main__":
    unittest.main()
