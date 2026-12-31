"""Regression tests for audit-4 SERVER+APP fixes (v1.6.5).

Tron owner-unknown != renounced, coverage merge downgrade, CPU caps,
worker-slot ownership, slow-body deadline, rate-bucket eviction,
cache-key chain scoping, garbage/secret source gates, HTTP framing
and method handling, plus app-side accuracy (initialize guard, CEI,
oracle variable names, public(package), minified ERC20 returns).
"""
import json
import os
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

import app

USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
OWNER_WORD = ("000000000000000000000000"
              "0fa695d6b065707cb4e0ef73b751c93347682bf2")
ZERO_WORD = "0" * 64
SOL = "pragma solidity 0.8.24;\ncontract C { address owner; "


def ids(r):
    return {f["id"] for f in r["findings"]}


def _fn(name, view=False):
    e = {"name": name, "type": "Function",
         "stateMutability": "View" if view else "Nonpayable"}
    if view:
        e["constant"] = True
    return e


def tron_scan(constants=None, owner_error=False):
    entrys = [_fn("name", True), _fn("symbol", True),
              _fn("decimals", True), _fn("totalSupply", True),
              _fn("balanceOf", True), _fn("owner", True),
              _fn("paused", True), _fn("transfer"),
              _fn("mint"), _fn("pause"), _fn("addBlackList"),
              _fn("setFee")]
    contract = {"contract_address": USDT,
                "abi": {"entrys": entrys}, "bytecode": "60806040"}
    constants = constants or {}

    def fake_post(path, payload, timeout=20):
        if "getcontract" in path:
            return contract
        if "getaccount" in path:
            return {"address": USDT, "type": "Contract", "balance": 1}
        if "triggerconstantcontract" in path:
            sel = payload["function_selector"]
            if owner_error and sel == "owner()":
                raise ConnectionError("rate limited")
            word = constants.get(sel)
            if word is None:
                return {"result": {"result": False}}
            return {"result": {"result": True},
                    "constant_result": [word]}
        raise AssertionError(path)

    with mock.patch.object(app, "_tron_post", fake_post), \
            mock.patch.object(app, "_tronscan_contract", lambda a: {}):
        return app.scan_tron_address(USDT)


class TronOwnerUnknown(unittest.TestCase):
    def assert_unknown(self, r):
        got = ids(r)
        self.assertIn("owner-unknown", got)
        self.assertIn("owner-unknown", app.PARTIAL_IDS)
        self.assertFalse(any(i.endswith("-renounced") for i in got),
                         got)
        self.assertNotIn("tron-trc20-plain", got)
        self.assertEqual(r["meta"]["owner_state"], "unknown")
        self.assertIn("partial", r["meta"]["coverage"])
        # Grade capped and score well below the old fake-renounced 72.
        self.assertLessEqual(r["score"], 74)
        self.assertNotEqual(r["score"], 72)
        self.assertIn("tron-mint", got)  # privileged, not renounced-info

    def test_owner_call_exception_is_unknown_not_renounced(self):
        r = tron_scan(constants={"paused()": ZERO_WORD},
                      owner_error=True)
        self.assert_unknown(r)
        self.assertIn("coverage-unverified", ids(r))

    def test_owner_empty_result_is_unknown_not_renounced(self):
        # owner() returns result=False / no constant_result.
        r = tron_scan(constants={"paused()": ZERO_WORD})
        self.assert_unknown(r)

    def test_owner_malformed_word_is_unknown(self):
        r = tron_scan(constants={"owner()": "zz",
                                 "paused()": ZERO_WORD})
        self.assert_unknown(r)

    def test_zero_word_proves_renounced(self):
        r = tron_scan(constants={"owner()": ZERO_WORD,
                                 "paused()": ZERO_WORD})
        self.assertIn("tron-mint-renounced", ids(r))
        self.assertNotIn("owner-unknown", ids(r))
        self.assertEqual(r["meta"]["owner_state"], "renounced")

    def test_nonzero_word_is_set(self):
        r = tron_scan(constants={"owner()": OWNER_WORD,
                                 "paused()": ZERO_WORD})
        self.assertIn("tron-mint", ids(r))
        self.assertNotIn("owner-unknown", ids(r))
        self.assertEqual(r["meta"]["owner_state"], "set")


class CoverageMerge(unittest.TestCase):
    def test_diamond_is_partial_and_downgrades_full_label(self):
        self.assertIn("diamond-proxy", app.PARTIAL_IDS)
        r = app.summarize(
            "evm",
            [app.finding("diamond-proxy", "diamond", "medium",
                         "medium", "", "why", "fix")],
            {"coverage": "full for this scanner's checks"})
        self.assertIn("partial", r["meta"]["coverage"])
        self.assertLessEqual(r["score"], 74)

    def test_merge_partial_downgrades(self):
        result = app.summarize("evm", [], {"coverage": "full x"})
        self.assertEqual(result["score"], 100)
        app._merge(result, [app.finding(
            "coverage-unverified", "x", "medium", "high", "",
            "why", "fix")])
        self.assertIn("partial", result["meta"]["coverage"])
        self.assertLessEqual(result["score"], 74)


class CpuCaps(unittest.TestCase):
    # Bound deliberately loose: local CPU ~0.4s, old quadratic path
    # ~20s. 15s still catches that regression on a slow/shared CI
    # runner without flaking under load (CI run #12, Python 3.11).
    def assert_fast(self, fn, src, bound=15.0):
        t0 = time.process_time()
        r = fn(src)
        self.assertLess(time.process_time() - t0, bound)
        return r

    def test_many_mints_deep_skipped_labelled(self):
        # Was ~20s (ERC4626 whole-source search per mint + deep +
        # cockroach parse). Now deep/cockroach skipped + partial.
        src = ("pragma solidity 0.8.24;\ncontract C{\n"
               + "function mint(address a,uint x) public "
                 "{ _mint(a,x); }\n" * 6000 + "}")
        r = self.assert_fast(app.scan_solidity, src)
        self.assertIn("deep-audit-skipped", ids(r))
        self.assertIn("partial", r["meta"]["coverage"])
        # identical mint copies dedupe to one critical (phase 3)
        self.assertLessEqual(r["score"], 54)

    def test_unclosed_setters_and_imports(self):
        self.assert_fast(
            app.scan_solidity,
            "pragma solidity 0.8.24;\ncontract C{\n"
            + "function setX(uint a\n" * 8000)
        r = self.assert_fast(
            app.scan_solidity,
            'pragma solidity 0.8.24;\nimport {'
            + ",".join("A%d" % i for i in range(30000))
            + '} from "x.sol"; contract C{}')
        self.assertIn("unused-import", ids(r))

    def test_move_caps_and_aptos_fns(self):
        self.assert_fast(
            app.scan_move,
            "module x::m { public entry fun mint(cap: &mut "
            "TreasuryCap) {} }\n" * 6000
            + "struct TreasuryCap has key { id: UID }\n")
        self.assert_fast(
            app.scan_move,
            "module 0x1::m {\n"
            + "public entry fun set_x(a: &signer) {}\n" * 10000 + "}")

    def test_cpu_budget_truncates_and_labels_partial(self):
        src = (SOL + "function setFee(uint f) external { fee = f; } "
               "uint fee; }")
        with mock.patch.object(app, "SOURCE_CPU_BUDGET_SECONDS", 0):
            r = app.scan_solidity(src)
        self.assertIn("coverage-unverified", ids(r))
        self.assertIn("partial", r["meta"]["coverage"])


class WorkerSlot(unittest.TestCase):
    def test_response_slot_released_at_deadline_worker_bounded(self):
        # v1.7.1: the response slot is freed when the caller's
        # deadline response returns, even while the worker is still
        # stuck upstream; only the bounded worker cap stays held.
        app._scan_cache.clear()
        slots = threading.BoundedSemaphore(1)
        workers = threading.BoundedSemaphore(1)
        addr = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        addr2 = "11111111111111111111111111111111"

        def slow(a):
            time.sleep(3)
            return app.summarize("solana", [], {})

        with mock.patch.object(app, "_SCAN_SLOTS", slots), \
                mock.patch.object(app, "_SCAN_WORKERS", workers), \
                mock.patch.object(app, "SCAN_DEADLINE_SECONDS", 0.2), \
                mock.patch.object(app, "scan_solana_address", slow):
            r = app.handle_scan({"kind": "solana", "address": addr})
            self.assertIsNone(r["score"])  # caller timed out
            # Response slot already free...
            self.assertTrue(slots.acquire(blocking=False))
            slots.release()
            # ...but the single worker permit is still held by the
            # straggler, so a distinct scan is honestly busy rather
            # than piling up unbounded threads.
            with self.assertRaises(app.ScanBusyError):
                app.handle_scan({"kind": "solana", "address": addr2})
            # Wait for the worker to finish and release its permit.
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if workers.acquire(blocking=False):
                    workers.release()
                    break
                time.sleep(0.1)
            else:
                self.fail("worker never released its permit")
        app._scan_cache.clear()


class RateAndCache(unittest.TestCase):
    def test_rate_bucket_evicts_oldest_not_clear_all(self):
        saved = dict(app._rate_hits)
        try:
            app._rate_hits.clear()
            now = time.monotonic()
            for i in range(4096):
                app._rate_hits["10.0.%d.%d" % (i // 256, i % 256)] = [now]
            self.assertFalse(app._rate_limited("192.0.2.1"))
            self.assertEqual(len(app._rate_hits), 4096)
            self.assertNotIn("10.0.0.0", app._rate_hits)   # oldest gone
            self.assertIn("10.0.0.1", app._rate_hits)      # rest kept
            self.assertIn("192.0.2.1", app._rate_hits)
        finally:
            app._rate_hits.clear()
            app._rate_hits.update(saved)

    def test_cache_key_chain_only_for_evm(self):
        app._scan_cache.clear()
        calls = []

        def fake(a):
            calls.append(a)
            return app.summarize("solana", [], {})

        addr = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        with mock.patch.object(app, "scan_solana_address", fake):
            app.handle_scan({"kind": "solana", "chain": "ethereum",
                             "address": addr})
            app.handle_scan({"kind": "solana", "chain": "base",
                             "address": addr})
        self.assertEqual(len(calls), 1)
        app._scan_cache.clear()

    def test_chain_validated_for_all_kinds(self):
        for bad in ({"kind": "solana", "chain": "evil",
                     "address": "1" * 32},
                    {"kind": "solidity", "chain": 123,
                     "source": "contract C{}"},
                    {"kind": "tron", "chain": "x" * 100,
                     "address": USDT}):
            with self.assertRaises(ValueError):
                app.handle_scan(bad)

    def test_kind_non_string_and_echo_cap(self):
        for bad in ({"kind": 123}, {"kind": ["evm"]}, {"kind": None},
                    {"kind": "nope"}):
            with self.assertRaises(ValueError):
                app.handle_scan(bad)
        try:
            app.handle_scan({"kind": "evm", "chain": "z" * 500,
                             "address": "0x" + "0" * 40})
            self.fail("expected ValueError")
        except ValueError as e:
            self.assertNotIn("z" * 65, str(e))


class GarbageAndSecret(unittest.TestCase):
    def test_garbage_unscored_all_source_kinds(self):
        garbage = "hello world this is not code at all " * 20
        for fn in (app.scan_solidity, app.scan_rust, app.scan_move,
                   app.scan_ton_source, app.scan_near_source,
                   app.scan_zcash_source):
            r = fn(garbage)
            self.assertIsNone(r["score"], fn.__name__)
            self.assertIn("unrecognized-source", ids(r), fn.__name__)

    def test_wrong_language_unscored(self):
        # Solidity pasted as Rust is rerouted to the Solidity
        # scanner (holdout6 Tron-as-rust 100/A): scanned and
        # labelled solidity, never a zero-finding Rust A.
        r = app.scan_rust(SOL + "function mint() public {} }")
        self.assertEqual(r["kind"], "solidity")
        r = app.scan_solidity("pub fn mint() { let x = 1; }")
        self.assertIsNone(r["score"])

    def test_secret_flagged_never_echoed(self):
        key = "ab" * 32
        src = SOL + 'string k = "x"; } // privateKey = "0x%s"' % key
        r = app.scan_solidity(src)
        self.assertIn("secret-in-source", ids(r))
        self.assertNotIn(key, json.dumps(r))

    def test_seed_phrase_label_flagged(self):
        words = " ".join(["legal"] * 11 + ["yellow"])
        src = 'fn main() { let seed_phrase = "%s"; }' % words
        r = app.scan_rust(src)
        self.assertIn("secret-in-source", ids(r))
        self.assertNotIn(words, json.dumps(r))

    def test_plain_hash_not_flagged(self):
        src = SOL + "bytes32 txHash = 0x%s; }" % ("cd" * 32)
        self.assertNotIn("secret-in-source",
                         ids(app.scan_solidity(src)))
        src = SOL + "bytes32 privateKeyHash = 0x%s; }" % ("cd" * 32)
        self.assertNotIn("secret-in-source",
                         ids(app.scan_solidity(src)))

    def test_evidence_hex64_redacted(self):
        f = app.finding("x", "t", "low", "high",
                        "key 0x" + "ef" * 32, "why", "fix")
        self.assertNotIn("ef" * 32, f["evidence"])
        self.assertIn("[redacted:64-hex]", f["evidence"])


class Accuracy(unittest.TestCase):
    def test_initialize_only_owner_and_flag(self):
        r = app.scan_solidity(
            SOL + "function initialize(address o) external onlyOwner "
                  "{ owner = o; } }")
        self.assertNotIn("unprotected-initialize", ids(r))
        self.assertNotIn("deep-unprotected-initialize", ids(r))
        r = app.scan_solidity(
            SOL + "bool setupDone; function initialize(address o) "
                  "external { require(!setupDone); setupDone = true; "
                  "owner = o; } }")
        self.assertNotIn("unprotected-initialize", ids(r))
        r = app.scan_solidity(
            SOL + "function initialize(address o) external "
                  "{ owner = o; } }")
        self.assertTrue(ids(r) & {"unprotected-initialize",
                                  "deep-unprotected-initialize"})

    def test_cei_downgraded_unsafe_high(self):
        cei = (SOL + "mapping(address=>uint) balances; "
               "function w() external { uint a = balances[msg.sender]; "
               "balances[msg.sender] = 0; "
               "(bool ok,) = msg.sender.call{value:a}(\"\"); "
               "require(ok); } }")
        sev = {f["id"]: f["severity"]
               for f in app.scan_solidity(cei)["findings"]}
        self.assertEqual(sev.get("reentrancy-risk"), "medium")
        bad = (SOL + "mapping(address=>uint) balances;\n"
               "function w() external {\n"
               " uint a = balances[msg.sender];\n"
               " (bool ok,) = msg.sender.call{value:a}(\"\");\n"
               " require(ok); balances[msg.sender] = 0; } }")
        sev = {f["id"]: f["severity"]
               for f in app.scan_solidity(bad)["findings"]}
        self.assertTrue(sev.get("reentrancy-risk") == "high"
                        or sev.get("deep-reentrancy-cei") == "high",
                        sev)

    def test_oracle_free_var_and_helper(self):
        iface = ("interface F{function latestRoundData() external "
                 "view returns(uint80,int256,uint256,uint256,uint80);} "
                 "F feed; ")
        free = (SOL + iface + "function price() external view "
                "returns(int256) { (,int256 p,,uint256 lastUpdate,) = "
                "feed.latestRoundData(); require(lastUpdate > 0 && "
                "block.timestamp - lastUpdate <= 3600); return p; } }")
        self.assertNotIn("chainlink-staleness",
                         ids(app.scan_solidity(free)))
        helper = (SOL + iface + "function _checkStale(uint256 ts) "
                  "internal view { require(ts != 0 && "
                  "block.timestamp - ts <= 3600); } "
                  "function price() external view returns(int256) { "
                  "(,int256 p,,uint256 ts,) = feed.latestRoundData(); "
                  "_checkStale(ts); return p; } }")
        self.assertNotIn("chainlink-staleness",
                         ids(app.scan_solidity(helper)))
        stale = (SOL + iface + "function price() external view "
                 "returns(int256) { (,int256 p,,uint256 ts,) = "
                 "feed.latestRoundData(); return p; } }")
        self.assertTrue(ids(app.scan_solidity(stale)) &
                        {"chainlink-staleness",
                         "deep-oracle-staleness"})

    def test_sui_public_package_not_public(self):
        r = app.scan_move(
            "module a::b { public(package) fun mint(amount: u64, "
            "ctx: &mut TxContext) { coin::mint(amount); } }")
        self.assertNotIn("move-unguarded-mint", ids(r))
        r = app.scan_move(
            "module a::b { public entry fun mint(amount: u64, "
            "ctx: &mut TxContext) { coin::mint(amount); } }")
        self.assertTrue(ids(r) & {"move-unguarded-mint",
                                  "deep-move-unguarded-mint"})

    def test_erc20_minified_return(self):
        bad = (SOL + "function f(address t,address to,uint a) public "
               "{ IERC20(t).transfer(to,a); } }")
        self.assertIn("unchecked-erc20", ids(app.scan_solidity(bad)))
        ok = (SOL + "function f(address t,address to,uint a) public "
              "{ require(IERC20(t).transfer(to,a)); } }")
        self.assertNotIn("unchecked-erc20", ids(app.scan_solidity(ok)))


class EnvFallback(unittest.TestCase):
    def test_invalid_env_falls_back(self):
        with mock.patch.dict(os.environ, {"X_TEST": "not-a-number"}):
            self.assertEqual(app._env_int("X_TEST", 30, 1, 100), 30)
        with mock.patch.dict(os.environ, {"X_TEST": "99999"}):
            self.assertEqual(app._env_int("X_TEST", 30, 1, 100), 100)
        self.assertEqual(app.VERSION, "1.8.0")


class HttpFraming(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0),
                                             app.Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever,
                         daemon=True).start()
        app._rate_hits.pop("127.0.0.1", None)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def raw(self, request_bytes, read_timeout=20):
        with socket.create_connection(("127.0.0.1", self.port),
                                      timeout=read_timeout) as sock:
            sock.sendall(request_bytes)
            chunks = []
            try:
                while True:
                    data = sock.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
                    if b"\r\n\r\n" in b"".join(chunks):
                        head, _, body = b"".join(chunks).partition(
                            b"\r\n\r\n")
                        for line in head.split(b"\r\n"):
                            if line.lower().startswith(
                                    b"content-length:"):
                                if len(body) >= int(
                                        line.split(b":")[1]):
                                    return b"".join(chunks)
            except socket.timeout:
                pass
            return b"".join(chunks)

    def test_methods_405_json_security_headers(self):
        for method in (b"OPTIONS", b"PUT", b"DELETE", b"PATCH",
                       b"TRACE"):
            resp = self.raw(method + b" /api/scan HTTP/1.1\r\n"
                            b"Host: x\r\nContent-Length: 0\r\n"
                            b"Connection: close\r\n\r\n")
            self.assertIn(b"405", resp.split(b"\r\n")[0], method)
            self.assertIn(b"X-Content-Type-Options: nosniff", resp)
            self.assertIn(b'"error"', resp)

    def test_duplicate_content_length_400(self):
        body = b'{"kind":"solidity","source":"contract C{}"}'
        resp = self.raw(
            b"POST /api/scan HTTP/1.1\r\nHost: x\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: %d\r\nContent-Length: %d\r\n"
            b"Connection: close\r\n\r\n" % (len(body), len(body))
            + body)
        self.assertIn(b"400", resp.split(b"\r\n")[0])

    def test_transfer_encoding_400(self):
        resp = self.raw(
            b"POST /api/scan HTTP/1.1\r\nHost: x\r\n"
            b"Content-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n0\r\n\r\n")
        self.assertIn(b"400", resp.split(b"\r\n")[0])

    def test_slow_body_deadline_408(self):
        body = b'{"kind":"solidity","source":"contract C{}"}'
        with mock.patch.object(app, "BODY_READ_TIMEOUT_SECONDS", 0.5):
            with socket.create_connection(
                    ("127.0.0.1", self.port), timeout=20) as sock:
                sock.sendall(
                    b"POST /api/scan HTTP/1.1\r\nHost: x\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: %d\r\n"
                    b"Connection: close\r\n\r\n" % len(body)
                    + body[:5])  # then drip: never finish in time
                t0 = time.monotonic()
                resp = b""
                while time.monotonic() - t0 < 15:
                    data = sock.recv(65536)
                    if not data:
                        break
                    resp += data
                    if b"\r\n\r\n" in resp:
                        break
                self.assertLess(time.monotonic() - t0, 12)
        self.assertIn(b"408", resp.split(b"\r\n")[0])


class McpHandshakeQuota(unittest.TestCase):
    """MCP handshake traffic must not burn scan quota or slots."""

    @classmethod
    def setUpClass(cls):
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0),
                                             app.Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever,
                         daemon=True).start()
        # Isolate from other modules' localhost scan quota.
        app._rate_hits.pop("127.0.0.1", None)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def post(self, path, payload):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read()
                return r.status, json.loads(body) if body else None
        except urllib.error.HTTPError as e:
            body = e.read()
            return e.code, json.loads(body) if body else None

    def test_handshake_free_tools_call_charged(self):
        saved = dict(app._rate_hits)
        call = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                "params": {"name": "scan_solidity_source",
                           "arguments": {"source": SOL + "}"}}}
        try:
            with mock.patch.object(app, "_RATE_PER_MIN", 2):
                app._rate_hits.clear()
                for payload, want in (
                        ({"jsonrpc": "2.0", "id": 1,
                          "method": "initialize", "params": {}}, 200),
                        ({"jsonrpc": "2.0", "id": 2,
                          "method": "tools/list"}, 200),
                        ({"jsonrpc": "2.0", "id": 3,
                          "method": "ping"}, 200),
                        ({"jsonrpc": "2.0",
                          "method": "notifications/initialized"}, 202),
                        # Notification tools/call: never executed.
                        ({"jsonrpc": "2.0", "method": "tools/call",
                          "params": call["params"]}, 202)):
                    code, _ = self.post("/mcp", payload)
                    self.assertEqual(code, want, payload)
                # Handshake burned no quota at all.
                self.assertFalse(app._rate_hits.get("127.0.0.1"))
                codes = [self.post("/mcp", call)[0] for _ in range(3)]
                self.assertEqual(codes, [200, 200, 429])
                # /api/scan shares the same (now spent) quota.
                code, _ = self.post(
                    "/api/scan",
                    {"kind": "solidity", "source": SOL + "}"})
                self.assertEqual(code, 429)
        finally:
            app._rate_hits.clear()
            app._rate_hits.update(saved)

    def test_handshake_needs_no_scan_slot(self):
        slots = threading.BoundedSemaphore(1)
        self.assertTrue(slots.acquire(blocking=False))
        saved = dict(app._rate_hits)
        try:
            app._rate_hits.clear()
            with mock.patch.object(app, "_SOURCE_SLOTS", slots):
                code, _ = self.post(
                    "/mcp", {"jsonrpc": "2.0", "id": 1,
                             "method": "ping"})
                self.assertEqual(code, 200)
                code, body = self.post(
                    "/mcp",
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": "scan_solidity_source",
                                "arguments": {"source": SOL + "}"}}})
                self.assertEqual(code, 200)
                self.assertTrue(body["result"]["isError"])
                self.assertIn("busy",
                              body["result"]["content"][0]["text"])
        finally:
            slots.release()
            app._rate_hits.clear()
            app._rate_hits.update(saved)


class ProxyDeepAuditMeta(unittest.TestCase):
    def test_functions_total_merges_shell_and_impl(self):
        shell = ("pragma solidity 0.8.24;\n"
                 "contract P { function a() public {} }")
        impl = ("pragma solidity 0.8.24;\ncontract I {"
                " function a() public {} function b() public {}"
                " function c() public {} }")

        def fake(url, payload=None, timeout=15, **k):
            if payload and payload.get("method") == "eth_getStorageAt":
                return {"result": "0x" + "0" * 24 + "2" * 40}
            raise Exception("no")

        with mock.patch.object(app, "http_json", fake), \
                mock.patch.object(
                    app, "fetch_evm_source_status",
                    side_effect=[(shell, "Sourcify", []),
                                 (impl, "Sourcify", [])]):
            r = app.scan_evm_address("ethereum", "0x" + "1" * 40)
        da = r["meta"]["deep_audit"]
        # Was: analyzed 4 (shell+impl), total 1 (shell only).
        self.assertEqual(da["functions_analyzed"], 4)
        self.assertEqual(da["functions_total"], 4)
        self.assertEqual(da["functions_skipped"], 0)
        self.assertFalse(da["partial"])
        self.assertEqual(da["coverage"], "full")

        # Unknown impl total (deadline partial) -> merged total is
        # honestly None, never smaller than analyzed.
        result = app.summarize("evm", [], {"deep_audit": {
            "contracts": 1, "functions_analyzed": 1,
            "functions_total": 1, "functions_skipped": 0,
            "partial": False, "coverage": "full"}})
        impl_result = app.summarize("evm", [], {"deep_audit": {
            "contracts": 1, "functions_analyzed": 5,
            "functions_total": None, "functions_skipped": None,
            "partial": True,
            "coverage": "partial (deep-audit deadline exceeded)"}})

        def rpc(chain, method, params):
            if method == "eth_getStorageAt" and \
                    params[1] == app._IMPL_SLOT:
                return {"result": "0x" + "0" * 24 + "2" * 40}
            return {"result": "0x" + "0" * 64}

        with mock.patch.object(app, "_evm_rpc", rpc), \
                mock.patch.object(app, "fetch_evm_source_status",
                                  return_value=("src", "Sourcify", [])), \
                mock.patch.object(app, "scan_solidity",
                                  return_value=impl_result):
            app._scan_proxy_implementation(
                "ethereum", "0x" + "1" * 40, result,
                prefetched_code="0x6000")
        da = result["meta"]["deep_audit"]
        self.assertEqual(da["functions_analyzed"], 6)
        self.assertIsNone(da["functions_total"])
        self.assertIsNone(da["functions_skipped"])
        self.assertTrue(da["partial"])
        self.assertIn("partial", da["coverage"])


class Python311SyntaxGuard(unittest.TestCase):
    def test_no_pep701_nested_same_quote_fstrings(self):
        # f"...{f(x, safe="")}" is Python 3.12+ only (PEP 701) and made
        # app.py a SyntaxError on 3.11, failing CI at import time.
        import pathlib as _pl
        import re as _re
        root = _pl.Path(__file__).resolve().parent.parent
        bad = []
        for name in ("app.py", "cli.py", "cockroach_agent.py",
                     "deep_audit.py", "mcp_server.py"):
            for i, line in enumerate(
                    (root / name).read_text().splitlines(), 1):
                if _re.search(r'f"[^"\n]*\{(?!\{)[^}\n]*"[^}\n]*\}', line) or \
                        _re.search(r"f'[^'\n]*\{(?!\{)[^}\n]*'[^}\n]*\}", line):
                    bad.append(f"{name}:{i}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
