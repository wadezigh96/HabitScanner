import json, os, sys, threading, unittest, urllib.request, urllib.error
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, mcp_server


def ids(r):
    return {f["id"] for f in r["findings"]}


class FalseNegatives(unittest.TestCase):
    def test_multiline_setter_flagged(self):
        src = ("pragma solidity 0.8.24;\ncontract C { uint fee;\n"
               " function setFee(\n  uint f\n ) external {\n  fee = f;\n } }")
        # Deep Audit structural finding supersedes the regex one (dedupe)
        self.assertIn("deep-unguarded-sensitive-write",
                      ids(app.scan_solidity(src)))

    def test_multiline_move_mint_flagged(self):
        src = ("module a::b {\n public entry fun mint(\n  amount: u64,\n"
               "  ctx: &mut TxContext\n ) { coin::mint(amount); }\n}")
        self.assertIn("move-unguarded-mint", ids(app.scan_move(src)))

    def test_guard_in_other_contract_does_not_cover(self):
        src = ("pragma solidity 0.8.24;\ncontract A is ReentrancyGuard {}\n"
               "contract B { function w() external {\n"
               " (bool ok,) = msg.sender.call{value: 1}(\"\"); require(ok); } }")
        self.assertIn("reentrancy-risk", ids(app.scan_solidity(src)))

    def test_nonreentrant_modifier_covers(self):
        src = ("pragma solidity 0.8.24;\ncontract B {\n"
               " function w() external nonReentrant {\n"
               "  (bool ok,) = msg.sender.call{value: 1}(\"\"); require(ok); } }")
        self.assertNotIn("reentrancy-risk", ids(app.scan_solidity(src)))


class FalsePositives(unittest.TestCase):
    def test_string_literal_patterns_ignored(self):
        src = ('pragma solidity 0.8.24;\ncontract C {\n'
               ' string s = "tx.origin selfdestruct(x) delegatecall"; }')
        got = ids(app.scan_solidity(src))
        for bad in ("tx-origin", "selfdestruct", "delegatecall"):
            self.assertNotIn(bad, got)

    def test_rust_lifetimes_not_strings(self):
        src = ("use anchor_lang::prelude::*;\ndeclare_id!(\"x\");\n"
               "#[derive(Accounts)]\npub struct X<'info> {\n"
               " pub authority: Signer<'info>,\n}\n")
        self.assertNotIn("no-signer-check", ids(app.scan_rust(src)))


class NoFalseAssurance(unittest.TestCase):
    def test_near_keys_failure_not_locked(self):
        def fake(rt, acct):
            if rt == "view_account":
                return {"code_hash": "abc", "amount": "0", "locked": "0",
                        "storage_usage": 10}, None
            raise RuntimeError("rpc down")
        with mock.patch.object(app, "near_query", fake):
            got = ids(app.scan_near_address("wrap.near"))
        self.assertIn("authority-unverified", got)
        self.assertNotIn("near-locked-contract", got)

    def test_solana_parse_failure_not_immutable(self):
        fake = lambda a: {"owner": app.UPGRADEABLE_LOADER, "executable": True,
                          "lamports": 1, "data": ["!!!bad!!!", "base64"]}
        with mock.patch.object(app, "solana_account", fake):
            got = ids(app.scan_solana_address("1" * 32))
        self.assertIn("authority-unverified", got)
        self.assertNotIn("immutable-program", got)

    def test_beacon_proxy_implementation_scanned(self):
        beacon = "0x" + "11" * 20
        impl = "0x" + "22" * 20

        def fake_http(url, payload=None, timeout=15, **k):
            if payload["method"] == "eth_getStorageAt":
                slot = payload["params"][1]
                if slot == app._IMPL_SLOT:
                    return {"result": "0x" + "0" * 64}
                return {"result": "0x" + "0" * 24 + beacon[2:]}
            if payload["method"] == "eth_call":
                return {"result": "0x" + "0" * 24 + impl[2:]}
            raise AssertionError(payload)

        result = app.summarize("evm", [], {})
        with mock.patch.object(app, "http_json", fake_http), \
             mock.patch.object(app, "fetch_evm_source_status",
                               lambda c, a: ("pragma solidity 0.8.24;\n"
                                             "contract I { function f() "
                                             "external { selfdestruct("
                                             "payable(msg.sender)); } }",
                                             "test", [])):
            app._scan_proxy_implementation(
                "ethereum", "0x" + "33" * 20, result)
        self.assertEqual(result["meta"]["proxy_implementation"], impl)
        self.assertEqual(result["meta"]["proxy_beacon"], beacon)
        self.assertIn("selfdestruct", ids(result))


class McpValidation(unittest.TestCase):
    def call(self, name, args):
        return mcp_server.handle_mcp(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": name, "arguments": args}})

    def test_chain_wrong_type_is_validation_error(self):
        r = self.call("scan_evm_contract",
                      {"address": "0x" + "0" * 40, "chain": ["ethereum"]})
        self.assertTrue(r["result"]["isError"])
        self.assertIn("Unsupported chain",
                      r["result"]["content"][0]["text"])

    def test_unknown_argument_rejected(self):
        r = self.call("scan_solidity_source",
                      {"source": "pragma solidity 0.8.24;", "evil": 1})
        self.assertTrue(r["result"]["isError"])
        self.assertIn("Unknown argument", r["result"]["content"][0]["text"])

    def test_tools_have_output_schema(self):
        r = mcp_server.handle_mcp({"jsonrpc": "2.0", "id": 1,
                                   "method": "tools/list"})
        for tool in r["result"]["tools"]:
            self.assertIn("outputSchema", tool, tool["name"])


class ServerGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever,
                         daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def post(self, path, body, headers=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode()

    def test_mcp_origin_mismatch_rejected(self):
        code, _, _ = self.post(
            "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"Origin": "https://evil.example"})
        self.assertEqual(code, 403)

    def test_mcp_no_origin_ok(self):
        code, _, body = self.post(
            "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(code, 200)

    def test_feedback_and_branding_on_home(self):
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/", timeout=10) as r:
            html = r.read().decode()
        self.assertIn("mailto:xyzkames@gmail.com", html)
        self.assertIn("HabitScanner", html)
        self.assertIn("copyDonate", html)
