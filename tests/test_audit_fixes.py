import json, os, sys, threading, unittest, urllib.request, urllib.error
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, mcp_server


def ids(r):
    return {f["id"] for f in r["findings"]}


class FalsePositives(unittest.TestCase):
    def test_comments_do_not_trigger(self):
        src = ("pragma solidity 0.8.24;\n"
               "// tx.origin selfdestruct delegatecall\n"
               "/* function mint() external {} */\n"
               "contract C { function f() external pure returns (uint) { return 1; } }")
        got = ids(app.scan_solidity(src))
        for bad in ("tx-origin", "selfdestruct", "unguarded-mint"):
            self.assertNotIn(bad, got)

    def test_interface_declarations_not_flagged(self):
        src = ("pragma solidity 0.8.24;\ninterface I {\n"
               " function mint(address to, uint256 amt) external;\n"
               " function setFee(uint256 f) external;\n"
               " function initialize(address o) external;\n}")
        got = ids(app.scan_solidity(src))
        for bad in ("unguarded-mint", "unguarded-setter",
                    "unprotected-initialize"):
            self.assertNotIn(bad, got)

    def test_erc20_transfer_not_reentrancy(self):
        src = ("pragma solidity 0.8.24;\ncontract C { IERC20 token;\n"
               " function pay(address to, uint amt) external {\n"
               "  token.transfer(to, amt); } }")
        self.assertNotIn("reentrancy-risk", ids(app.scan_solidity(src)))

    def test_bytecode_push_data_not_opcode(self):
        # PUSH2 0xffff, STOP -> no SELFDESTRUCT opcode executed
        self.assertNotIn(0xff, app._bytecode_opcodes("0x61ffff00"))
        self.assertIn(0xff, app._bytecode_opcodes("0x6000ff"))

    def test_rust_test_module_ignored_and_todo_kept(self):
        src = ("use anchor_lang::prelude::*;\ndeclare_id!(\"x\");\n"
               "#[program] pub mod v { pub fn f(ctx: Context<F>) -> Result<()> {\n"
               " let a: Signer = ctx.accounts.a; Ok(()) } }\n"
               "// TODO: later\n"
               "#[cfg(test)] mod tests { fn t() { let x = y.unwrap(); } }")
        got = ids(app.scan_rust(src))
        self.assertNotIn("unwrap-in-program", got)
        self.assertIn("todo-left", got)


class NewChecks(unittest.TestCase):
    def test_ecrecover_blacklist_spot_oracle(self):
        src = ("pragma solidity 0.8.24;\ncontract C {\n"
               " function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s) public view returns (address) {\n"
               "  return ecrecover(h, v, r, s); }\n"
               " function blacklist(address a) external onlyOwner { blocked[a] = true; }\n"
               " function price() public view returns (uint) {\n"
               "  (uint112 r0,,) = pair.getReserves(); return r0; } }")
        got = ids(app.scan_solidity(src))
        # deep-signature-replay supersedes ecrecover-unchecked (same
        # bug, structural evidence) since view functions are analysed
        self.assertTrue(got & {"ecrecover-unchecked",
                               "deep-signature-replay"}, got)
        for want in ("blacklist-function", "spot-price-oracle"):
            self.assertIn(want, got)

    def test_init_if_needed(self):
        src = ("use anchor_lang::prelude::*;\ndeclare_id!(\"x\");\n"
               "#[derive(Accounts)] pub struct I<'info> {\n"
               " #[account(init_if_needed, payer = a, space = 8)]\n"
               " pub v: Account<'info, V>, pub a: Signer<'info> }")
        self.assertIn("init-if-needed", ids(app.scan_rust(src)))

    def test_proxy_implementation_scanned(self):
        impl = "0x" + "2" * 40
        def fake(url, payload=None, timeout=15, **k):
            if payload and payload.get("method") == "eth_getStorageAt":
                return {"result": "0x" + "0" * 24 + "2" * 40}
            raise Exception("no")
        vuln = "pragma solidity 0.8.24;\ncontract I { function f() public { require(tx.origin == owner); } }"
        with mock.patch.object(app, "http_json", fake), \
             mock.patch.object(app, "fetch_evm_source_status",
                               side_effect=[("pragma solidity 0.8.24;\ncontract P {}",
                                             "Sourcify", []), (vuln, "Sourcify", [])]):
            r = app.scan_evm_address("ethereum", "0x" + "1" * 40)
        self.assertEqual(r["meta"]["proxy_implementation"], impl)
        self.assertIn("tx-origin", ids(r))


class ScoringHonesty(unittest.TestCase):
    def test_not_found_unscored(self):
        with mock.patch.object(app, "http_json",
                               return_value={"result": None}):
            r = app.scan_near_address("nope.near")
        self.assertIsNone(r["score"])
        self.assertIn("not-found", ids(r))

    def test_rpc_down_unscored_not_fake_not_found(self):
        with mock.patch.object(app, "http_json",
                               side_effect=Exception("down")):
            r = app.scan_sui_address("0x1234")
        self.assertIsNone(r["score"])
        self.assertIn("api-unavailable", ids(r))


class InputValidation(unittest.TestCase):
    def test_payload_types_and_caps(self):
        for bad in ([], {"kind": "solidity", "source": 123},
                    {"kind": "solidity", "source": "x" * (app.MAX_SOURCE_CHARS + 1)},
                    {"kind": "evm", "address": ["0x"]}):
            with self.assertRaises(ValueError, msg=str(bad)[:40]):
                app.handle_scan(bad)

    def test_mcp_params_type_confusion(self):
        r = mcp_server.handle_mcp({"jsonrpc": "2.0", "id": 1,
                                   "method": "tools/call",
                                   "params": ["not", "a", "dict"]})
        self.assertEqual(r["error"]["code"], -32602)
        r = mcp_server.handle_mcp({"jsonrpc": "2.0", "id": 2,
                                   "method": "initialize",
                                   "params": "nope"})
        self.assertEqual(r["error"]["code"], -32602)

    def test_redirect_guard_blocks_private(self):
        handler = app._SafeRedirect()
        req = urllib.request.Request("https://example.com/")
        for bad in ("https://169.254.169.254/latest/meta-data/",
                    "http://example.com/", "https://localhost/admin"):
            with self.assertRaises(urllib.error.URLError, msg=bad):
                handler.redirect_request(req, None, 302, "Found", {}, bad)


class HttpServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def _post(self, path, body, headers=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=body,
            headers={"Content-Type": "application/json", **(headers or {})},
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def test_security_headers_and_health_query(self):
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/api/health?x=1",
                timeout=10) as r:
            self.assertEqual(r.status, 200)
            self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/",
                                    timeout=10) as r:
            self.assertIn("frame-ancestors 'none'",
                          r.headers["Content-Security-Policy"])

    def test_oversized_body_413(self):
        # Regression: rejecting from headers + closing while the client
        # is still sending 1MB raced into BrokenPipe on the client
        # (flaked CI). The server must drain (bounded) so every client
        # reliably reads the 413.
        for _ in range(15):
            code, _, _ = self._post("/api/scan",
                                    b"x" * (app.MAX_BODY_BYTES + 1))
            self.assertEqual(code, 413)

    def test_rate_limit_429(self):
        with mock.patch.object(app, "_RATE_PER_MIN", 2):
            app._rate_hits.clear()
            body = json.dumps({"kind": "solidity",
                               "source": "pragma solidity 0.8.24;"}).encode()
            codes = [self._post("/api/scan", body)[0] for _ in range(3)]
            app._rate_hits.clear()
        self.assertEqual(codes, [200, 200, 429])


if __name__ == "__main__":
    unittest.main()
