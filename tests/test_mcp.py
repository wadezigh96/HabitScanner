import json, os, subprocess, sys, threading, unittest, urllib.request, urllib.error
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, mcp_server

ROOT = os.path.join(os.path.dirname(__file__), "..")
VULN_SOL = ("pragma solidity ^0.7.6;\ncontract V {"
            " function f() public { msg.sender.call{value: 1}(\"\"); } }")
VULN_RUST = ("use anchor_lang::prelude::*;\n#[program]\npub mod v {"
             " pub fn f(ctx: Context<F>) -> Result<()> {"
             " let x = ctx.accounts.a.try_borrow_data().unwrap(); Ok(()) } }")

SOURCE_TOOLS = {"scan_solidity_source", "scan_rust_source",
                "scan_move_source", "scan_ton_source",
                "scan_solidity_bundle", "quantum_scan"}

def assert_complete_hints(case, tools):
    case.assertEqual(len(tools), 16)
    for t in tools:
        ann = t["annotations"]
        case.assertEqual(set(ann), {"readOnlyHint", "destructiveHint",
                                    "idempotentHint", "openWorldHint"}, t["name"])
        for key, value in ann.items():
            case.assertIs(type(value), bool, (t["name"], key))
        case.assertIs(ann["readOnlyHint"], True, t["name"])
        case.assertIs(ann["destructiveHint"], False, t["name"])
        case.assertIs(ann["idempotentHint"], True, t["name"])
        case.assertIs(ann["openWorldHint"],
                      t["name"] not in SOURCE_TOOLS, t["name"])

def rpc(method, params=None, req_id=1):
    msg = {"jsonrpc": "2.0", "method": method}
    if req_id is not None:
        msg["id"] = req_id
    if params is not None:
        msg["params"] = params
    return mcp_server.handle_mcp(msg)

class Protocol(unittest.TestCase):
    def test_initialize_echoes_claude_protocol(self):
        # Muse / Claude Code handshake shape.
        r = rpc("initialize", {"protocolVersion": "2024-11-05",
                               "capabilities": {},
                               "clientInfo": {"name": "claude-ai", "version": "1.0"}})
        self.assertEqual(r["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(r["result"]["serverInfo"]["name"], "habitscanner")
        self.assertIn("tools", r["result"]["capabilities"])
    def test_initialize_unknown_version_falls_back(self):
        r = rpc("initialize", {"protocolVersion": "1999-01-01"})
        self.assertEqual(r["result"]["protocolVersion"],
                         mcp_server.LATEST_PROTOCOL)
    def test_initialized_notification_no_response(self):
        self.assertIsNone(rpc("notifications/initialized", req_id=None))
    def test_ping(self):
        self.assertEqual(rpc("ping")["result"], {})
    def test_tools_list(self):
        tools = rpc("tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools],
                         ["scan_evm_contract", "scan_solana_program",
                          "scan_solidity_source", "scan_rust_source",
                          "scan_near_contract", "scan_sui_package",
                          "scan_move_source", "scan_zcash_address",
                          "scan_stellar_contract",
                          "scan_injective_contract",
                          "scan_ton_contract", "scan_ton_source",
                          "scan_aptos_contract", "scan_tron_contract",
                          "scan_solidity_bundle", "quantum_scan"])
        for t in tools:
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertTrue(t["inputSchema"]["required"])
        assert_complete_hints(self, tools)
        evm = tools[0]["inputSchema"]["properties"]["chain"]
        self.assertIn("ethereum", evm["enum"])
        self.assertIn("xlayer", evm["enum"])
        self.assertIn("ink", evm["enum"])
        self.assertIn("injective", evm["enum"])
        self.assertNotIn("bsc", evm["enum"])
    def test_tools_call_solidity(self):
        r = rpc("tools/call", {"name": "scan_solidity_source",
                               "arguments": {"source": VULN_SOL}})["result"]
        self.assertFalse(r["isError"])
        data = r["structuredContent"]
        self.assertEqual(data, json.loads(r["content"][0]["text"]))
        self.assertIn("reentrancy-risk", {f["id"] for f in data["findings"]})
        self.assertTrue(all(f["fix"] for f in data["findings"]))
    def test_tools_call_rust(self):
        r = rpc("tools/call", {"name": "scan_rust_source",
                               "arguments": {"source": VULN_RUST}})["result"]
        self.assertFalse(r["isError"])
        self.assertIn("no-signer-check",
                      {f["id"] for f in r["structuredContent"]["findings"]})
    def test_tools_call_bad_address_is_tool_error(self):
        r = rpc("tools/call", {"name": "scan_evm_contract",
                               "arguments": {"address": "0x123"}})["result"]
        self.assertTrue(r["isError"])
    def test_tools_call_missing_arg_is_tool_error(self):
        r = rpc("tools/call", {"name": "scan_solana_program",
                               "arguments": {}})["result"]
        self.assertTrue(r["isError"])

    def test_tools_call_move_and_bad_near_sui(self):
        r = rpc("tools/call", {"name": "scan_move_source",
                               "arguments": {"source":
                                   "module a::b { public entry fun mint("
                                   "amount: u64, ctx: &mut TxContext) {} }"}})["result"]
        self.assertFalse(r["isError"])
        self.assertIn("deep-move-unguarded-mint",
                      {f["id"] for f in r["structuredContent"]["findings"]})
        for tool in ("scan_near_contract", "scan_sui_package",
                     "scan_zcash_address"):
            r = rpc("tools/call", {"name": tool,
                                   "arguments": {"address": "!!bad!!"}})["result"]
            self.assertTrue(r["isError"], tool)
    def test_unknown_tool_and_method(self):
        r = rpc("tools/call", {"name": "nope", "arguments": {}})
        self.assertEqual(r["error"]["code"], -32602)
        r = rpc("resources/list")
        self.assertEqual(r["error"]["code"], -32601)

class StdioClaudeHandshake(unittest.TestCase):
    def test_stdio_like_claude_desktop(self):
        msgs = [
            {"jsonrpc": "2.0", "id": 0, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                        "clientInfo": {"name": "claude-ai", "version": "1.0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "scan_solidity_source",
                        "arguments": {"source": VULN_SOL}}},
        ]
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "mcp_server.py")],
            input="\n".join(json.dumps(m) for m in msgs) + "\n",
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
        # Notification gets no reply; ids come back in order.
        self.assertEqual([l["id"] for l in lines], [0, 1, 2])
        self.assertEqual(lines[0]["result"]["protocolVersion"], "2024-11-05")
        assert_complete_hints(self, lines[1]["result"]["tools"])
        self.assertFalse(lines[2]["result"]["isError"])

class HttpMcp(unittest.TestCase):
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
    def post(self, payload):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/mcp",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream"})
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read()
            return r.status, json.loads(body) if body else None
    def test_http_initialize_list_call(self):
        status, r = self.post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                               "params": {"protocolVersion": "2025-03-26",
                                          "capabilities": {},
                                          "clientInfo": {"name": "claude-code",
                                                         "version": "1.0"}}})
        self.assertEqual(status, 200)
        self.assertEqual(r["result"]["protocolVersion"], "2025-03-26")
        _, r = self.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert_complete_hints(self, r["result"]["tools"])
        _, r = self.post({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                          "params": {"name": "scan_rust_source",
                                     "arguments": {"source": VULN_RUST}}})
        self.assertFalse(r["result"]["isError"])
    def test_http_notification_202_and_get_405(self):
        status, body = self.post({"jsonrpc": "2.0",
                                  "method": "notifications/initialized"})
        self.assertEqual((status, body), (202, None))
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/mcp",
                                   timeout=10)
        self.assertEqual(cm.exception.code, 405)

if __name__ == "__main__":
    unittest.main()
