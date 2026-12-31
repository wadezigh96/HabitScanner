import os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, cli, mcp_server

WETH = "0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73"


class TestRobinhoodChain(unittest.TestCase):
    def test_chain_registered(self):
        c = app.CHAINS["robinhood"]
        self.assertEqual(c["id"], 4663)
        self.assertEqual(c["rpc"],
                         "https://rpc.mainnet.chain.robinhood.com")
        self.assertEqual(c["explorer"],
                         "https://robinhoodchain.blockscout.com")
        # Blockscout API answers 403 to keyless clients (verified
        # live), so source is Sourcify-only like Ink: no fake route.
        self.assertIsNone(c["blockscout"])
        self.assertEqual(len(app.CHAINS), 10)  # 9 mainnet + Sepolia testnet

    def test_bsc_still_rejected(self):
        self.assertNotIn("bsc", app.CHAINS)
        with self.assertRaises(ValueError):
            app.scan_evm_address("bsc", "0x" + "1" * 40)

    def test_source_route_sourcify_4663(self):
        seen = []

        def fake_http_json(url, payload=None, timeout=15, **k):
            seen.append(url)
            return {"sources": {"Token.sol": {"name": "Token.sol",
                    "content": "pragma solidity ^0.8.0;\n"
                               "contract Token { function mint() public {} }"}}}

        with mock.patch.object(app, "http_json", fake_http_json):
            src, origin, errors = app.fetch_evm_source_status(
                "robinhood", WETH)
        self.assertIn("contract Token", src)
        self.assertEqual(origin, "Sourcify (verified source)")
        self.assertEqual(errors, [])
        self.assertEqual(len(seen), 1)
        self.assertIn("sourcify.dev/server/v2/contract/4663/", seen[0])

    def test_unverified_falls_back_without_blockscout_call(self):
        import urllib.error
        seen = []

        def fake_http_json(url, payload=None, timeout=15, **k):
            seen.append(url)
            raise urllib.error.HTTPError(url, 404, "not found", None, None)

        with mock.patch.object(app, "http_json", fake_http_json):
            src, origin, errors = app.fetch_evm_source_status(
                "robinhood", WETH)
        self.assertIsNone(src)
        self.assertEqual(errors, [])
        # Sourcify only: Blockscout (403 keyless) is never called, so
        # an unverified contract is not mislabeled coverage-unverified.
        self.assertEqual(len(seen), 1)
        self.assertIn("sourcify.dev", seen[0])

    def test_cli_and_mcp_pick_up_chain(self):
        parser = cli.build_parser()
        args = parser.parse_args(
            ["scan", "--kind", "evm", "--chain", "robinhood",
             "--address", WETH])
        self.assertEqual(args.chain, "robinhood")
        tools = mcp_server.handle_mcp(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        )["result"]["tools"]
        evm = tools[0]["inputSchema"]["properties"]["chain"]
        self.assertIn("robinhood", evm["enum"])
        self.assertNotIn("bsc", evm["enum"])


if __name__ == "__main__":
    unittest.main()
