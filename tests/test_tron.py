import unittest
from unittest import mock

import app

USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
USDT_HEX = "41a614f803b6fd780986a42c78ec9c7f77e6ded13c"
OWNER_WORD = ("000000000000000000000000"
              "0fa695d6b065707cb4e0ef73b751c93347682bf2")
ZERO_WORD = "0" * 64


def _fn(name, view=False):
    e = {"name": name, "type": "Function",
         "stateMutability": "View" if view else "Nonpayable"}
    if view:
        e["constant"] = True
    return e


def fake_contract(entrys=None, **kw):
    if entrys is None:
        entrys = [_fn("name", True), _fn("symbol", True),
                  _fn("decimals", True), _fn("totalSupply", True),
                  _fn("balanceOf", True), _fn("owner", True),
                  _fn("paused", True), _fn("transfer"),
                  _fn("mint"), _fn("pause"), _fn("addBlackList"),
                  _fn("setFee")]
    d = {"contract_address": USDT,
         "origin_address": "THPvaUhoh2Qn2y9THCZML3H815hhFhn5YC",
         "abi": {"entrys": entrys}, "bytecode": "60806040"}
    d.update(kw)
    return d


class TestTronAddressParse(unittest.TestCase):
    def test_base58_and_hex_forms(self):
        self.assertEqual(app.parse_tron_address(USDT), USDT)
        self.assertEqual(app.parse_tron_address(USDT_HEX), USDT)
        self.assertEqual(app.parse_tron_address(
            "0xa614f803b6fd780986a42c78ec9c7f77e6ded13c"), USDT)

    def test_bad_checksum_rejected(self):
        with self.assertRaises(ValueError):
            app.parse_tron_address(USDT[:-1] + "u")

    def test_private_key_and_seed_rejected(self):
        with self.assertRaises(ValueError):
            app.parse_tron_address("ab" * 32)
        with self.assertRaises(ValueError):
            app.parse_tron_address("0x" + "ab" * 32)
        with self.assertRaises(ValueError):
            app.parse_tron_address(
                "legal winner thank year wave sausage worth useful "
                "legal winner thank yellow")

    def test_garbage_rejected(self):
        for bad in ("", "T123", "inj1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
                    "0x1234"):
            with self.assertRaises(ValueError):
                app.parse_tron_address(bad)


class TestTronScan(unittest.TestCase):
    def scan(self, contract=None, constants=None, account=None,
             tronscan=None, post_error=False):
        constants = constants or {}

        def fake_post(path, payload, timeout=20):
            if post_error:
                raise ConnectionError("down")
            if "getcontract" in path:
                return contract if contract is not None else fake_contract()
            if "getaccount" in path:
                return account if account is not None else {
                    "address": USDT, "type": "Contract",
                    "account_name": "TetherToken", "balance": 1100000000}
            if "triggerconstantcontract" in path:
                sel = payload["function_selector"]
                word = constants.get(sel)
                if word is None:
                    return {"result": {"result": False}}
                return {"result": {"result": True},
                        "constant_result": [word]}
            raise AssertionError(path)

        def fake_tronscan(address):
            if isinstance(tronscan, Exception):
                raise tronscan
            return tronscan or {}

        with mock.patch.object(app, "_tron_post", fake_post), \
                mock.patch.object(app, "_tronscan_contract", fake_tronscan):
            return app.scan_tron_address(USDT)

    def test_owner_mint_pause_blacklist_high(self):
        r = self.scan(constants={"owner()": OWNER_WORD,
                                 "paused()": ZERO_WORD,
                                 "totalSupply()": "%064x" % 1000})
        ids = {f["id"]: f for f in r["findings"]}
        self.assertEqual(ids["tron-mint"]["severity"], "high")
        self.assertEqual(ids["tron-pause"]["severity"], "high")
        self.assertEqual(ids["tron-blacklist"]["severity"], "high")
        self.assertEqual(ids["tron-fee"]["severity"], "medium")
        self.assertIn("source-unavailable", ids)
        self.assertTrue(r["meta"]["trc20"])
        self.assertTrue(r["meta"]["owner"].startswith("T"))
        self.assertLessEqual(r["score"], 74)  # high/source cap

    def test_paused_now_high(self):
        r = self.scan(constants={"owner()": OWNER_WORD,
                                 "paused()": "%064x" % 1})
        ids = {f["id"]: f for f in r["findings"]}
        self.assertEqual(ids["tron-paused"]["severity"], "high")

    def test_renounced_owner_info(self):
        r = self.scan(constants={"owner()": ZERO_WORD,
                                 "paused()": ZERO_WORD})
        ids = {f["id"]: f for f in r["findings"]}
        self.assertEqual(ids["tron-mint-renounced"]["severity"], "info")
        self.assertNotIn("owner", r["meta"])

    def test_owner_call_failure_coverage_unverified(self):
        def boom(address, selector):
            raise ConnectionError("rate limited")
        with mock.patch.object(app, "_tron_post",
                               lambda p, pl, timeout=20:
                               fake_contract() if "getcontract" in p
                               else {"address": USDT}), \
                mock.patch.object(app, "_tron_constant", boom), \
                mock.patch.object(app, "_tronscan_contract",
                                  lambda a: {}):
            r = app.scan_tron_address(USDT)
        ids = {f["id"] for f in r["findings"]}
        self.assertIn("coverage-unverified", ids)

    def test_not_contract_unscored(self):
        r = self.scan(contract={}, account={
            "address": USDT, "type": "Normal", "balance": 5})
        self.assertIsNone(r["score"])
        self.assertEqual(r["findings"][0]["id"], "not-contract")

    def test_not_found_unscored(self):
        r = self.scan(contract={}, account={})
        self.assertIsNone(r["score"])
        self.assertEqual(r["findings"][0]["id"], "not-found")

    def test_api_failure_unscored(self):
        r = self.scan(post_error=True,
                      tronscan=ConnectionError("429"))
        self.assertIsNone(r["score"])
        self.assertEqual(r["findings"][0]["id"], "api-unavailable")

    def test_tronscan_source_scanned(self):
        src = ("pragma solidity ^0.8.0;\ncontract T {\n"
               "  function mint(address to, uint a) public { }\n}\n"
               + "// pad\n" * 60)
        r = self.scan(constants={"owner()": OWNER_WORD,
                                 "paused()": ZERO_WORD},
                      tronscan={"data": [{"source_code": src}]})
        ids = {f["id"] for f in r["findings"]}
        self.assertNotIn("source-unavailable", ids)
        self.assertIn("verified source", r["meta"]["coverage"])

    def test_tronscan_failure_coverage_unverified(self):
        r = self.scan(constants={"owner()": OWNER_WORD,
                                 "paused()": ZERO_WORD},
                      tronscan=ConnectionError("429"))
        ids = {f["id"] for f in r["findings"]}
        self.assertIn("coverage-unverified", ids)
        self.assertIn("source-unavailable", ids)

    def test_dispatch_and_prevalidate(self):
        with mock.patch.object(app, "scan_tron_address",
                               lambda a: {"kind": "tron"}) as m:
            # handle_scan caches; use uncached path via fresh address
            r = app._handle_scan_uncached(
                {"kind": "tron", "address": USDT}, "tron")
        self.assertEqual(r["kind"], "tron")
        app._prevalidate_address("tron", {"address": USDT})
        with self.assertRaises(ValueError):
            app._prevalidate_address("tron", {"address": "ab" * 32})


if __name__ == "__main__":
    unittest.main()
