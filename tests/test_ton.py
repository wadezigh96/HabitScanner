import base64
import unittest
from unittest import mock

import app

# Real mainnet jetton master (USDT), verified live 27 Dec 2026.
USDT = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"
ADMIN_HASH = "11" * 32


def addr_cell(wc=0, hash_hex=ADMIN_HASH):
    bits = "10" + "0" + format(wc & 0xFF, "08b") + "".join(
        format(b, "08b") for b in bytes.fromhex(hash_hex))
    assert len(bits) == 267
    padded = bits + "1" + "0" * ((8 - (len(bits) + 1) % 8) % 8)
    data = int(padded, 2).to_bytes(len(padded) // 8, "big")
    return ["cell", {"object": {"data": {
        "b64": base64.b64encode(data).decode(), "len": 267}}}]


def fake_account(state="active", balance="5000000000", code="dGVzdA=="):
    def _get(address, base=None):
        return {"state": state, "balance": balance, "code": code,
                "data": "dGVzdA==", "frozen_hash": "abc", "suspended": False}
    return _get


def fake_methods(jetton=None, wallet=None, seqno=None, pubkey=None):
    table = {"get_jetton_data": jetton, "get_wallet_data": wallet,
             "seqno": seqno, "get_public_key": pubkey}
    return lambda address, method, base=None: (table.get(method), False)


class TestTonAddressParse(unittest.TestCase):
    def test_friendly_usdt(self):
        p = app.parse_ton_address(USDT)
        self.assertEqual(p["workchain"], 0)
        self.assertTrue(p["bounceable"])
        self.assertEqual(p["raw"],
                         "0:B113A994B5024A16719F69139328EB759596C38A25F590"
                         "28B146FECDC3621DFE")

    def test_raw_and_roundtrip(self):
        p = app.parse_ton_address("0:" + "ab" * 32)
        self.assertEqual(p["hash"], "ab" * 32)
        friendly = app.ton_friendly_address(0, "ab" * 32)
        self.assertEqual(app.parse_ton_address(friendly)["hash"], "ab" * 32)
        self.assertTrue(friendly.startswith("EQ"))

    def test_bad_crc_rejected(self):
        bad = USDT[:-1] + ("A" if USDT[-1] != "A" else "B")
        with self.assertRaises(ValueError):
            app.parse_ton_address(bad)

    def test_seed_and_private_key_rejected(self):
        with self.assertRaises(ValueError):
            app.parse_ton_address("legal winner thank year wave sausage "
                                  "worth useful legal winner thank yellow")
        with self.assertRaises(ValueError):
            app.parse_ton_address("ab" * 32)


class TestTonScan(unittest.TestCase):
    def scan(self, account=None, methods=None):
        with mock.patch.object(app, "_ton_account",
                               account or fake_account()), \
                mock.patch.object(app, "_ton_run_get_method",
                                  methods or fake_methods()):
            return app.scan_ton_address(USDT)

    def test_jetton_mintable_admin_high(self):
        jetton = [["num", "0x1000"], ["num", "-0x1"], addr_cell(),
                  ["cell", {}], ["cell", {}]]
        r = self.scan(methods=fake_methods(jetton=jetton))
        ids = {f["id"]: f for f in r["findings"]}
        self.assertEqual(ids["ton-jetton-mintable-admin"]["severity"],
                         "high")
        self.assertIn("source-unavailable", ids)
        self.assertTrue(r["meta"]["jetton_mintable"])
        self.assertIsNotNone(r["score"])

    def test_jetton_fixed_supply_info(self):
        jetton = [["num", "0x1000"], ["num", "0x0"],
                  addr_cell(hash_hex="00" * 32), ["cell", {}], ["cell", {}]]
        r = self.scan(methods=fake_methods(jetton=jetton))
        ids = {f["id"] for f in r["findings"]}
        self.assertIn("ton-jetton-fixed-supply", ids)
        self.assertNotIn("ton-jetton-mintable-admin", ids)

    def test_frozen_high(self):
        r = self.scan(account=fake_account(state="frozen"))
        ids = {f["id"]: f for f in r["findings"]}
        self.assertEqual(ids["ton-frozen"]["severity"], "high")

    def test_uninit_unscored(self):
        r = self.scan(account=fake_account(state="uninit", code=""))
        self.assertIsNone(r["score"])
        self.assertEqual(r["findings"][0]["id"], "no-code")

    def test_plain_wallet_detected(self):
        r = self.scan(methods=fake_methods(
            seqno=[["num", "0x5"]], pubkey=[["num", "0x1234"]]))
        ids = {f["id"] for f in r["findings"]}
        self.assertIn("ton-plain-wallet", ids)

    def test_api_failure_unscored(self):
        def boom(address, base=None):
            raise OSError("rate limited")
        r = self.scan(account=boom)
        self.assertIsNone(r["score"])
        self.assertEqual(r["findings"][0]["id"], "api-unavailable")

    def test_dispatch(self):
        with mock.patch.object(app, "_ton_account", fake_account()), \
                mock.patch.object(app, "_ton_run_get_method",
                                  fake_methods()):
            r = app.handle_scan({"kind": "ton", "address": USDT})
        self.assertEqual(r["kind"], "ton")


class TestTonSource(unittest.TestCase):
    def test_func_set_code_and_drain(self):
        src = ("() recv_internal(int my_balance, int msg_value, cell in_msg_full, "
               "slice in_msg_body) impure {\n"
               "  set_code(new_code);\n"
               "  send_raw_message(msg, 160);\n}\n")
        r = app.scan_ton_source(src)
        ids = {f["id"] for f in r["findings"]}
        self.assertIn("deep-ton-unguarded-upgrade", ids)
        self.assertIn("ton-source-drain-mode", ids)
        self.assertIn("ton-source-no-throw-unless", ids)

    def test_tact_cleanish(self):
        src = ('import "@stdlib/deploy";\ncontract Counter {\n'
               '  receive(msg: Increment) { self.counter += 1; }\n}\n')
        r = app.scan_ton_source(src)
        self.assertEqual(r["meta"]["language"], "Tact")
        self.assertNotIn("ton-source-set-code",
                         {f["id"] for f in r["findings"]})
        self.assertNotIn("deep-ton-unguarded-upgrade",
                         {f["id"] for f in r["findings"]})


if __name__ == "__main__":
    unittest.main()
