import unittest
from unittest import mock

import app

ADDR = "0x" + "ab" * 32


def fake_fullnode(policy=1, modules=None, registry=True):
    if modules is None:
        modules = [{"abi": {"name": "token", "friends": [],
                            "exposed_functions": [
                                {"name": "mint", "is_entry": True},
                                {"name": "transfer", "is_entry": True},
                                {"name": "balance", "is_entry": False}]}}]

    def _get(path, timeout=20):
        if "/modules" in path:
            return 200, modules
        if "PackageRegistry" in path:
            if not registry:
                return 404, {"message": "Resource not found"}
            return 200, {"data": {"packages": [
                {"name": "TokenPkg", "upgrade_number": "3",
                 "upgrade_policy": {"policy": policy},
                 "modules": [{"name": "token"}]}]}}
        return 404, None
    return _get


class TestAptosAddressParse(unittest.TestCase):
    def test_normalizes_short(self):
        self.assertEqual(app.parse_aptos_address("0x1"),
                         "0x" + "0" * 63 + "1")

    def test_private_key_and_seed_rejected(self):
        with self.assertRaises(ValueError):
            app.parse_aptos_address("ab" * 32)
        with self.assertRaises(ValueError):
            app.parse_aptos_address("legal winner thank year wave sausage "
                                    "worth useful legal winner thank yellow")

    def test_garbage_rejected(self):
        with self.assertRaises(ValueError):
            app.parse_aptos_address("inj1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")


class TestAptosScan(unittest.TestCase):
    def scan(self, addr=ADDR, **kw):
        fake = fake_fullnode(**kw)
        with mock.patch.object(app, "_aptos_get", fake), \
                mock.patch.object(app, "_aptos_get_h",
                                  lambda p, timeout=20: (*fake(p, timeout), {})):
            return app.scan_aptos_address(addr)

    def test_arbitrary_policy_high_and_mint_entry(self):
        r = self.scan(policy=2)
        ids = {f["id"]: f for f in r["findings"]}
        self.assertEqual(ids["aptos-upgrade-arbitrary"]["severity"], "high")
        self.assertIn("token::mint",
                      ids["aptos-privileged-entry"]["evidence"])
        self.assertIsNotNone(r["score"])

    def test_compatible_and_immutable(self):
        r = self.scan(policy=1)
        self.assertIn("aptos-upgrade-compatible",
                      {f["id"] for f in r["findings"]})
        r = self.scan(policy=0)
        self.assertIn("aptos-upgrade-immutable",
                      {f["id"] for f in r["findings"]})

    def test_no_modules_unscored(self):
        r = self.scan(modules=[])
        self.assertIsNone(r["score"])
        self.assertEqual(r["findings"][0]["id"], "not-found")

    def test_api_failure_unscored(self):
        def boom(path, timeout=20):
            raise OSError("down")
        with mock.patch.object(app, "_aptos_get", boom), \
                mock.patch.object(app, "_aptos_get_h", boom):
            r = app.scan_aptos_address(ADDR)
        self.assertIsNone(r["score"])
        self.assertEqual(r["findings"][0]["id"], "api-unavailable")

    def test_framework_special_case(self):
        r = self.scan(addr="0x1", policy=1)
        self.assertIn("aptos-framework", {f["id"] for f in r["findings"]})

    def test_dispatch(self):
        fake = fake_fullnode()
        with mock.patch.object(app, "_aptos_get", fake), \
                mock.patch.object(app, "_aptos_get_h",
                                  lambda p, timeout=20: (*fake(p, timeout), {})):
            r = app.handle_scan({"kind": "aptos", "address": ADDR})
        self.assertEqual(r["kind"], "aptos")


class TestAptosMoveSource(unittest.TestCase):
    def test_unguarded_mint_detected_via_scan_move(self):
        src = ("module 0xabc::token {\n"
               "  public entry fun mint(amount: u64) { }\n"
               "  public entry fun set_fee(admin: &signer, fee: u64) { }\n"
               "}\n")
        r = app.scan_move(src)
        ids = {f["id"] for f in r["findings"]}
        self.assertIn("aptos-move-unguarded-mint", ids)
        self.assertIn("aptos-move-unguarded-admin", ids)
        self.assertTrue(r["meta"]["aptos_move"])


if __name__ == "__main__":
    unittest.main()
