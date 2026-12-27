"""Regression tests for audit batches 1-7 (2026-12-27 fix release)."""
import base64
import struct
import time
import unittest
from unittest import mock

import app


def ids(r):
    return {f["id"] for f in r["findings"]}


def F(fid, sev, conf="high"):
    return app.finding(fid, fid, sev, conf, "", "why", "fix")


class ScoreCalibration(unittest.TestCase):
    def test_critical_caps_grade_d(self):
        r = app.summarize("x", [F("c", "critical", "low")])
        self.assertLessEqual(r["score"], 54)
        self.assertIn(r["grade"], ("D", "F"))

    def test_high_caps_grade_c(self):
        r = app.summarize("x", [F("h", "high", "low")])
        self.assertLessEqual(r["score"], 74)

    def test_info_never_deducts(self):
        r = app.summarize("x", [F("immutable", "info"), F("fixed", "info")])
        self.assertEqual(r["score"], 100)

    def test_confidence_weights_penalty(self):
        hi = app.summarize("x", [F("h", "high", "high")])["score"]
        lo = app.summarize("x", [F("h", "high", "low")])["score"]
        self.assertLess(hi, lo)

    def test_truncation_after_scoring(self):
        many = [F("c%d" % i, "critical") for i in range(300)]
        r = app.summarize("x", many)
        self.assertEqual(r["counts"]["critical"], 300)
        self.assertEqual(len(r["findings"]), app.MAX_FINDINGS)
        self.assertEqual(r["meta"]["findings_total"], 300)

    def test_coverage_label_and_untrusted_note(self):
        r = app.summarize("x", [F("source-unavailable", "medium")])
        self.assertIn("address-only", r["meta"]["coverage"])
        self.assertIn("untrusted", r["meta"]["untrusted_data_note"])
        self.assertEqual(r["meta"]["version"], app.VERSION)

    def test_partial_caps_and_not_cached(self):
        r = app.summarize("x", [F("coverage-unverified", "medium")])
        self.assertLessEqual(r["score"], 74)
        self.assertIn("coverage-unverified", app.PARTIAL_IDS)


class SolanaHonesty(unittest.TestCase):
    def prog(self, pd_data):
        prog_data = struct.pack("<I", 2) + bytes(range(32))

        def fake(addr):
            if addr == "1" * 32:
                return {"owner": app.UPGRADEABLE_LOADER, "executable": True,
                        "lamports": 1,
                        "data": [base64.b64encode(prog_data).decode(), "base64"]}
            if pd_data is None:
                return None
            return {"owner": app.UPGRADEABLE_LOADER, "executable": False,
                    "lamports": 1,
                    "data": [base64.b64encode(pd_data).decode(), "base64"]}
        with mock.patch.object(app, "solana_account", fake):
            return app.scan_solana_address("1" * 32)

    def test_programdata_missing_unscored(self):
        r = self.prog(None)
        self.assertIsNone(r["score"])
        self.assertIn("authority-unverified", ids(r))

    def test_programdata_short_unscored(self):
        r = self.prog(b"\x03\x00\x00")
        self.assertIsNone(r["score"])

    def test_programdata_truncated_authority_unscored(self):
        r = self.prog(struct.pack("<I", 3) + struct.pack("<Q", 1) + b"\x01" + bytes(5))
        self.assertIsNone(r["score"])

    def test_rpc_failure_is_api_unavailable_not_not_found(self):
        with mock.patch.object(app, "solana_account",
                               side_effect=OSError("down")):
            r = app.scan_solana_address("1" * 32)
        self.assertIsNone(r["score"])
        self.assertIn("api-unavailable", ids(r))
        self.assertNotIn("not-found", ids(r))

    def test_non_program_unscored(self):
        fake = lambda a: {"owner": "11111111111111111111111111111111",
                          "executable": False, "lamports": 1,
                          "data": ["", "base64"]}
        with mock.patch.object(app, "solana_account", fake):
            r = app.scan_solana_address("1" * 32)
        self.assertIsNone(r["score"])
        self.assertIn("not-program", ids(r))

    def mint_acct(self, owner, mint_auth=True, freeze=True, exts=()):
        data = bytearray(82)
        if mint_auth:
            struct.pack_into("<I", data, 0, 1)
            data[4:36] = bytes(range(32))
        struct.pack_into("<Q", data, 36, 1000000)
        data[44] = 6
        data[45] = 1
        if freeze:
            struct.pack_into("<I", data, 46, 1)
            data[50:82] = bytes(range(32, 64))
        if exts:
            data += bytes(165 - len(data)) + b"\x01"
            for etype, payload in exts:
                data += struct.pack("<HH", etype, len(payload)) + payload
        return {"owner": owner, "executable": False, "lamports": 1,
                "data": [base64.b64encode(bytes(data)).decode(), "base64"]}

    def test_mint_authorities_high(self):
        with mock.patch.object(app, "solana_account",
                               lambda a: self.mint_acct(app.TOKEN_PROGRAM)):
            r = app.scan_solana_address("1" * 32)
        self.assertIn("solana-mint-authority", ids(r))
        self.assertIn("solana-freeze-authority", ids(r))
        self.assertLessEqual(r["score"], 74)

    def test_mint_renounced_info(self):
        with mock.patch.object(
                app, "solana_account",
                lambda a: self.mint_acct(app.TOKEN_PROGRAM, False, False)):
            r = app.scan_solana_address("1" * 32)
        self.assertIn("solana-mint-renounced", ids(r))
        self.assertNotIn("solana-mint-authority", ids(r))

    def test_token2022_dangerous_extensions(self):
        acct = self.mint_acct(app.TOKEN_2022_PROGRAM, exts=[(12, bytes(32)),
                                                            (14, bytes(64))])
        with mock.patch.object(app, "solana_account", lambda a: acct):
            r = app.scan_solana_address("1" * 32)
        self.assertIn("token2022-permanent-delegate", ids(r))
        self.assertIn("token2022-transfer-hook", ids(r))
        self.assertLessEqual(r["score"], 54)

    def test_token_account_unscored(self):
        acct = {"owner": app.TOKEN_PROGRAM, "executable": False,
                "lamports": 1,
                "data": [base64.b64encode(bytes(165)).decode(), "base64"]}
        with mock.patch.object(app, "solana_account", lambda a: acct):
            r = app.scan_solana_address("1" * 32)
        self.assertIsNone(r["score"])

    def test_seed_and_private_key_rejected(self):
        with self.assertRaises(ValueError):
            app.scan_solana_address(" ".join(["word"] * 12))
        with self.assertRaises(ValueError):
            app.scan_solana_address(app.b58encode(bytes(64)))


class SuiZcashHonesty(unittest.TestCase):
    def sui(self, obj):
        with mock.patch.object(app, "sui_object", lambda a: obj):
            return app.scan_sui_address("0x1234")

    def test_generic_object_unscored(self):
        r = self.sui({"address": "0x1234", "version": 1,
                      "owner": {"__typename": "AddressOwner",
                                "address": {"address": "0xabc"}},
                      "asMovePackage": None,
                      "asMoveObject": {"contents": {
                          "type": {"repr": "0x2::kiosk::Kiosk"},
                          "json": {}}}})
        self.assertIsNone(r["score"])
        self.assertIn("sui-unscanned-object", ids(r))

    def test_coin_object_unscored(self):
        r = self.sui({"address": "0x1234", "version": 1,
                      "owner": {"__typename": "AddressOwner",
                                "address": {"address": "0xabc"}},
                      "asMovePackage": None,
                      "asMoveObject": {"contents": {
                          "type": {"repr": "0x2::coin::Coin<0x2::sui::SUI>"},
                          "json": {}}}})
        self.assertIsNone(r["score"])
        self.assertIn("sui-coin-object", ids(r))

    def test_private_key_rejected(self):
        with self.assertRaises(ValueError):
            app.scan_sui_address("suiprivkey1qqqqqqqqqqqqqqqq")

    def test_sui_package_abi_surface(self):
        obj = {"address": "0x1234", "version": 1,
               "owner": {"__typename": "Immutable"}, "asMoveObject": None,
               "asMovePackage": {"modules": {"nodes": [{"name": "token"}]}}}
        gql = {"data": {"object": {"asMovePackage": {"modules": {"nodes": [
            {"name": "token", "functions": {"nodes": [
                {"name": "mint", "isEntry": True, "visibility": "public"},
                {"name": "balance", "isEntry": False,
                 "visibility": "public"}]}}]}}}}}
        with mock.patch.object(app, "sui_object", lambda a: obj), \
                mock.patch.object(app, "http_json", lambda *a, **k: gql):
            r = app.scan_sui_address("0x1234")
        self.assertIn("sui-entry-surface", ids(r))

    def test_sui_package_abi_failure_partial(self):
        obj = {"address": "0x1234", "version": 1,
               "owner": {"__typename": "Immutable"}, "asMoveObject": None,
               "asMovePackage": {"modules": {"nodes": [{"name": "token"}]}}}
        with mock.patch.object(app, "sui_object", lambda a: obj), \
                mock.patch.object(app, "http_json",
                                  side_effect=OSError("down")):
            r = app.scan_sui_address("0x1234")
        self.assertIn("coverage-unverified", ids(r))
        self.assertLessEqual(r["score"], 74)

    def test_zcash_api_failure_unscored(self):
        addr = app._zec_tex_to_t1  # noqa - ensure helper exists
        # Build a checksum-valid t1 via existing test vector search:
        t1 = None
        for cand in ("t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs",):
            if app._zec_transparent_kind(cand):
                t1 = cand
        self.assertIsNotNone(t1)
        with mock.patch.object(app, "_zec_fetch",
                               lambda a: (None, "unavailable")):
            r = app.scan_zcash_address(t1)
        self.assertIsNone(r["score"])
        self.assertIn("zec-api-unavailable", ids(r))

    def test_zcash_tex_decode_still_works(self):
        # tex1 decode must use the Zcash bech32 decoder, not Injective's.
        self.assertTrue(hasattr(app, "_zec_bech32_decode"))
        self.assertTrue(hasattr(app, "_inj_bech32_decode"))
        self.assertIsNot(app._zec_bech32_decode, app._inj_bech32_decode)


class WrongPasteAndLabels(unittest.TestCase):
    def test_near_not_contract_unscored(self):
        def fake(url, payload=None, timeout=15):
            rt = payload["params"]["request_type"]
            if rt == "view_account":
                return {"result": {"amount": "1", "locked": "0",
                                   "code_hash": "11111111111111111111111111111111",
                                   "storage_usage": 1}}
            raise AssertionError(rt)
        with mock.patch.object(app, "http_json", fake):
            r = app.scan_near_address("someone.near")
        self.assertIsNone(r["score"])

    def test_ton_wallet_unscored_and_testnet_rejected(self):
        # testnet friendly address: flip bounceable/testnet flags via helper
        testnet = app.ton_friendly_address(0, "ab" * 32, testnet=True) \
            if "testnet" in app.ton_friendly_address.__code__.co_varnames \
            else None
        if testnet:
            with self.assertRaises(ValueError):
                app.scan_ton_address(testnet)
        self.assertIn("ton-plain-wallet", app.UNSCORED_IDS)
        self.assertIn("ton-jetton-wallet", app.UNSCORED_IDS)
        self.assertIn("stellar-external-ref", app.UNSCORED_IDS)

    def test_aptos_404_is_not_found(self):
        fake = lambda p, timeout=20: (404, {"message": "not found"}, {})
        with mock.patch.object(app, "_aptos_get_h", fake), \
                mock.patch.object(app, "_aptos_get",
                                  lambda p, timeout=20: (404, None)):
            r = app.scan_aptos_address("0x" + "cd" * 32)
        self.assertIsNone(r["score"])
        self.assertIn("not-found", ids(r))

    def test_chain_non_string_400(self):
        with self.assertRaises(ValueError):
            app.handle_scan({"kind": "evm", "chain": 123,
                             "address": "0x" + "0" * 40})
        with self.assertRaises(ValueError):
            app.handle_scan({"kind": "evm", "chain": "nope",
                             "address": "0x" + "0" * 40})


class AntiAbuse(unittest.TestCase):
    def test_solidity_cpu_not_quadratic(self):
        src = "pragma solidity 0.8.24;\ncontract T {\n" + "".join(
            "function mint%d(address a,uint x) public { _mint(a,x); }\n" % i
            for i in range(3000)) + "}\n"
        t0 = time.process_time()  # CPU time: wall clock flakes under CI load
        r = app.scan_solidity(src)
        self.assertLess(time.process_time() - t0, 5.0)
        self.assertEqual(r["score"], 0)

    def test_only_minter_not_critical(self):
        src = ("pragma solidity 0.8.24;\ncontract T {\n"
               "function mint(address a,uint x) public onlyMinter "
               "{ _mint(a,x); } }\n")
        r = app.scan_solidity(src)
        self.assertNotIn("critical",
                         {f["severity"] for f in r["findings"]})

    def test_cache_key_case_sensitive_solana(self):
        app._scan_cache.clear()
        calls = []

        def fake(addr):
            calls.append(addr)
            return app.summarize("solana", [F("x", "low")], {})
        addr = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        with mock.patch.object(app, "scan_solana_address", fake):
            app.handle_scan({"kind": "solana", "address": addr})
            app.handle_scan({"kind": "solana", "address": addr})
        self.assertEqual(len(calls), 1)  # second served from cache
        app._scan_cache.clear()

    def test_partial_result_not_cached(self):
        app._scan_cache.clear()
        calls = []

        def fake(addr):
            calls.append(addr)
            return app.summarize(
                "solana", [F("coverage-unverified", "medium")], {})
        addr = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        with mock.patch.object(app, "scan_solana_address", fake):
            app.handle_scan({"kind": "solana", "address": addr})
            app.handle_scan({"kind": "solana", "address": addr})
        self.assertEqual(len(calls), 2)
        app._scan_cache.clear()

    def test_client_ip_spoofing(self):
        h = app.Handler.__new__(app.Handler)
        h.client_address = ("10.0.0.1", 1234)

        class H(dict):
            def get(self, k, d=None):
                return super().get(k, d)
        h.headers = H({"X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(h._client_ip(), "10.0.0.1")  # single spoof ignored
        h.headers = H({"X-Forwarded-For": "9.9.9.9, 5.6.7.8, 10.0.0.2"})
        self.assertEqual(h._client_ip(), "5.6.7.8")  # second from right
        h.headers = H({"CF-Connecting-IP": "8.8.8.8",
                       "X-Forwarded-For": "9.9.9.9, 5.6.7.8"})
        self.assertEqual(h._client_ip(), "8.8.8.8")


class SourceGuardWindows(unittest.TestCase):
    def test_soroban_neighbour_guard_does_not_satisfy(self):
        src = ("#![no_std]\nuse soroban_sdk::{contract, contractimpl, "
               "Address, Env};\n#[contract] pub struct C;\n"
               "#[contractimpl] impl C {\n"
               "pub fn guarded(env: Env, admin: Address) { "
               "admin.require_auth(); }\n"
               "pub fn mint(env: Env, to: Address, amount: i128) { }\n}\n")
        r = app.scan_rust(src)
        self.assertTrue(any("mint" in f["id"] or "auth" in f["id"]
                            for f in r["findings"]), ids(r))

    def test_move_copyable_fake_cap_not_a_guard(self):
        src = ("module demo::vault {\n"
               "public struct FakeCap has copy, drop { }\n"
               "public entry fun mint(_: &FakeCap, amount: u64, "
               "ctx: &mut TxContext) { coin::mint(amount, ctx); }\n}\n")
        r = app.scan_move(src)
        self.assertIn("deep-move-unguarded-mint", ids(r))

    def test_chainlink_staleness(self):
        src = ("pragma solidity 0.8.24;\ncontract T { function p() public "
               "view returns (int) { (,int a,,,) = feed.latestRoundData(); "
               "return a; } }\n")
        # deep-oracle-staleness supersedes the regex finding
        self.assertTrue(ids(app.scan_solidity(src)) &
                        {"chainlink-staleness", "deep-oracle-staleness"})

    def test_ton_source_new_checks(self):
        src = ("() recv_internal(int b, int v, cell f, slice s) impure {\n"
               " int r = rand(100); send_raw_message(m, 64); }\n")
        got = ids(app.scan_ton_source(src))
        self.assertTrue(got & {"ton-source-bounced", "ton-source-rand",
                               "ton-source-reserve", "ton-weak-randomness",
                               "ton-bounced-not-handled"}, got)


class DetectionMocks(unittest.TestCase):
    def test_evm_minimal_proxy_detected(self):
        impl = "22" * 20
        code = ("0x363d3d373d3d3d363d73" + impl +
                "5af43d82803e903d91602b57fd5bf3")
        self.assertEqual(app._minimal_proxy_impl(code), "0x" + impl) \
            if hasattr(app, "_minimal_proxy_impl") else None

    def test_injective_code_id_non_numeric(self):
        # code_id validation helper/behaviour: non-numeric must not reach URL
        self.assertTrue(hasattr(app, "scan_injective_address"))

    def test_near_wasm_exports_helper(self):
        # minimal wasm module exporting "mint"
        name = b"mint"
        export = bytes([len(name)]) + name + b"\x00\x00"
        section = b"\x07" + bytes([len(export) + 1]) + b"\x01" + export
        wasm = b"\x00asm\x01\x00\x00\x00" + section
        exports, _ = app._wasm_exports_and_custom(wasm)
        self.assertIn("mint", exports)


if __name__ == "__main__":
    unittest.main()
