import unittest
from unittest import mock

import app


def bech32_encode(hrp, payload):
    # 8-bit -> 5-bit groups with padding, then BCH checksum.
    acc, bits, data = 0, 0, []
    for b in payload:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    hrp_exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    polymod = app._bech32_polymod(hrp_exp + data + [0] * 6) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(
        app._BECH32_CHARSET[d] for d in data + checksum)


CONTRACT = bech32_encode("inj", bytes(range(20)))
ADMIN = bech32_encode("inj", bytes(range(20, 40)))
CREATOR = bech32_encode("inj", bytes(range(40, 60)))
MINTER = bech32_encode("inj", bytes(range(60, 80)))
# Real mainnet contract (Neptune nUSDT), verified live 27 Dec 2026.
REAL_CONTRACT = "inj1cy9hes20vww2yr6crvs75gxy5hpycya2hmjg9s"


def fake_lcd(admin=ADMIN, migrations=0, cw20=True, cap=None):
    def _get(path, timeout=20):
        if "/smart/" in path:
            import base64
            import json
            query = json.loads(base64.b64decode(path.rsplit("/", 1)[1]))
            if "token_info" in query:
                if not cw20:
                    return 500, {"code": 2, "message": "query error"}
                return 200, {"data": {"name": "Test Token", "symbol": "TT",
                                      "decimals": 6,
                                      "total_supply": "1000000"}}
            if "minter" in query:
                return 200, {"data": {"minter": MINTER, "cap": cap}}
            return 500, {"code": 2, "message": "unknown query"}
        if path.endswith("/history"):
            entries = [{"operation":
                        "CONTRACT_CODE_HISTORY_OPERATION_TYPE_INIT",
                        "code_id": "239"}]
            entries += [{"operation":
                         "CONTRACT_CODE_HISTORY_OPERATION_TYPE_MIGRATE",
                         "code_id": "240"}] * migrations
            return 200, {"entries": entries, "pagination": {}}
        if "/code-info/" in path:
            return 200, {"code_id": "239", "creator": CREATOR,
                         "checksum": "AB" * 32,
                         "instantiate_permission":
                             {"permission": "Everybody", "addresses": []}}
        if "/contract/" in path:
            return 200, {"address": CONTRACT, "contract_info": {
                "code_id": "239", "creator": CREATOR, "admin": admin,
                "label": "test-token",
                "created": {"block_height": "123", "tx_index": "4"},
                "ibc_port_id": ""}}
        return 404, {"code": 5, "message": "not found"}
    return _get


class TestInjectiveAddressParse(unittest.TestCase):
    def test_valid_20_byte_contract(self):
        self.assertEqual(len(CONTRACT), 42)
        self.assertEqual(app.parse_injective_contract_address(CONTRACT),
                         bytes(range(20)))

    def test_real_mainnet_contract_parses(self):
        self.assertEqual(
            len(app.parse_injective_contract_address(REAL_CONTRACT)), 20)

    def test_32_byte_payload_accepted(self):
        addr = bech32_encode("inj", bytes(range(32)))
        self.assertEqual(len(app.parse_injective_contract_address(addr)), 32)

    def test_bad_checksum_rejected(self):
        bad = CONTRACT[:-1] + ("q" if CONTRACT[-1] != "q" else "p")
        with self.assertRaises(ValueError):
            app.parse_injective_contract_address(bad)

    def test_wrong_hrp_rejected(self):
        with self.assertRaises(ValueError) as cm:
            app.parse_injective_contract_address(
                bech32_encode("cosmos", bytes(range(20))))
        self.assertIn("cosmos", str(cm.exception))

    def test_seed_and_private_key_rejected(self):
        with self.assertRaises(ValueError):
            app.parse_injective_contract_address(
                "legal winner thank year wave sausage worth useful legal "
                "winner thank yellow")
        with self.assertRaises(ValueError):
            app.parse_injective_contract_address("ab" * 32)


class TestInjectiveScan(unittest.TestCase):
    def scan(self, **kw):
        with mock.patch.object(app, "_injective_get", fake_lcd(**kw)):
            return app.scan_injective_address(CONTRACT)

    def test_admin_set_is_high_and_minter_uncapped(self):
        r = self.scan()
        ids = {f["id"]: f for f in r["findings"]}
        self.assertEqual(ids["injective-admin"]["severity"], "high")
        self.assertIn(ADMIN, ids["injective-admin"]["evidence"])
        self.assertEqual(ids["injective-cw20-minter"]["severity"], "high")
        self.assertIn("source-unavailable", ids)
        self.assertEqual(r["meta"]["code_id"], "239")
        self.assertEqual(r["meta"]["cw20"]["symbol"], "TT")
        self.assertIsNotNone(r["score"])

    def test_no_admin_is_immutable_info(self):
        r = self.scan(admin="", cw20=False)
        ids = {f["id"]: f for f in r["findings"]}
        self.assertIn("injective-immutable", ids)
        self.assertNotIn("injective-admin", ids)
        self.assertNotIn("injective-cw20-minter", ids)

    def test_migration_history_flagged(self):
        r = self.scan(migrations=2)
        ids = {f["id"] for f in r["findings"]}
        self.assertIn("injective-migrated", ids)
        self.assertEqual(r["meta"]["migrations"], 2)

    def test_not_found_unscored(self):
        def _get(path, timeout=20):
            # Real LCD shape: HTTP 500, code 2, "no such contract".
            return 500, {"code": 2, "message":
                         "codespace wasm code 22: no such contract: "
                         f"address {CONTRACT}"}
        with mock.patch.object(app, "_injective_get", _get):
            r = app.scan_injective_address(CONTRACT)
        self.assertIsNone(r["score"])
        self.assertEqual(r["findings"][0]["id"], "not-found")

    def test_lcd_failure_unscored_not_immutable(self):
        def _get(path, timeout=20):
            raise OSError("connection refused")
        with mock.patch.object(app, "_injective_get", _get):
            r = app.scan_injective_address(CONTRACT)
        self.assertIsNone(r["score"])
        self.assertEqual(r["findings"][0]["id"], "api-unavailable")

    def test_dispatch(self):
        with mock.patch.object(app, "_injective_get", fake_lcd()):
            r = app.handle_scan({"kind": "injective", "address": CONTRACT})
        self.assertEqual(r["kind"], "injective")


class TestCosmwasmSource(unittest.TestCase):
    def test_detection_and_missing_sender_check(self):
        src = """
use cosmwasm_std::{DepsMut, Env, MessageInfo, Response};
pub fn execute_update_config(deps: DepsMut, info: MessageInfo)
    -> Result<Response, ContractError> {
    CONFIG.save(deps.storage, &cfg)?;
    Ok(Response::new())
}
"""
        r = app.scan_rust(src)
        self.assertEqual(r["kind"], "cosmwasm_source")
        ids = {f["id"] for f in r["findings"]}
        self.assertIn("cosmwasm-missing-sender-check", ids)

    def test_sender_checked_and_migrate_info(self):
        src = """
use cosmwasm_std::{DepsMut, Env, MessageInfo, Response};
pub fn execute_update_config(deps: DepsMut, info: MessageInfo)
    -> Result<Response, ContractError> {
    if info.sender != cfg.admin { return Err(ContractError::Unauthorized); }
    Ok(Response::new())
}
pub fn migrate(deps: DepsMut, env: Env, msg: MigrateMsg)
    -> Result<Response, ContractError> { Ok(Response::new()) }
"""
        r = app.scan_rust(src)
        ids = {f["id"] for f in r["findings"]}
        self.assertNotIn("cosmwasm-missing-sender-check", ids)
        self.assertIn("cosmwasm-migrate-entry", ids)


class TestInjectiveEvmChain(unittest.TestCase):
    def test_chain_registered_bnb_absent(self):
        self.assertEqual(app.CHAINS["injective"]["id"], 1776)
        self.assertNotIn("bsc", app.CHAINS)


if __name__ == "__main__":
    unittest.main()
