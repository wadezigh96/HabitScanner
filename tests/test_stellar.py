import base64
import hashlib
import struct
import unittest
from unittest import mock

import app


def strkey(version, payload):
    raw = bytes([version]) + payload
    crc = app._crc16_xmodem(raw)
    return base64.b32encode(raw + struct.pack("<H", crc)).decode()


PAYLOAD = bytes(range(32))
CONTRACT_ID = strkey(16, PAYLOAD)
ACCOUNT_ID = strkey(48, PAYLOAD)
SECRET_ID = strkey(144, PAYLOAD)


def u32(v):
    return struct.pack(">I", v)


def instance_xdr(exec_type, wasm_hash=None, storage_entries=None):
    x = u32(6) + u32(0) + u32(1) + PAYLOAD + u32(20) + u32(1) + u32(19)
    x += u32(exec_type)
    if exec_type == 0:
        x += wasm_hash
    if storage_entries is None:
        x += u32(0)
    else:
        x += u32(1) + u32(storage_entries)
    return x


def leb(v):
    out = b""
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def wasm_with_exports(names, custom=()):
    body = leb(len(names))
    for i, name in enumerate(names):
        nb = name.encode()
        body += leb(len(nb)) + nb + b"\x00" + leb(i)
    code = b"\x00asm\x01\x00\x00\x00" + b"\x07" + leb(len(body)) + body
    for cname in custom:
        nb = cname.encode()
        cbody = leb(len(nb)) + nb + b"\x00\x01\x02"
        code += b"\x00" + leb(len(cbody)) + cbody
    return code


def code_xdr(code):
    # type 7, ext v1 + 48-byte cost-inputs block (as seen on mainnet),
    # hash, opaque code.
    return (u32(7) + u32(1) + b"\x00" * 48 + hashlib.sha256(code).digest()
            + u32(len(code)) + code)


def fake_rpc(instance=None, code=None):
    """http_json stand-in answering getLedgerEntries from canned XDR."""
    def _fake(url, payload=None, timeout=15, **k):
        assert url == app.STELLAR_RPC
        entries = []
        for key_b64 in payload["params"]["keys"]:
            key = base64.b64decode(key_b64)
            xdr = None
            if key[:4] == u32(6) and instance is not None:
                xdr = instance
            elif key[:4] == u32(7) and code is not None:
                xdr = code
            if xdr is not None:
                entries.append({"key": key_b64,
                                "xdr": base64.b64encode(xdr).decode(),
                                "lastModifiedLedgerSeq": 1})
        return {"jsonrpc": "2.0", "id": 1,
                "result": {"entries": entries, "latestLedger": 2}}
    return _fake


def ids(result):
    return {f["id"] for f in result["findings"]}


class TestStrkey(unittest.TestCase):
    def test_valid_contract_id(self):
        self.assertTrue(CONTRACT_ID.startswith("C"))
        self.assertEqual(app.parse_stellar_contract_id(CONTRACT_ID), PAYLOAD)

    def test_account_rejected(self):
        self.assertTrue(ACCOUNT_ID.startswith("G"))
        with self.assertRaisesRegex(ValueError, "account address"):
            app.parse_stellar_contract_id(ACCOUNT_ID)

    def test_secret_rejected(self):
        self.assertTrue(SECRET_ID.startswith("S"))
        with self.assertRaisesRegex(ValueError, "SECRET"):
            app.parse_stellar_contract_id(SECRET_ID)

    def test_bad_checksum_rejected(self):
        bad = CONTRACT_ID[:-1] + ("A" if CONTRACT_ID[-1] != "A" else "B")
        with self.assertRaisesRegex(ValueError, "checksum"):
            app.parse_stellar_contract_id(bad)

    def test_garbage_rejected(self):
        for bad in ("", "C123", "0x" + "ab" * 20, CONTRACT_ID.lower()):
            with self.assertRaises(ValueError):
                app.parse_stellar_contract_id(bad)


class TestStellarScan(unittest.TestCase):
    def test_not_found_unscored(self):
        with mock.patch.object(app, "http_json", fake_rpc()):
            r = app.scan_stellar_address(CONTRACT_ID)
        self.assertIsNone(r["score"])
        self.assertIn("not-found", ids(r))

    def test_rpc_failure_unscored(self):
        def boom(url, payload=None, timeout=15, **k):
            raise OSError("network down")
        with mock.patch.object(app, "http_json", boom):
            r = app.scan_stellar_address(CONTRACT_ID)
        self.assertIsNone(r["score"])
        self.assertIn("api-unavailable", ids(r))

    def test_sac(self):
        inst = instance_xdr(1, storage_entries=2)
        with mock.patch.object(app, "http_json", fake_rpc(instance=inst)):
            r = app.scan_stellar_address(CONTRACT_ID)
        self.assertEqual(r["meta"]["executable"], "sac")
        self.assertIn("stellar-sac", ids(r))
        self.assertIn("stellar-sac-admin", ids(r))
        self.assertIsNotNone(r["score"])

    def test_wasm_exports_upgrade_and_mint(self):
        code = wasm_with_exports(
            ["__constructor", "upgrade", "mint", "set_admin", "balance"],
            custom=["contractspecv0", "contractenvmetav0"])
        inst = instance_xdr(0, hashlib.sha256(code).digest(), storage_entries=1)
        with mock.patch.object(app, "http_json",
                               fake_rpc(instance=inst, code=code_xdr(code))):
            r = app.scan_stellar_address(CONTRACT_ID)
        self.assertEqual(r["meta"]["executable"], "wasm")
        self.assertEqual(r["meta"]["wasm_bytes"], len(code))
        self.assertIn("upgrade", r["meta"]["exports"])
        for fid in ("stellar-upgradeable", "stellar-mint",
                    "stellar-set-admin", "source-unavailable"):
            self.assertIn(fid, ids(r))
        self.assertNotIn("stellar-no-upgrade-export", ids(r))
        self.assertNotIn("stellar-no-spec", ids(r))
        self.assertIsNotNone(r["score"])

    def test_wasm_no_upgrade_no_spec(self):
        code = wasm_with_exports(["hello"])
        inst = instance_xdr(0, hashlib.sha256(code).digest())
        with mock.patch.object(app, "http_json",
                               fake_rpc(instance=inst, code=code_xdr(code))):
            r = app.scan_stellar_address(CONTRACT_ID)
        self.assertIn("stellar-no-upgrade-export", ids(r))
        self.assertIn("stellar-no-spec", ids(r))

    def test_code_unavailable_unscored(self):
        code = wasm_with_exports(["hello"])
        inst = instance_xdr(0, hashlib.sha256(code).digest())
        with mock.patch.object(app, "http_json", fake_rpc(instance=inst)):
            r = app.scan_stellar_address(CONTRACT_ID)
        self.assertIsNone(r["score"])
        self.assertIn("api-unavailable", ids(r))

    def test_dispatch_via_handle_scan(self):
        inst = instance_xdr(1, storage_entries=0)
        with mock.patch.object(app, "http_json", fake_rpc(instance=inst)):
            r = app.handle_scan({"kind": "stellar", "address": CONTRACT_ID})
        self.assertEqual(r["kind"], "stellar")


SOROBAN_VULN = """
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Token;
#[contractimpl]
impl Token {
    pub fn set_admin(env: Env, new_admin: Address) {
        env.storage().instance().set(&1, &new_admin);
    }
    pub fn mint(env: Env, to: Address, amount: i128) {
        let mut balance: i128 = 0;
        balance += amount;
        let admin: Address = env.storage().instance().get(&1).unwrap();
    }
}
"""

SOROBAN_OK = """
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Token;
#[contractimpl]
impl Token {
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&1)
            .expect("admin set");
        admin.require_auth();
        env.storage().instance().set(&1, &new_admin);
    }
}
"""


class TestSorobanSource(unittest.TestCase):
    def test_missing_require_auth_and_unwrap(self):
        r = app.scan_rust(SOROBAN_VULN)
        self.assertEqual(r["kind"], "soroban_source")
        self.assertIn("soroban-missing-require-auth", ids(r))
        self.assertIn("unwrap-in-program", ids(r))
        self.assertIn("unchecked-arithmetic", ids(r))

    def test_require_auth_present(self):
        r = app.scan_rust(SOROBAN_OK)
        self.assertEqual(r["kind"], "soroban_source")
        self.assertNotIn("soroban-missing-require-auth", ids(r))


if __name__ == "__main__":
    unittest.main()
