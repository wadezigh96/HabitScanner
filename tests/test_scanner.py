import base64, os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app

VULN_SOL = """
pragma solidity ^0.7.6;
contract Vault {
    mapping(address => uint256) public balances;
    uint256 public unusedThing;
    function withdraw() public {
        uint256 amt = balances[msg.sender];
        msg.sender.call{value: amt}("");
        balances[msg.sender] = 0;
    }
    function mint(address to, uint256 amt) external { _mint(to, amt); }
    function auth() public view returns (bool) { return tx.origin == owner; }
    function kill() external { selfdestruct(payable(msg.sender)); }
    function setOwner(address o) external { owner = o; }
    address public owner;
}
"""
SAFE_SOL = """
pragma solidity 0.8.24;
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
contract Vault is Ownable {
    function setFee(uint256 f) external onlyOwner { fee = f; }
    uint256 public fee;
}
"""
VULN_RUST = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let v = &mut ctx.accounts.vault;
        v.balance -= amount;
        let x = ctx.accounts.thing.try_borrow_data().unwrap();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    pub vault: Account<'info, Vault>,
    /// CHECK: whatever
    pub authority: UncheckedAccount<'info>,
}
"""
SAFE_RUST = """
use anchor_lang::prelude::*;
declare_id!("11111111111111111111111111111111");
#[program]
pub mod vault {
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let v = &mut ctx.accounts.vault;
        v.balance = v.balance.checked_sub(amount).ok_or(ErrorCode::Overflow)?;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority, seeds = [b"vault"], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"""

def ids(result):
    return {f["id"] for f in result["findings"]}

class Solidity(unittest.TestCase):
    def test_vuln_detected(self):
        r = app.scan_solidity(VULN_SOL); got = ids(r)
        # deep-* structural findings supersede their regex equivalents
        for want in ("floating-pragma", "old-solidity",
                     "deep-reentrancy-cei",
                     "unchecked-call", "tx-origin", "selfdestruct",
                     "deep-unguarded-mint", "unused-var"):
            self.assertIn(want, got, want)
        self.assertLess(r["score"], 55)
    def test_safe_cleaner(self):
        r = app.scan_solidity(SAFE_SOL)
        self.assertGreaterEqual(r["score"], 90)
        self.assertNotIn("unguarded-setter", ids(r))
    def test_every_finding_has_fix(self):
        for f in app.scan_solidity(VULN_SOL)["findings"]:
            self.assertTrue(f["fix"] and f["why"] and f["severity"])
    def test_delegatecall_user_data_critical(self):
        r = app.scan_solidity("pragma solidity 0.8.24;\ncontract X{function f(bytes calldata data) external { address(1).delegatecall(data); }}")
        crit = [f for f in r["findings"] if f["severity"] == "critical"]
        self.assertTrue(crit)
    def test_empty(self):
        self.assertIn("empty", ids(app.scan_solidity("  ")))

class Rust(unittest.TestCase):
    def test_vuln_detected(self):
        r = app.scan_rust(VULN_RUST); got = ids(r)
        for want in ("no-signer-check", "unchecked-arithmetic", "unwrap-in-program"):
            self.assertIn(want, got, want)
    def test_safe_cleaner(self):
        r = app.scan_rust(SAFE_RUST)
        self.assertGreater(r["score"], app.scan_rust(VULN_RUST)["score"])
        self.assertNotIn("no-signer-check", ids(r))
        self.assertNotIn("unchecked-arithmetic", ids(r))
    def test_every_finding_has_fix(self):
        for f in app.scan_rust(VULN_RUST)["findings"]:
            self.assertTrue(f["fix"] and f["why"])

class Addresses(unittest.TestCase):
    def test_bad_evm_address(self):
        with self.assertRaises(ValueError):
            app.scan_evm_address("ethereum", "0x123")
    def test_bad_chain(self):
        with self.assertRaises(ValueError):
            app.scan_evm_address("nope", "0x" + "1" * 40)
    def test_bad_solana_address(self):
        with self.assertRaises(ValueError):
            app.scan_solana_address("not!base58")
    def test_b58_roundtrip(self):
        raw = bytes(range(32))
        self.assertEqual(app.b58decode(app.b58encode(raw)), raw)
    def test_unknown_kind(self):
        with self.assertRaises(ValueError):
            app.handle_scan({"kind": "x"})


VULN_NEAR = """
use near_sdk::{near_bindgen, env, Promise};
#[near_bindgen]
pub struct C { owner: String, balance: u128 }
#[near_bindgen]
impl C {
    pub fn new(owner: String) -> Self { Self { owner, balance: 0 } }
    #[payable]
    pub fn deposit(&mut self) { self.balance += 1; }
    pub fn withdraw(&mut self, amount: u128) {
        assert_eq!(env::signer_account_id().to_string(), self.owner);
        Promise::new(env::predecessor_account_id()).transfer(amount);
    }
    pub fn on_done(&mut self) { let x = Some(1).unwrap(); }
    pub fn storage_deposit(&mut self) {}
}
"""
SAFE_NEAR = """
use near_sdk::borsh::{self, BorshDeserialize, BorshSerialize};
use near_sdk::{near_bindgen, env, AccountId};
#[near_bindgen]
#[derive(BorshDeserialize, BorshSerialize)]
pub struct C { owner: AccountId, balance: u128 }
#[near_bindgen]
impl C {
    #[init]
    pub fn new(owner: AccountId) -> Self {
        assert!(!env::state_exists(), "already initialized");
        Self { owner, balance: 0 }
    }
    #[payable]
    pub fn deposit(&mut self) {
        let amount = env::attached_deposit();
        assert!(amount > 0, "deposit required");
        self.balance = self.balance.checked_add(amount).expect("overflow");
    }
    pub fn set_owner(&mut self, owner: AccountId) {
        assert_eq!(env::predecessor_account_id(), self.owner, "only owner");
        self.owner = owner;
    }
    #[private]
    pub fn on_done(&mut self, #[callback_result] r: Result<u128, near_sdk::PromiseError>) {}
}
"""
VULN_MOVE = """
module demo::vault {
    public struct AdminCap has key, store { id: UID }
    public struct Token has key, store, copy { id: UID, value: u64 }
    public entry fun mint(amount: u64, ctx: &mut TxContext) {
        let c = coin::mint(&mut cap, amount, ctx);
        transfer::public_transfer(c, tx_context::sender(ctx));
    }
    public entry fun set_fee(fee: u64) { assert!(fee < 100, 0); }
    public entry fun split_it(coin: &mut Coin<SUI>, amount: u64, ctx: &mut TxContext) {
        let part = coin::split(coin, amount, ctx);
        transfer::public_transfer(part, tx_context::sender(ctx));
    }
    fun init(ctx: &mut TxContext) {
        transfer::share_object(AdminCap { id: object::new(ctx) });
    }
}
"""
SAFE_MOVE = """
module demo::vault {
    const EInsufficientBalance: u64 = 1;
    const MAX_SUPPLY: u64 = 1000000;
    public struct AdminCap has key { id: UID }
    public entry fun mint(cap: &mut TreasuryCap<DEMO>, amount: u64,
                          recipient: address, ctx: &mut TxContext) {
        assert!(amount <= MAX_SUPPLY, EInsufficientBalance);
        event::emit(Minted { amount });
        transfer::public_transfer(coin::mint(cap, amount, ctx), recipient);
    }
    public entry fun set_fee(_: &AdminCap, fee: u64) {
        assert!(fee < 100, EInsufficientBalance);
        event::emit(FeeSet { fee });
    }
    public entry fun split_it(coin: &mut Coin<SUI>, amount: u64, ctx: &mut TxContext) {
        assert!(amount <= coin::value(coin), EInsufficientBalance);
        let part = coin::split(coin, amount, ctx);
        transfer::public_transfer(part, tx_context::sender(ctx));
    }
    fun init(ctx: &mut TxContext) {
        transfer::transfer(AdminCap { id: object::new(ctx) },
                           tx_context::sender(ctx));
    }
}
"""

class NearSource(unittest.TestCase):
    def test_vuln_detected_via_rust_paste(self):
        r = app.scan_rust(VULN_NEAR); got = ids(r)
        self.assertEqual(r["kind"], "near_source")
        for want in ("near-signer-auth", "near-payable-no-deposit-check",
                     "near-unprotected-init", "deep-near-callback-not-private",
                     "near-storage-deposit-unchecked", "unwrap-in-program"):
            self.assertIn(want, got, want)
        self.assertTrue(all(f["fix"] and f["why"] for f in r["findings"]))
    def test_safe_cleaner(self):
        r = app.scan_near_source(SAFE_NEAR)
        self.assertGreater(r["score"], app.scan_near_source(VULN_NEAR)["score"])
        for bad in ("near-signer-auth", "near-unprotected-init",
                    "deep-near-callback-not-private", "near-unchecked-predecessor"):
            self.assertNotIn(bad, ids(r), bad)

class MoveSource(unittest.TestCase):
    def test_vuln_detected(self):
        r = app.scan_move(VULN_MOVE); got = ids(r)
        for want in ("deep-move-unguarded-mint", "move-unguarded-admin",
                     "move-shared-cap", "move-copyable-asset",
                     "move-magic-abort-codes", "move-cap-has-store"):
            self.assertIn(want, got, want)
        self.assertTrue(all(f["fix"] and f["why"] for f in r["findings"]))
    def test_safe_cleaner(self):
        r = app.scan_move(SAFE_MOVE)
        self.assertGreater(r["score"], app.scan_move(VULN_MOVE)["score"])
        for bad in ("move-unguarded-mint", "deep-move-unguarded-mint",
                    "move-unguarded-admin",
                    "move-shared-cap", "move-copyable-asset",
                    "move-magic-abort-codes"):
            self.assertNotIn(bad, ids(r), bad)
    def test_empty(self):
        self.assertIn("empty", ids(app.scan_move(" ")))

def fake_near_http(url, payload=None, timeout=15, **k):
    rt = payload["params"]["request_type"]
    if rt == "view_account":
        return {"result": {"amount": str(5 * 10**24), "locked": str(10**24),
                           "code_hash": "abc123hash", "storage_usage": 12345}}
    if rt == "view_code":
        return {"result": {"code_base64": base64.b64encode(b"\x00asm").decode(),
                           "hash": "abc123hash"}}
    if rt == "view_access_key_list":
        return {"result": {"keys": [
            {"public_key": "ed25519:a",
             "access_key": {"nonce": 0, "permission": "FullAccess"}},
            {"public_key": "ed25519:b",
             "access_key": {"nonce": 0, "permission": {"FunctionCall": {
                 "allowance": None, "receiver_id": "wrap.near",
                 "method_names": []}}}}]}}
    raise AssertionError(rt)

class NearAddress(unittest.TestCase):
    def test_contract_with_full_access_key(self):
        with mock.patch.object(app, "http_json", fake_near_http):
            r = app.scan_near_address("wrap.near")
        got = ids(r)
        self.assertIn("near-full-access-keys", got)
        self.assertIn("near-unlimited-fn-keys", got)
        self.assertIn("source-unavailable", got)
        self.assertEqual(r["meta"]["full_access_keys"], 1)
        self.assertEqual(r["meta"]["wasm_bytes"], 4)
    def test_not_found_and_bad_id(self):
        with mock.patch.object(app, "http_json",
                               lambda *a, **k: {"error": {"name": "UNKNOWN_ACCOUNT",
                                                          "message": "does not exist"}}):
            self.assertIn("not-found", ids(app.scan_near_address("nope.near")))
        with self.assertRaises(ValueError):
            app.scan_near_address("BAD ID!")

def fake_sui_package(url, payload=None, timeout=15, **k):
    return {"data": {"object": {
        "address": "0x2", "version": 63, "digest": "abc",
        "owner": {"__typename": "Immutable"},
        "asMovePackage": {"modules": {"nodes": [{"name": "coin"},
                                                {"name": "package"}]}},
        "asMoveObject": None}}}

def fake_sui_cap(url, payload=None, timeout=15, **k):
    return {"data": {"object": {
        "address": "0xabc", "version": 3, "digest": "def",
        "owner": {"__typename": "AddressOwner",
                  "address": {"address": "0x1234"}},
        "asMovePackage": None,
        "asMoveObject": {"contents": {
            "type": {"repr": "0x2::package::UpgradeCap"},
            "json": {"package": "0xdef", "policy": 0}}}}}}

class SuiAddress(unittest.TestCase):
    def test_package_upgrade_cap_unknown(self):
        with mock.patch.object(app, "http_json", fake_sui_package):
            r = app.scan_sui_address("0x2")
        self.assertIn("sui-upgrade-cap-unknown", ids(r))
        self.assertEqual(r["meta"]["modules"], ["coin", "package"])
    def test_upgrade_cap_object(self):
        with mock.patch.object(app, "http_json", fake_sui_cap):
            r = app.scan_sui_address("0xabc")
        self.assertIn("sui-upgrade-cap", ids(r))
        self.assertEqual(r["meta"]["upgrade_for_package"], "0xdef")
    def test_not_found_and_bad_id(self):
        with mock.patch.object(app, "http_json",
                               lambda *a, **k: {"data": {"object": None}}):
            self.assertIn("not-found", ids(app.scan_sui_address("0x1234")))
        with self.assertRaises(ValueError):
            app.scan_sui_address("not-an-address")

VULN_ZEC = """
use zcash_primitives::transaction::components::Amount;
use zcash_client_backend::wallet::WalletTransparentOutput;
pub fn pay(amount: u64) {
    let key = "secret-extended-key-main1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    println!("spending key: {}", key);
    let mut balance: u64 = 0;
    balance += amount;
    let amt = Amount::from_u64(amount).unwrap();
    let memo = tx.memo().unwrap();
    let mut rng = rand::thread_rng();
    let esk = EphemeralSecretKey::random(&mut rng);
    // TODO: shielding
}
"""
SAFE_ZEC = """
use zcash_primitives::transaction::components::Amount;
use orchard::keys::SpendingKey;
pub fn pay(amount: u64, balance: u64) -> Result<u64, Error> {
    let amt = Amount::from_u64(amount).map_err(|_| Error::Amount)?;
    let memo_text = String::from_utf8_lossy(&memo_bytes[..512.min(memo_bytes.len())]);
    balance.checked_add(amount).ok_or(Error::Overflow)
}
"""

def fake_zecblock(url, payload=None, timeout=15, **k):
    assert "api.zecblock.com" in url, url
    return {"data": {"balanceZat": "1500000000", "totalReceivedZat": "2000000000",
                     "totalSentZat": "500000000", "txCount": 120}}

class ZcashAddress(unittest.TestCase):
    T1 = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs"
    def test_transparent_t1(self):
        with mock.patch.object(app, "http_json", fake_zecblock):
            r = app.scan_zcash_address(self.T1)
        got = ids(r)
        for want in ("zec-transparent-privacy", "zec-address-reuse",
                     "zec-single-key-balance", "zec-no-contracts"):
            self.assertIn(want, got, want)
        self.assertEqual(r["meta"]["balance_zec"], 15.0)
        self.assertEqual(r["meta"]["tx_count"], 120)
        self.assertTrue(all(f["fix"] and f["why"] for f in r["findings"]))
    def test_p2sh_t3(self):
        t3 = app._b58check_encode(app.ZEC_T3_PREFIX + bytes(range(20)))
        self.assertTrue(t3.startswith("t3"), t3)
        with mock.patch.object(app, "http_json", fake_zecblock):
            r = app.scan_zcash_address(t3)
        self.assertIn("zec-p2sh-script", ids(r))
        self.assertNotIn("zec-single-key-balance", ids(r))
    def test_tex1_maps_to_t1(self):
        # Build a tex1 address from the t1 hash and check the round trip.
        raw = app.b58decode(self.T1)
        hash20 = raw[2:22]
        # bech32 encode (test-local, BIP-173)
        charset = app._BECH32_CHARSET
        def polymod(vals):
            chk = 1
            gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
            for v in vals:
                top = chk >> 25
                chk = ((chk & 0x1ffffff) << 5) ^ v
                for i in range(5):
                    if (top >> i) & 1:
                        chk ^= gen[i]
            return chk
        acc = bits = 0
        data = []
        for b in hash20:
            acc = (acc << 8) | b; bits += 8
            while bits >= 5:
                bits -= 5; data.append((acc >> bits) & 31)
        if bits:
            data.append((acc << (5 - bits)) & 31)
        hrp = "tex"
        expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
        const = polymod(expanded + data + [0] * 6) ^ 1
        checksum = [(const >> 5 * (5 - i)) & 31 for i in range(6)]
        tex = hrp + "1" + "".join(charset[d] for d in data + checksum)
        self.assertEqual(app._zec_tex_to_t1(tex), self.T1)
        with mock.patch.object(app, "http_json", fake_zecblock):
            r = app.scan_zcash_address(tex)
        self.assertEqual(r["meta"]["equivalent_t1"], self.T1)
    def test_shielded_and_unified_no_network(self):
        def bech(hrp, payload, const):
            charset = app._BECH32_CHARSET
            acc = bits = 0; data = []
            for b in payload:
                acc = (acc << 8) | b; bits += 8
                while bits >= 5:
                    bits -= 5; data.append((acc >> bits) & 31)
            if bits:
                data.append((acc << (5 - bits)) & 31)
            expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
            chk = 1
            gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
            for v in expanded + data + [0] * 6:
                top = chk >> 25
                chk = ((chk & 0x1ffffff) << 5) ^ v
                for i in range(5):
                    if (top >> i) & 1:
                        chk ^= gen[i]
            const ^= chk
            return hrp + "1" + "".join(
                charset[d] for d in data +
                [(const >> 5 * (5 - i)) & 31 for i in range(6)])
        zs = bech("zs", bytes(range(43)), 1)
        u1 = bech("u", bytes(range(40)), 0x2bc830a3)
        def boom(*a, **k):
            raise AssertionError("shielded scan must not hit network")
        with mock.patch.object(app, "http_json", boom):
            for addr in (zs, u1):
                r = app.scan_zcash_address(addr)
                self.assertIn("zec-shielded-uninspectable", ids(r), addr)
        with self.assertRaises(ValueError):  # bad checksum rejected
            app.scan_zcash_address("zs1" + "q" * 75)
    def test_keys_rejected_and_bad_checksum(self):
        for bad in ("uview1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
                    "zxviewsapling1qqqqqqqqqqqqqqqqqqqqqqqq",
                    "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbX",  # broken checksum
                    "not-an-address"):
            with self.assertRaises(ValueError, msg=bad):
                app.scan_zcash_address(bad)
    def test_api_down_honest(self):
        with mock.patch.object(app, "http_json",
                               side_effect=Exception("HTTP 430 rate limited")):
            r = app.scan_zcash_address(self.T1)
        self.assertIn("zec-api-unavailable", ids(r))

class ZcashSource(unittest.TestCase):
    def test_vuln_detected_via_rust_paste(self):
        r = app.scan_rust(VULN_ZEC); got = ids(r)
        self.assertEqual(r["kind"], "zcash_source")
        for want in ("zec-key-in-code", "zec-key-logged",
                     "unchecked-arithmetic", "unwrap-in-program", "todo-left"):
            self.assertIn(want, got, want)
        self.assertTrue(all(f["fix"] and f["why"] for f in r["findings"]))
    def test_safe_cleaner(self):
        r = app.scan_zcash_source(SAFE_ZEC)
        self.assertGreater(r["score"], app.scan_zcash_source(VULN_ZEC)["score"])
        for bad in ("zec-key-in-code", "zec-key-logged", "unchecked-arithmetic"):
            self.assertNotIn(bad, ids(r), bad)

class XLayer(unittest.TestCase):
    def test_chain_registered(self):
        self.assertEqual(app.CHAINS["xlayer"]["id"], 196)
        self.assertEqual(app.CHAINS["xlayer"]["rpc"], "https://rpc.xlayer.tech")
    def test_bytecode_fallback_and_xko_form(self):
        def fake(url, payload=None, timeout=15, **k):
            if "sourcify" in url:
                raise Exception("not verified")
            assert url == "https://rpc.xlayer.tech", url
            return {"result": "0x6000f4ff"}  # DELEGATECALL + SELFDESTRUCT bytes
        with mock.patch.object(app, "http_json", fake):
            r = app.scan_evm_address("xlayer", "XKO" + "1" * 40)
        self.assertEqual(r["meta"]["address"], "0x" + "1" * 40)
        self.assertEqual(r["meta"]["chain_id"], 196)
        self.assertIn("unverified-source", ids(r))

class Ink(unittest.TestCase):
    def test_chain_registered_bsc_removed(self):
        self.assertEqual(app.CHAINS["ink"]["id"], 57073)
        self.assertEqual(app.CHAINS["ink"]["rpc"],
                         "https://rpc-gel.inkonchain.com")
        self.assertNotIn("bsc", app.CHAINS)
        with self.assertRaises(ValueError):
            app.scan_evm_address("bsc", "0x" + "1" * 40)
    def test_bytecode_fallback(self):
        def fake(url, payload=None, timeout=15, **k):
            if "sourcify" in url:
                raise Exception("not verified")
            assert url == "https://rpc-gel.inkonchain.com", url
            return {"result": "0x6000f4ff"}
        with mock.patch.object(app, "http_json", fake):
            r = app.scan_evm_address("ink", "0x" + "2" * 40)
        self.assertEqual(r["meta"]["chain_id"], 57073)
        self.assertEqual(r["meta"]["explorer"],
                         "https://explorer.inkonchain.com")
        self.assertIn("unverified-source", ids(r))

if __name__ == "__main__":
    unittest.main()
