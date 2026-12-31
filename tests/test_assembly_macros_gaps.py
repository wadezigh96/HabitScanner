"""Assembly/Yul analysis, macro expansion, and screenshot-gap fixes.

Positive + negative pairs throughout: a suppression that cannot be
faked by its twin is the point (strong-validation rule).
"""
import unittest
from unittest import mock

import app


def _ids(r):
    return {f["id"]: f["severity"] for f in r["findings"]}


def _cr(r):
    return r["meta"].get("cockroach", {}).get("summary", {})


class Assembly(unittest.TestCase):
    def test_param_delegatecall_calldata_critical(self):
        r = app.scan_solidity("""
contract C { function f(address t, bytes calldata d) external {
  assembly { let ok := delegatecall(gas(), t, d.offset, d.length, 0, 0) } } }""")
        self.assertEqual(_ids(r).get("deep-unguarded-delegatecall"),
                         "critical")
        self.assertEqual(_cr(r)["confirmed"], 1)

    def test_fallback_proxy_medium_not_critical(self):
        r = app.scan_solidity("""
contract C { address impl; fallback() external payable {
  assembly { calldatacopy(0, 0, calldatasize())
    let ok := delegatecall(gas(), sload(impl.slot), 0, calldatasize(), 0, 0)
    returndatacopy(0, 0, returndatasize()) } } }""")
        self.assertNotIn("critical", _ids(r).values())
        self.assertIn("deep-proxy-delegatecall", _ids(r))

    def test_call_drain_selfbalance_critical(self):
        r = app.scan_solidity("""
contract C { function f(address to) external {
  assembly { let ok := call(gas(), to, selfbalance(), 0, 0, 0, 0)
             if iszero(ok) { revert(0, 0) } } } }""")
        self.assertEqual(_ids(r).get("deep-asm-call-drain"), "critical")
        self.assertEqual(_cr(r)["confirmed"], 1)

    def test_caller_guard_blocks_drain(self):
        r = app.scan_solidity("""
contract C { address owner; function f(address to) external {
  assembly { if iszero(eq(caller(), sload(owner.slot))) { revert(0,0) }
    let ok := call(gas(), to, selfbalance(), 0, 0, 0, 0)
    if iszero(ok) { revert(0, 0) } } } }""")
        self.assertNotIn("critical", _ids(r).values())
        self.assertEqual(_cr(r)["blocked"], 1)
        self.assertEqual(_cr(r)["confirmed"], 0)

    def test_param_guard_is_not_a_guard(self):
        r = app.scan_solidity("""
contract C { mapping(address=>uint) bal;
  function mint(uint a, address who) external {
    assembly { if iszero(eq(caller(), who)) { revert(0,0) } }
    bal[msg.sender] += a; } }""")
        self.assertIn("critical", _ids(r).values())

    def test_sstore_owner_slot_critical(self):
        r = app.scan_solidity("""
contract C { address owner; function f(address who) external {
  assembly { sstore(owner.slot, who) } } }""")
        self.assertEqual(_ids(r).get("deep-asm-sstore"), "critical")

    def test_sstore_eip1967_critical(self):
        r = app.scan_solidity("""
contract C { function f(address impl) external {
  assembly { sstore(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, impl) } } }""")
        self.assertEqual(_ids(r).get("deep-asm-upgrade-slot"),
                         "critical")

    def test_selfdestruct_unguarded_critical(self):
        r = app.scan_solidity("""
contract C { function f(address to) external {
  assembly { selfdestruct(to) } } }""")
        self.assertEqual(_ids(r).get("deep-asm-selfdestruct"),
                         "critical")

    def test_staticcall_param_target_low(self):
        r = app.scan_solidity("""
contract C { function f(address t) external view returns (uint r) {
  assembly { let ok := staticcall(gas(), t, 0, 0, 0, 32) r := mload(0) } } }""")
        self.assertEqual(_ids(r).get("deep-asm-staticcall"), "low")
        self.assertNotIn("critical", _ids(r).values())

    def test_benign_math_assembly_not_accused(self):
        r = app.scan_solidity("""
contract C { function f(uint a, uint b) external pure returns (uint r) {
  assembly { r := add(mul(a, b), 1) } } }""")
        self.assertFalse([i for i in _ids(r) if "asm" in i
                          or "assembly" in i])

    def test_fake_transfer_log_high(self):
        r = app.scan_solidity("""
contract C { function f(address to, uint a) external {
  assembly { log3(0, 0, 0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef, caller(), to) } } }""")
        self.assertEqual(_ids(r).get("deep-asm-fake-transfer-log"),
                         "high")

    def test_origin_guard_does_not_block(self):
        r = app.scan_solidity("""
contract C { address owner; function f(address to) external {
  assembly { if iszero(eq(origin(), sload(owner.slot))) { revert(0,0) }
    let ok := call(gas(), to, selfbalance(), 0, 0, 0, 0) } } }""")
        self.assertEqual(_ids(r).get("deep-asm-call-drain"), "critical")
        self.assertEqual(_ids(r).get("deep-asm-origin-guard"), "high")

    def test_arbitrary_call_critical(self):
        r = app.scan_solidity("""
contract C { function f(address t, bytes calldata d) external {
  assembly { let ok := call(gas(), t, 0, d.offset, d.length, 0, 0) } } }""")
        self.assertEqual(_ids(r).get("deep-asm-arbitrary-call"),
                         "critical")

    def test_create2_param_code_medium_or_high(self):
        r = app.scan_solidity("""
contract C { function f(bytes memory code, bytes32 salt) external payable {
  assembly { let a := create2(callvalue(), add(code, 32), mload(code), salt) } } }""")
        self.assertIn(_ids(r).get("deep-asm-create"),
                      ("medium", "high"))


class RustMacros(unittest.TestCase):
    def test_macro_hidden_mint_critical(self):
        r = app.scan_rust("""
macro_rules! do_it { ($ctx:expr, $a:expr) => { token::mint_to($ctx.accounts.mint_ctx(), $a)?; } }
#[program] pub mod p { use super::*;
  pub fn claim(ctx: Context<M>, a: u64) -> Result<()> { do_it!(ctx, a); Ok(()) } }
#[derive(Accounts)] pub struct M<'info> { pub authority: Signer<'info> }""")
        self.assertEqual(_ids(r).get("deep-rust-unguarded-mint"),
                         "critical")
        self.assertEqual(_cr(r)["confirmed"], 1)

    def test_macro_guard_blocks(self):
        r = app.scan_rust("""
macro_rules! only_auth { ($ctx:expr) => { require_keys_eq!($ctx.accounts.authority.key(), $ctx.accounts.state.authority); } }
#[program] pub mod p { use super::*;
  pub fn mint(ctx: Context<M>, a: u64) -> Result<()> { only_auth!(ctx); token::mint_to(ctx.accounts.mint_ctx(), a)?; Ok(()) } }
#[derive(Accounts)] pub struct M<'info> { #[account(mut)] pub state: Account<'info, State>, pub authority: Signer<'info> }""")
        self.assertNotIn("critical", _ids(r).values())
        self.assertEqual(_cr(r)["blocked"], 1)

    def test_empty_guard_macro_does_not_block(self):
        r = app.scan_rust("""
macro_rules! only_admin { () => {} }
#[program] pub mod p { use super::*;
  pub fn mint(ctx: Context<M>, a: u64) -> Result<()> { only_admin!(); token::mint_to(ctx.accounts.mint_ctx(), a)?; Ok(()) } }
#[derive(Accounts)] pub struct M<'info> { pub authority: Signer<'info> }""")
        self.assertEqual(_ids(r).get("deep-rust-unguarded-mint"),
                         "critical")

    def test_undefined_guard_macro_not_trusted(self):
        r = app.scan_rust("""
#[program] pub mod p { use super::*;
  pub fn mint(ctx: Context<M>, a: u64) -> Result<()> { only_admin!(); token::mint_to(ctx.accounts.mint_ctx(), a)?; Ok(()) } }
#[derive(Accounts)] pub struct M<'info> { pub authority: Signer<'info> }""")
        self.assertEqual(_ids(r).get("deep-rust-unguarded-mint"),
                         "critical")

    def test_uninvoked_macro_not_accused(self):
        r = app.scan_rust("""
macro_rules! gen { () => { pub fn mint(ctx: Context<M>, a: u64) -> Result<()> { token::mint_to(ctx.accounts.mint_ctx(), a)?; Ok(()) } } }
#[derive(Accounts)] pub struct M<'info> { pub authority: Signer<'info> }""")
        self.assertNotIn("critical", _ids(r).values())

    def test_item_generating_macro_expanded(self):
        r = app.scan_rust("""
macro_rules! gen { ($n:ident) => { pub fn $n(ctx: Context<M>, a: u64) -> Result<()> { token::mint_to(ctx.accounts.mint_ctx(), a)?; Ok(()) } } }
#[program] pub mod p { use super::*; gen!(claim); }
#[derive(Accounts)] pub struct M<'info> { pub authority: Signer<'info> }""")
        self.assertEqual(_ids(r).get("deep-rust-unguarded-mint"),
                         "critical")

    def test_constraint_reversed_order_binds(self):
        r = app.scan_rust("""
#[program] pub mod p { use super::*;
  pub fn mint(ctx: Context<M>, a: u64) -> Result<()> { token::mint_to(ctx.accounts.mint_ctx(), a)?; Ok(()) } }
#[derive(Accounts)] pub struct M<'info> {
  #[account(mut, constraint = state.authority == payer.key())] pub state: Account<'info, State>,
  pub payer: Signer<'info> }""")
        self.assertNotIn("critical", _ids(r).values())

    def test_constraint_self_equality_does_not_bind(self):
        r = app.scan_rust("""
#[program] pub mod p { use super::*;
  pub fn mint(ctx: Context<M>, a: u64) -> Result<()> { token::mint_to(ctx.accounts.mint_ctx(), a)?; Ok(()) } }
#[derive(Accounts)] pub struct M<'info> {
  #[account(mut, constraint = authority.key() == authority.key())] pub state: Account<'info, State>,
  pub authority: Signer<'info> }""")
        self.assertEqual(_ids(r).get("deep-rust-unguarded-mint"),
                         "critical")

    def test_seeds_before_init_parsed(self):
        r = app.scan_rust("""
#[program] pub mod p { use super::*;
  pub fn initialize(ctx: Context<M>) -> Result<()> { ctx.accounts.state.authority = ctx.accounts.authority.key(); Ok(()) } }
#[derive(Accounts)] pub struct M<'info> {
  #[account(seeds = [b"state"], bump, init, payer = authority, space = 40)] pub state: Account<'info, State>,
  #[account(mut)] pub authority: Signer<'info> }""")
        self.assertNotIn("critical", _ids(r).values())

    def test_own_token_authority_not_drain(self):
        r = app.scan_rust("""
#[program] pub mod p { use super::*;
  pub fn withdraw(ctx: Context<W>, a: u64) -> Result<()> { token::transfer(ctx.accounts.transfer_ctx(), a)?; Ok(()) } }
#[derive(Accounts)] pub struct W<'info> {
  #[account(mut, token::authority = authority)] pub from: Account<'info, TokenAccount>,
  pub authority: Signer<'info> }""")
        self.assertNotIn("critical", _ids(r).values())
        self.assertEqual(_cr(r)["confirmed"], 0)

    def test_close_to_named_signer_not_bound(self):
        r = app.scan_rust("""
#[program] pub mod p { use super::*;
  pub fn close_it(ctx: Context<W>) -> Result<()> { Ok(()) } }
#[derive(Accounts)] pub struct W<'info> {
  #[account(mut, close = authority)] pub state: Account<'info, State>,
  #[account(mut)] pub authority: Signer<'info> }""")
        self.assertEqual(_ids(r).get("deep-rust-close-recipient"),
                         "high")


class MoveMacros(unittest.TestCase):
    def test_macro_hidden_mint_critical(self):
        r = app.scan_move("""
module 0x1::m {
    macro fun do_it($a: u64) { coin::mint($a); }
    public entry fun process(a: u64) { do_it!(a); } }""")
        self.assertEqual(_ids(r).get("deep-move-unguarded-mint"),
                         "critical")

    def test_macro_guard_blocks(self):
        r = app.scan_move("""
module 0x1::m {
    macro fun only_admin($p: &Pool, $ctx: &TxContext) { assert!(tx_context::sender($ctx) == $p.admin, 1); }
    public entry fun mint(p: &mut Pool, a: u64, ctx: &mut TxContext) {
        only_admin!(p, ctx);
        transfer::public_transfer(coin::mint(&mut p.cap, a, ctx), tx_context::sender(ctx)); } }""")
        self.assertNotIn("critical", _ids(r).values())

    def test_undefined_guard_macro_not_trusted(self):
        r = app.scan_move("""
module 0x1::m {
    public entry fun mint(p: &mut Pool, a: u64, ctx: &mut TxContext) {
        assert_admin!(ctx);
        transfer::public_transfer(coin::mint(&mut p.cap, a, ctx), tx_context::sender(ctx)); } }""")
        self.assertIn("critical", _ids(r).values())


class TactPolarity(unittest.TestCase):
    def test_native_throw_unless_inverted_not_guard(self):
        r = app.scan_ton_source("""
contract C { owner: Address; totalSupply: Int;
  receive(msg: Mint) { nativeThrowUnless(401, ctx.sender != self.owner); self.totalSupply += msg.amount; } }""")
        self.assertIn("critical", _ids(r).values())

    def test_ownable_only_owner_blocks(self):
        r = app.scan_ton_source("""
contract C with Ownable { totalSupply: Int;
  receive(msg: Mint) { self.onlyOwner(); self.totalSupply += msg.amount; } }""")
        self.assertNotIn("critical", _ids(r).values())

    def test_remaining_balance_drain_flagged(self):
        r = app.scan_ton_source("""
contract C { receive("claim") { send(SendParameters{to: sender(), value: myBalance(), mode: SendRemainingBalance}); } }""")
        self.assertIn("critical", _ids(r).values())


class Gaps(unittest.TestCase):
    def test_sepolia_chain_registered_testnet(self):
        self.assertIn("sepolia", app.CHAINS)
        self.assertTrue(app.CHAINS["sepolia"].get("testnet"))
        self.assertEqual(app.CHAINS["sepolia"]["id"], 11155111)

    def test_ink_rpc_fallback(self):
        self.assertIn("rpc_fallback", app.CHAINS["ink"])

    def test_bytecode_selectors_surface(self):
        # PUSH4 mint(address,uint256) + STOP
        code = "0x6340c10f196000"
        self.assertIn("mint(address,uint256)",
                      app._bytecode_selectors(code))
        self.assertEqual(app._bytecode_selectors("0x6000"), [])

    def test_ton_testnet_address_routes_testnet(self):
        # kQ... testnet friendly form of workchain 0 zero hash
        import base64 as b64
        body = bytes([0x91, 0]) + bytes(32)
        full = body + app._crc16_xmodem(body).to_bytes(2, "big")
        addr = b64.urlsafe_b64encode(full).decode().rstrip("=")
        with mock.patch.object(
                app, "_ton_account",
                return_value={"state": "uninitialized",
                              "balance": "0"}) as acct:
            r = app.scan_ton_address(addr)
        self.assertEqual(acct.call_args[0][1], app.TONCENTER_TESTNET)
        self.assertTrue(r["meta"]["testnet"])
        self.assertIn("testnet", _ids(r))

    def test_sui_upgrade_cap_resolved(self):
        pkg = "0x" + "ab" * 32
        cap_id = "0x" + "cd" * 32
        owner = "0x" + "ef" * 32

        def fake_http(url, payload=None, **kw):
            q = (payload or {}).get("query", "")
            if "previousTransaction" in q:
                return {"data": {"object": {"previousTransaction": {
                    "effects": {"objectChanges": {"nodes": [{
                        "address": cap_id,
                        "outputState": {"asMoveObject": {"contents": {
                            "type": {"repr":
                                     "0x2::package::UpgradeCap"},
                            "json": {"package": pkg,
                                     "policy": 0}}}},
                        "inputState": None}]}}}}}}
            return {"data": {"object": {
                "address": pkg, "version": 1,
                "owner": {"__typename": "Immutable"},
                "asMovePackage": {"modules": {"nodes": [
                    {"name": "m"}]}},
                "asMoveObject": None}}}

        def fake_obj(addr):
            if addr == cap_id:
                return {"address": cap_id,
                        "owner": {"__typename": "AddressOwner",
                                  "address": {"address": owner}},
                        "asMoveObject": {"contents": {
                            "type": {"repr":
                                     "0x2::package::UpgradeCap"},
                            "json": {"package": pkg, "policy": 0}}}}
            return {"address": pkg, "version": 1,
                    "owner": {"__typename": "Immutable"},
                    "asMovePackage": {"modules": {"nodes": [
                        {"name": "m"}]}},
                    "asMoveObject": None}

        with mock.patch.object(app, "http_json", fake_http), \
                mock.patch.object(app, "sui_object", fake_obj):
            r = app.scan_sui_address(pkg)
        self.assertEqual(_ids(r).get("sui-upgrade-cap"), "high")
        self.assertEqual(r["meta"]["upgrade_cap_owner"], owner)
        self.assertNotIn("sui-upgrade-cap-unknown", _ids(r))


if __name__ == "__main__":
    unittest.main()
