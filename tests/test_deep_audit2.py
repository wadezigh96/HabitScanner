import os, sys, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, deep_audit


def ids(r):
    return {f["id"] for f in r["findings"]}


ANCHOR_HEAD = "use anchor_lang::prelude::*;\ndeclare_id!(\"11111111111111111111111111111111\");\n"

RUST_VULN = ANCHOR_HEAD + """
#[program] pub mod t { use super::*;
  pub fn mint_tokens(ctx: Context<MintCtx>, amount: u64) -> Result<()> {
    token::mint_to(ctx.accounts.mint_ctx(), amount)?; Ok(()) }
  pub fn withdraw(ctx: Context<WithdrawCtx>, amount: u64) -> Result<()> {
    token::transfer(ctx.accounts.transfer_ctx(), amount)?; Ok(()) }
  pub fn set_fee(ctx: Context<SetFee>, fee: u64) -> Result<()> {
    ctx.accounts.state.fee = fee; Ok(()) }
  pub fn set_fee_safe(ctx: Context<SetFeeSafe>, fee: u64) -> Result<()> {
    ctx.accounts.state.fee = fee; Ok(()) }
  pub fn initialize(ctx: Context<SetFee>, authority: Pubkey) -> Result<()> {
    ctx.accounts.state.authority = authority; Ok(()) }
}
#[derive(Accounts)] pub struct MintCtx<'info> {
  #[account(mut)] pub mint: Account<'info, Mint>,
  pub payer: Signer<'info> }
#[derive(Accounts)] pub struct WithdrawCtx<'info> {
  #[account(mut)] pub vault: Account<'info, TokenAccount>,
  pub payer: Signer<'info> }
#[derive(Accounts)] pub struct SetFee<'info> {
  #[account(mut)] pub state: Account<'info, State> }
#[derive(Accounts)] pub struct SetFeeSafe<'info> {
  #[account(mut, has_one = authority)] pub state: Account<'info, State>,
  pub authority: Signer<'info> }
#[account] pub struct State { pub authority: Pubkey, pub fee: u64 }
"""

RUST_SAFE = ANCHOR_HEAD + """
#[program] pub mod t { use super::*;
  pub fn mint_tokens(ctx: Context<AdminCtx>, amount: u64) -> Result<()> {
    token::mint_to(ctx.accounts.mint_ctx(), amount)?; Ok(()) }
  pub fn initialize(ctx: Context<InitCtx>) -> Result<()> {
    ctx.accounts.state.authority = ctx.accounts.authority.key(); Ok(()) }
  pub fn set_fee(ctx: Context<AdminCtx>, fee: u64) -> Result<()> {
    ctx.accounts.state.fee = fee; Ok(()) }
}
#[derive(Accounts)] pub struct AdminCtx<'info> {
  #[account(mut, has_one = authority)] pub state: Account<'info, State>,
  #[account(mut)] pub mint: Account<'info, Mint>,
  pub authority: Signer<'info> }
#[derive(Accounts)] pub struct InitCtx<'info> {
  #[account(init, payer = authority, space = 8 + 40)]
  pub state: Account<'info, State>,
  #[account(mut)] pub authority: Signer<'info>,
  pub system_program: Program<'info, System> }
#[account] pub struct State { pub authority: Pubkey, pub fee: u64 }
"""

MOVE_VULN = """
module demo::token {
  struct AdminCap has key { id: UID }
  struct Pool has key { id: UID, fee: u64, balance: Balance<T> }
  public entry fun mint(amount: u64, ctx: &mut TxContext) {
    let c = coin::mint(&mut cap, amount, ctx);
    transfer::public_transfer(c, sender); }
  public entry fun withdraw(pool: &mut Pool, amount: u64,
                            ctx: &mut TxContext) {
    let c = coin::extract(&mut pool.balance, amount, ctx);
    transfer::public_transfer(c, sender); }
  public entry fun set_fee(pool: &mut Pool, fee: u64) { pool.fee = fee; }
  public entry fun set_fee_safe(_: &AdminCap, pool: &mut Pool, fee: u64) {
    pool.fee = fee; }
  public entry fun init(ctx: &mut TxContext) { }
}
"""

MOVE_SAFE = """
module demo::token {
  struct AdminCap has key { id: UID }
  struct Pool has key { id: UID, fee: u64, balance: Balance<T> }
  public entry fun mint(cap: &mut TreasuryCap<T>, amount: u64,
                        ctx: &mut TxContext) {
    let c = coin::mint(cap, amount, ctx);
    transfer::public_transfer(c, sender); }
  public entry fun withdraw(_: &AdminCap, pool: &mut Pool, amount: u64,
                            ctx: &mut TxContext) {
    let c = coin::extract(&mut pool.balance, amount, ctx);
    transfer::public_transfer(c, sender); }
  public entry fun set_fee(_: &AdminCap, pool: &mut Pool, fee: u64) {
    pool.fee = fee; }
  fun init(ctx: &mut TxContext) { }
}
"""

TACT_VULN = """
contract Jetton {
  owner: Address; totalSupply: Int; fee: Int;
  receive(msg: Mint) { self.totalSupply += msg.amount;
    send(SendParameters{to: msg.to, value: 0}); }
  receive(msg: SetFee) { self.fee = msg.fee; }
  receive(msg: SetFeeSafe) { require(ctx.sender == self.owner, "no");
    self.fee = msg.fee; }
  receive(msg: Upgrade) { nativeSetCode(msg.code); }
}
"""

TACT_SAFE = """
contract Jetton {
  owner: Address; totalSupply: Int;
  receive(msg: Mint) { require(ctx.sender == self.owner, "no");
    self.totalSupply += msg.amount; }
  receive(msg: Upgrade) { require(ctx.sender == self.owner, "no");
    nativeSetCode(msg.code); }
}
"""

FUNC_VULN = """
() recv_internal(int my_balance, int msg_value, cell in_msg_full,
                 slice in_msg_body) impure {
  slice sender_address = parse_sender(in_msg_full);
  int op = in_msg_body~load_uint(32);
  if (op == op::mint) { send_raw_message(msg, 0); return (); }
  if (op == op::change_admin) {
    throw_unless(401, equal_slices(sender_address, admin_address));
    set_data(new_data); return (); }
  if (op == op::upgrade) { set_code(new_code); return (); }
}
"""


class RustDeep(unittest.TestCase):
    def test_vuln_anchor(self):
        r = app.scan_rust(RUST_VULN)
        got = ids(r)
        self.assertIn("deep-rust-unguarded-mint", got)
        self.assertIn("deep-rust-paired-unguarded", got)
        self.assertIn("deep-rust-reinitialize", got)
        self.assertEqual(r["meta"]["deep_audit"]["language"], "rust")
        for f in r["findings"]:
            self.assertNotIn("_end", f)

    def test_safe_anchor_has_one_and_init(self):
        got = ids(app.scan_rust(RUST_SAFE))
        self.assertNotIn("deep-rust-unguarded-mint", got)
        self.assertNotIn("deep-rust-reinitialize", got)
        self.assertNotIn("deep-rust-unguarded-sensitive-write", got)

    def test_helper_guard_multilevel(self):
        src = ANCHOR_HEAD + """
        #[program] pub mod t { use super::*;
          pub fn mint_tokens(ctx: Context<MintCtx>, amount: u64)
              -> Result<()> {
            check_admin(&ctx)?; do_mint(&ctx, amount) }
        }
        fn check_admin(ctx: &Context<MintCtx>) -> Result<()> {
          require_keys_eq!(ctx.accounts.payer.key(),
                           ctx.accounts.state.authority); Ok(()) }
        fn do_mint(ctx: &Context<MintCtx>, amount: u64) -> Result<()> {
          token::mint_to(ctx.accounts.mint_ctx(), amount)?; Ok(()) }
        #[derive(Accounts)] pub struct MintCtx<'info> {
          #[account(mut)] pub state: Account<'info, State>,
          pub payer: Signer<'info> }
        """
        self.assertNotIn("deep-rust-unguarded-mint",
                         ids(app.scan_rust(src)))

    def test_soroban_and_cosmwasm_guards(self):
        soroban = ("use soroban_sdk::{contract, contractimpl, Address, Env};\n"
                   "#[contract] pub struct C;\n#[contractimpl] impl C {\n"
                   " pub fn mint(env: Env, to: Address, amount: i128) { }\n"
                   " pub fn set_admin(env: Env, admin: Address) {\n"
                   "   admin.require_auth(); } }\n")
        got = ids(app.scan_rust(soroban))
        self.assertIn("deep-rust-unguarded-mint", got)
        cw = ("use cosmwasm_std::{DepsMut, MessageInfo};\n"
              "pub fn execute_mint(deps: DepsMut, info: MessageInfo) { }\n"
              "pub fn execute_update_config(deps: DepsMut, "
              "info: MessageInfo) {\n"
              "  if info.sender != cfg.admin { return; } }\n")
        got = ids(app.scan_rust(cw))
        self.assertIn("deep-rust-unguarded-mint", got)


class MoveDeep(unittest.TestCase):
    def test_vuln_move(self):
        r = app.scan_move(MOVE_VULN)
        got = ids(r)
        self.assertIn("deep-move-unguarded-mint", got)
        self.assertIn("deep-move-unguarded-withdraw", got)
        self.assertIn("deep-move-paired-unguarded", got)
        self.assertIn("deep-move-public-init", got)
        # regex twin deduped away, counted once
        self.assertNotIn("move-unguarded-mint", got)
        self.assertEqual(r["meta"]["deep_audit"]["language"], "sui-move")

    def test_safe_move_capability(self):
        got = ids(app.scan_move(MOVE_SAFE))
        for bad in ("deep-move-unguarded-mint",
                    "deep-move-unguarded-withdraw",
                    "deep-move-unguarded-sensitive-write",
                    "deep-move-paired-unguarded", "deep-move-public-init"):
            self.assertNotIn(bad, got, bad)

    def test_aptos_signer_checked(self):
        src = ("module 0xabc::token {\n"
               "  public entry fun mint(admin: &signer, amount: u64) {\n"
               "    assert!(signer::address_of(admin) == @0xabc, 1); }\n"
               "  public entry fun mint_any(amount: u64) { }\n}\n")
        r = app.scan_move(src)
        deep = [f for f in r["findings"]
                if f["id"] == "deep-move-unguarded-mint"]
        self.assertEqual(len(deep), 1)  # only mint_any
        self.assertEqual(r["meta"]["deep_audit"]["language"], "aptos-move")


class TonDeep(unittest.TestCase):
    def test_vuln_tact(self):
        r = app.scan_ton_source(TACT_VULN)
        got = ids(r)
        self.assertIn("deep-ton-unguarded-handler", got)
        self.assertIn("deep-ton-paired-unguarded", got)
        self.assertIn("deep-ton-unguarded-upgrade", got)
        self.assertEqual(r["meta"]["deep_audit"]["language"], "ton-tact")

    def test_safe_tact(self):
        got = ids(app.scan_ton_source(TACT_SAFE))
        self.assertNotIn("deep-ton-unguarded-handler", got)
        self.assertNotIn("deep-ton-unguarded-upgrade", got)

    def test_func_per_op_branches(self):
        r = app.scan_ton_source(FUNC_VULN)
        got = ids(r)
        self.assertIn("deep-ton-unguarded-handler", got)
        self.assertIn("deep-ton-unguarded-upgrade", got)
        self.assertEqual(r["meta"]["deep_audit"]["language"], "ton-func")
        matrix = {x["function"]: x["guarded"]
                  for x in r["meta"]["deep_audit"]["access_matrix"]}
        self.assertFalse(matrix["recv_internal:mint"])
        self.assertFalse(matrix["recv_internal:upgrade"])


class SolidityStage2(unittest.TestCase):
    def test_multilevel_call_graph(self):
        src = ("pragma solidity 0.8.24;\ncontract T {\n"
               " address public owner; uint256 public totalSupply;\n"
               " modifier onlyOwner() { require(msg.sender == owner); _; }\n"
               " function _level2(uint256 a) internal { _mint(msg.sender, a); }\n"
               " function _level1(uint256 a) internal { _level2(a); }\n"
               " function mintGuarded(uint256 a) external onlyOwner {\n"
               "   _level1(a); }\n"
               " function mintOpen(uint256 a) external { _level1(a); }\n"
               " function sweep(address to) external onlyOwner {\n"
               "   (bool ok,) = to.call{value: 1}(\"\"); require(ok); }\n"
               "}\n")
        r = app.scan_solidity(src)
        deep_mint = [f for f in r["findings"]
                     if f["id"] == "deep-unguarded-mint"]
        self.assertEqual(len(deep_mint), 1)
        self.assertIn("mintOpen", deep_mint[0]["title"])
        da = r["meta"]["deep_audit"]
        self.assertGreaterEqual(da["call_graph_edges"], 3)
        matrix = {x["function"]: x for x in da["access_matrix"]}
        self.assertTrue(matrix["mintGuarded"]["guarded"])
        self.assertFalse(matrix["mintOpen"]["guarded"])
        fund = {x["function"]: x for x in da["fund_flow"]}
        self.assertTrue(fund["sweep"]["guarded"])

    def test_helper_guard_closes_caller(self):
        src = ("pragma solidity 0.8.24;\ncontract T {\n"
               " address public owner; uint256 public fee;\n"
               " function _check() internal view {\n"
               "   require(msg.sender == owner); }\n"
               " function _set(uint256 f) internal { _check(); fee = f; }\n"
               " function setFee(uint256 f) external { _set(f); }\n}\n")
        self.assertNotIn("deep-unguarded-sensitive-write",
                         ids(app.scan_solidity(src)))


class Performance(unittest.TestCase):
    def test_large_sources_linear(self):
        rust = "pub fn f(ctx: Context<X>) -> Result<()> { Ok(()) }\n" * 4000
        move = ("public entry fun f(amount: u64) { }\n" * 4000)
        tact = "contract C {\n" + \
            "receive(msg: Ping) { self.counter += 1; }\n" * 2000 + "}\n"
        for fn, src in ((deep_audit.deep_audit_rust, rust),
                        (deep_audit.deep_audit_move, move),
                        (deep_audit.deep_audit_ton, tact)):
            t0 = time.process_time()  # CPU time: wall clock flakes under CI load
            _f, meta = fn(src)
            self.assertLess(time.process_time() - t0, 10, fn.__name__)
            self.assertGreater(meta["functions_analyzed"], 1000)


if __name__ == "__main__":
    unittest.main()
