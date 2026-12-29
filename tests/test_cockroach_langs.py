"""Cockroach non-Solidity: Rust / Move / TON local simulation corpus.

Per dialect: vulnerable source must come back "confirmed", safe
source "blocked" (probed even without a finding), parameter-shadow
guards confirmed as bypasses, own-balance withdraw never confirmed,
and anything unlocatable/ambiguous "inconclusive" — never invented.
Local simulation only: no network, no chain, no transaction.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cockroach_agent as cr  # noqa: E402
import deep_audit  # noqa: E402


def probe(src, lang, findings=None):
    return cr.probe_source(src, findings or [], language=lang)


def hits(out, family=None, target=None, verdict=None):
    return [r for r in out["results"]
            if (family is None or r["family"] == family)
            and (target is None or r["target_function"] == target)
            and (verdict is None or r["verdict"] == verdict)]


class LangCase(unittest.TestCase):
    def assertConfirmed(self, out, family, target=None):
        got = hits(out, family, target, "confirmed")
        self.assertTrue(got, f"no confirmed {family}/{target}: "
                        f"{[(r['family'], r['target_function'], r['verdict']) for r in out['results']]}")
        self.assertTrue(got[0]["plan"] and got[0]["steps"])
        self.assertEqual(got[0]["mode"], "local-simulation")
        return got[0]

    def assertBlocked(self, out, family, target=None):
        got = hits(out, family, target, "blocked")
        self.assertTrue(got, f"no blocked {family}/{target}: "
                        f"{[(r['family'], r['target_function'], r['verdict']) for r in out['results']]}")
        return got[0]

    def assertNoConfirmed(self, out):
        self.assertEqual(hits(out, verdict="confirmed"), [],
                         f"{out['results']}")


ANCHOR_HEAD = ("use anchor_lang::prelude::*;\n"
               "declare_id!(\"11111111111111111111111111111111\");\n")


class Anchor(LangCase):
    VULN = ANCHOR_HEAD + """
#[program] pub mod t { use super::*;
  pub fn mint_tokens(ctx: Context<MintCtx>, amount: u64) -> Result<()> {
    token::mint_to(ctx.accounts.mint_ctx(), amount)?; Ok(()) }
  pub fn sweep(ctx: Context<WithdrawCtx>, amount: u64) -> Result<()> {
    token::transfer(ctx.accounts.transfer_ctx(), amount)?; Ok(()) }
  pub fn initialize(ctx: Context<SetFee>, authority: Pubkey)
      -> Result<()> {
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
#[account] pub struct State { pub authority: Pubkey, pub fee: u64 }
"""
    SAFE = ANCHOR_HEAD + """
#[program] pub mod t { use super::*;
  pub fn mint_tokens(ctx: Context<AdminCtx>, amount: u64)
      -> Result<()> {
    token::mint_to(ctx.accounts.mint_ctx(), amount)?; Ok(()) }
  pub fn withdraw(ctx: Context<AdminCtx>, amount: u64) -> Result<()> {
    token::transfer(ctx.accounts.transfer_ctx(), amount)?; Ok(()) }
  pub fn initialize(ctx: Context<InitCtx>) -> Result<()> {
    ctx.accounts.state.authority = ctx.accounts.authority.key();
    Ok(()) }
}
#[derive(Accounts)] pub struct AdminCtx<'info> {
  #[account(mut, has_one = authority)]
  pub state: Account<'info, State>,
  #[account(mut)] pub mint: Account<'info, Mint>,
  pub authority: Signer<'info> }
#[derive(Accounts)] pub struct InitCtx<'info> {
  #[account(init, payer = authority, space = 8 + 40)]
  pub state: Account<'info, State>,
  #[account(mut)] pub authority: Signer<'info>,
  pub system_program: Program<'info, System> }
#[account] pub struct State { pub authority: Pubkey, pub fee: u64 }
"""

    def test_vuln_unbound_signer_confirmed(self):
        out = probe(self.VULN, "rust")
        r = self.assertConfirmed(out, "mint", "mint_tokens")
        self.assertIn("Signer", r["evidence"])
        self.assertConfirmed(out, "withdraw", "sweep")
        self.assertConfirmed(out, "initialize", "initialize")
        self.assertEqual(r["dialect"], "anchor")

    def test_safe_has_one_and_init_blocked_without_findings(self):
        out = probe(self.SAFE, "rust")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "mint", "mint_tokens")
        self.assertBlocked(out, "withdraw", "withdraw")
        self.assertBlocked(out, "initialize", "initialize")

    def test_constraint_signer_vs_signer_is_shadow(self):
        src = ANCHOR_HEAD + """
#[program] pub mod t { use super::*;
  pub fn mint_tokens(ctx: Context<MintCtx>, amount: u64)
      -> Result<()> {
    token::mint_to(ctx.accounts.mint_ctx(), amount)?; Ok(()) }
}
#[derive(Accounts)] pub struct MintCtx<'info> {
  #[account(mut, constraint = payer.key() == authority.key())]
  pub mint: Account<'info, Mint>,
  pub payer: Signer<'info>,
  pub authority: Signer<'info> }
"""
        out = probe(src, "rust")
        r = self.assertConfirmed(out, "mint", "mint_tokens")
        self.assertIn("constraint", r["evidence"])

    def test_constraint_against_state_blocked(self):
        src = ANCHOR_HEAD + """
#[program] pub mod t { use super::*;
  pub fn mint_tokens(ctx: Context<MintCtx>, amount: u64)
      -> Result<()> {
    token::mint_to(ctx.accounts.mint_ctx(), amount)?; Ok(()) }
}
#[derive(Accounts)] pub struct MintCtx<'info> {
  #[account(mut, constraint = authority.key() == state.authority)]
  pub state: Account<'info, State>,
  #[account(mut)] pub mint: Account<'info, Mint>,
  pub authority: Signer<'info> }
#[account] pub struct State { pub authority: Pubkey }
"""
        out = probe(src, "rust")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "mint", "mint_tokens")

    def test_deep_findings_drive_verdicts(self):
        findings, _ = deep_audit.deep_audit_rust(self.VULN)
        out = probe(self.VULN, "rust", findings)
        self.assertConfirmed(out, "mint", "mint_tokens")
        self.assertTrue(any(r["finding_id"] for r in out["results"]))


class Near(LangCase):
    HEAD = "use near_sdk::{near_bindgen, env, AccountId, Promise};\n"

    def test_predecessor_param_shadow_confirmed(self):
        src = self.HEAD + """
#[near_bindgen] impl Contract {
  pub fn mint(&mut self, owner: AccountId, amount: u128) {
    assert_eq!(env::predecessor_account_id(), owner);
    self.total_supply += amount; }
  pub fn drain(&mut self, to: AccountId) -> Promise {
    Promise::new(to).transfer(env::account_balance()) }
  pub fn initialize(&mut self, owner: AccountId) {
    self.owner_id = owner; }
}
"""
        out = probe(src, "near_source")
        self.assertConfirmed(out, "mint", "mint")
        self.assertConfirmed(out, "withdraw", "drain")
        self.assertConfirmed(out, "initialize", "initialize")

    def test_predecessor_stored_owner_and_init_blocked(self):
        src = self.HEAD + """
#[near_bindgen] impl Contract {
  #[init] pub fn new(owner_id: AccountId) -> Self {
    Self { owner_id, total_supply: 0 } }
  pub fn mint(&mut self, amount: u128) {
    assert_eq!(env::predecessor_account_id(), self.owner_id);
    self.total_supply += amount; }
  pub fn set_fee(&mut self, fee: u64) {
    assert!(env::predecessor_account_id() == self.owner_id);
    self.fee = fee; }
}
"""
        out = probe(src, "rust")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "initialize", "new")
        self.assertBlocked(out, "mint", "mint")
        self.assertBlocked(out, "auth", "set_fee")

    def test_own_balance_withdraw_not_confirmed(self):
        src = self.HEAD + """
#[near_bindgen] impl Contract {
  pub fn withdraw(&mut self) -> Promise {
    let amount = self.balances
        .get(&env::predecessor_account_id()).unwrap_or(0);
    Promise::new(env::predecessor_account_id()).transfer(amount) }
}
"""
        out = probe(src, "rust")
        self.assertNoConfirmed(out)
        r = self.assertBlocked(out, "withdraw", "withdraw")
        self.assertIn("own-balance", r["evidence"])

    def test_pause_bypass(self):
        src = self.HEAD + """
#[near_bindgen] impl Contract {
  pub fn withdraw(&mut self) -> Promise {
    assert!(!self.paused);
    let amount = self.balances
        .get(&env::predecessor_account_id()).unwrap_or(0);
    Promise::new(env::predecessor_account_id()).transfer(amount) }
  pub fn sweep(&mut self, to: AccountId) -> Promise {
    Promise::new(to).transfer(env::account_balance()) }
}
"""
        out = probe(src, "rust")
        self.assertBlocked(out, "pause", "withdraw")
        self.assertConfirmed(out, "pause", "sweep")


class Soroban(LangCase):
    HEAD = ("use soroban_sdk::{contract, contractimpl, Address, Env};\n"
            "#[contract] pub struct C;\n")

    def test_admin_param_require_auth_is_shadow(self):
        src = self.HEAD + """
#[contractimpl] impl C {
  pub fn mint(env: Env, admin: Address, to: Address, amount: i128) {
    admin.require_auth();
    env.storage().instance().set(&DataKey::Supply, &amount); }
  pub fn initialize(env: Env, admin: Address) {
    env.storage().instance().set(&DataKey::Admin, &admin); }
}
"""
        out = probe(src, "soroban_source")
        r = self.assertConfirmed(out, "mint", "mint")
        self.assertIn("caller-supplied", r["evidence"])
        self.assertConfirmed(out, "initialize", "initialize")

    def test_stored_admin_require_auth_blocked(self):
        src = self.HEAD + """
#[contractimpl] impl C {
  pub fn initialize(env: Env, admin: Address) {
    if env.storage().instance().has(&DataKey::Admin) {
      panic!("already initialized"); }
    env.storage().instance().set(&DataKey::Admin, &admin); }
  pub fn mint(env: Env, to: Address, amount: i128) {
    let admin: Address = env.storage().instance()
        .get(&DataKey::Admin).unwrap();
    admin.require_auth();
    env.storage().instance().set(&DataKey::Supply, &amount); }
  pub fn upgrade(env: Env, hash: BytesN<32>) {
    let admin: Address = env.storage().instance()
        .get(&DataKey::Admin).unwrap();
    admin.require_auth();
    env.deployer().update_current_contract_wasm(hash); }
}
"""
        out = probe(src, "rust")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "initialize", "initialize")
        self.assertBlocked(out, "mint", "mint")
        self.assertBlocked(out, "upgrade", "upgrade")

    def test_own_burn_from_require_auth_blocked(self):
        src = self.HEAD + """
#[contractimpl] impl C {
  pub fn burn(env: Env, from: Address, amount: i128) {
    from.require_auth();
    let balance = read_balance(&env, &from);
    write_balance(&env, &from, balance - amount); }
}
"""
        out = probe(src, "rust")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "burn", "burn")

    def test_app_finding_id_missing_require_auth(self):
        src = self.HEAD + """
#[contractimpl] impl C {
  pub fn set_admin(env: Env, admin: Address) {
    admin.require_auth();
    env.storage().instance().set(&DataKey::Admin, &admin); }
}
"""
        out = probe(src, "rust", [{
            "id": "soroban-missing-require-auth",
            "title": "set_admin() missing require_auth",
            "evidence": "pub fn set_admin(env: Env, admin: Address)",
            "fix": "load stored admin and require_auth on it"}])
        self.assertConfirmed(out, "auth", "set_admin")


class CosmWasm(LangCase):
    HEAD = "use cosmwasm_std::{DepsMut, MessageInfo, Env, Response};\n"

    def test_sender_param_shadow_and_drain_confirmed(self):
        src = self.HEAD + """
pub fn execute_mint(deps: DepsMut, info: MessageInfo,
                    admin: String, amount: Uint128)
    -> Result<Response, ContractError> {
  if info.sender != admin { return Err(ContractError::Unauthorized); }
  TOTAL.save(deps.storage, &amount)?;
  Ok(Response::new()) }
pub fn execute_sweep(deps: DepsMut, info: MessageInfo, to: String)
    -> Result<Response, ContractError> {
  let msg = BankMsg::Send { to_address: to, amount: coins(1, "inj") };
  Ok(Response::new().add_message(msg)) }
"""
        out = probe(src, "cosmwasm_source")
        self.assertConfirmed(out, "mint", "execute_mint")
        self.assertConfirmed(out, "withdraw", "execute_sweep")

    def test_stored_config_admin_blocked(self):
        src = self.HEAD + """
pub fn instantiate(deps: DepsMut, info: MessageInfo,
                   msg: InstantiateMsg)
    -> Result<Response, ContractError> {
  CONFIG.save(deps.storage, &Config { admin: info.sender })?;
  Ok(Response::new()) }
pub fn execute_mint(deps: DepsMut, info: MessageInfo,
                    amount: Uint128)
    -> Result<Response, ContractError> {
  let cfg = CONFIG.load(deps.storage)?;
  if info.sender != cfg.admin {
    return Err(ContractError::Unauthorized); }
  TOTAL.save(deps.storage, &amount)?;
  Ok(Response::new()) }
pub fn migrate(deps: DepsMut, env: Env, msg: MigrateMsg)
    -> Result<Response, ContractError> { Ok(Response::new()) }
"""
        out = probe(src, "rust")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "initialize", "instantiate")
        self.assertBlocked(out, "mint", "execute_mint")
        self.assertBlocked(out, "upgrade", "migrate")

    def test_own_balance_withdraw_blocked(self):
        src = self.HEAD + """
pub fn execute_withdraw(deps: DepsMut, info: MessageInfo)
    -> Result<Response, ContractError> {
  let amount = BALANCES.load(deps.storage, &info.sender)?;
  let msg = BankMsg::Send { to_address: info.sender.to_string(),
                            amount: coins(amount.u128(), "inj") };
  Ok(Response::new().add_message(msg)) }
"""
        out = probe(src, "rust")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "withdraw", "execute_withdraw")


class SuiMove(LangCase):
    VULN = """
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
  public entry fun set_fee(pool: &mut Pool, fee: u64) {
    pool.fee = fee; }
  public entry fun init(ctx: &mut TxContext) { }
}
"""
    SAFE = """
module demo::token {
  struct AdminCap has key { id: UID }
  struct Pool has key { id: UID, fee: u64, balance: Balance<T> }
  public entry fun mint(cap: &mut TreasuryCap<T>, amount: u64,
                        ctx: &mut TxContext) {
    let c = coin::mint(cap, amount, ctx);
    transfer::public_transfer(c, sender); }
  public entry fun withdraw(_: &AdminCap, pool: &mut Pool,
                            amount: u64, ctx: &mut TxContext) {
    let c = coin::extract(&mut pool.balance, amount, ctx);
    transfer::public_transfer(c, sender); }
  public entry fun set_fee(_: &AdminCap, pool: &mut Pool, fee: u64) {
    pool.fee = fee; }
  fun init(ctx: &mut TxContext) { }
}
"""

    def test_vuln_confirmed(self):
        findings, _ = deep_audit.deep_audit_move(self.VULN)
        out = probe(self.VULN, "move", findings)
        self.assertConfirmed(out, "mint", "mint")
        self.assertConfirmed(out, "withdraw", "withdraw")
        self.assertConfirmed(out, "auth", "set_fee")
        self.assertConfirmed(out, "initialize", "init")

    def test_safe_cap_blocked_without_findings(self):
        out = probe(self.SAFE, "sui-move")
        self.assertNoConfirmed(out)
        r = self.assertBlocked(out, "mint", "mint")
        self.assertIn("TreasuryCap", r["evidence"])
        self.assertBlocked(out, "withdraw", "withdraw")
        self.assertBlocked(out, "auth", "set_fee")
        self.assertBlocked(out, "initialize", "init")

    def test_copyable_cap_confirmed(self):
        src = """
module demo::token {
  struct AdminCap has copy, drop { }
  public entry fun mint(_: &AdminCap, amount: u64,
                        ctx: &mut TxContext) {
    let c = coin::mint(&mut cap, amount, ctx);
    transfer::public_transfer(c, sender); }
}
"""
        out = probe(src, "move")
        r = self.assertConfirmed(out, "mint", "mint")
        self.assertIn("copy/drop", r["evidence"])

    def test_public_cap_factory_confirmed(self):
        src = """
module demo::token {
  struct AdminCap has key { id: UID }
  public entry fun setup(ctx: &mut TxContext) {
    transfer::transfer(AdminCap { id: object::new(ctx) },
                       tx_context::sender(ctx)); }
  public entry fun mint(_: &AdminCap, amount: u64,
                        ctx: &mut TxContext) {
    let c = coin::mint(&mut cap, amount, ctx);
    transfer::public_transfer(c, sender); }
}
"""
        out = probe(src, "move")
        self.assertConfirmed(out, "initialize", "setup")
        r = self.assertConfirmed(out, "mint", "mint")
        self.assertIn("factory", r["evidence"])

    def test_shared_cap_confirmed(self):
        src = """
module demo::token {
  struct AdminCap has key { id: UID }
  fun init(ctx: &mut TxContext) {
    transfer::share_object(AdminCap { id: object::new(ctx) }); }
  public entry fun mint(_: &AdminCap, amount: u64,
                        ctx: &mut TxContext) {
    let c = coin::mint(&mut cap, amount, ctx);
    transfer::public_transfer(c, sender); }
}
"""
        out = probe(src, "move")
        r = self.assertConfirmed(out, "mint", "mint")
        self.assertIn("shared", r["evidence"])

    def test_own_coin_withdraw_blocked_and_pause_bypass(self):
        src = """
module demo::token {
  struct Pool has key { id: UID, paused: bool, balance: Balance<T> }
  public entry fun withdraw(coin: &mut Coin<T>, amount: u64,
                            ctx: &mut TxContext) {
    let c = coin::split(coin, amount, ctx);
    transfer::public_transfer(c, sender); }
  public entry fun claim(pool: &mut Pool, amount: u64,
                         ctx: &mut TxContext) {
    assert!(!pool.paused, 1);
    let c = coin::extract(&mut pool.balance, amount, ctx);
    transfer::public_transfer(c, sender); }
  public entry fun sweep(pool: &mut Pool, amount: u64,
                         ctx: &mut TxContext) {
    let c = coin::extract(&mut pool.balance, amount, ctx);
    transfer::public_transfer(c, sender); }
}
"""
        out = probe(src, "move")
        self.assertBlocked(out, "withdraw", "withdraw")
        self.assertBlocked(out, "pause", "claim")
        self.assertConfirmed(out, "pause", "sweep")
        self.assertConfirmed(out, "withdraw", "sweep")


class AptosMove(LangCase):
    def test_signer_unchecked_and_shadow_confirmed(self):
        src = """
module 0xabc::token {
  public entry fun mint(admin: &signer, amount: u64) {
    coin::mint(amount); }
  public entry fun set_admin(admin: &signer, expected: address) {
    assert!(signer::address_of(admin) == expected, 1);
    config.admin = expected; }
}
"""
        out = probe(src, "aptos-move")
        self.assertConfirmed(out, "mint", "mint")
        r = self.assertConfirmed(out, "auth", "set_admin")
        self.assertIn("caller-supplied", r["evidence"])

    def test_signer_checked_and_cap_resource_blocked(self):
        src = """
module 0xabc::token {
  struct AdminCap has key { }
  public entry fun mint(admin: &signer, amount: u64) {
    assert!(signer::address_of(admin) == @0xabc, 1);
    coin::mint(amount); }
  public entry fun set_fee(admin: &signer, fee: u64) {
    assert!(exists<AdminCap>(signer::address_of(admin)), 1);
    config.fee = fee; }
}
"""
        out = probe(src, "move")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "mint", "mint")
        self.assertBlocked(out, "auth", "set_fee")


class Tact(LangCase):
    VULN = """
contract Jetton {
  owner: Address; totalSupply: Int; fee: Int; paused: Bool;
  init(owner: Address) { self.owner = owner; }
  receive(msg: Mint) { self.totalSupply += msg.amount;
    send(SendParameters{to: msg.to, value: 0}); }
  receive(msg: SetFee) { require(ctx.sender == msg.owner, "no");
    self.fee = msg.fee; }
  receive(msg: Withdraw) {
    send(SendParameters{to: msg.to, value: msg.amount}); }
  receive(msg: Upgrade) { nativeSetCode(msg.code); }
}
"""
    SAFE = """
contract Jetton {
  owner: Address; totalSupply: Int; fee: Int;
  init(owner: Address) { self.owner = owner; }
  receive(msg: Mint) { require(ctx.sender == self.owner, "no");
    self.totalSupply += msg.amount; }
  receive(msg: SetFee) { require(sender() == self.owner, "no");
    self.fee = msg.fee; }
  receive(msg: Upgrade) { require(ctx.sender == self.owner, "no");
    nativeSetCode(msg.code); }
}
"""

    def test_vuln_and_msg_owner_shadow_confirmed(self):
        out = probe(self.VULN, "ton")
        self.assertConfirmed(out, "mint", "receive(Mint)")
        r = self.assertConfirmed(out, "auth", "receive(SetFee)")
        self.assertIn("message field", r["evidence"])
        self.assertConfirmed(out, "withdraw", "receive(Withdraw)")
        self.assertConfirmed(out, "upgrade", "receive(Upgrade)")
        self.assertBlocked(out, "initialize", "init")

    def test_safe_sender_owner_blocked(self):
        findings, _ = deep_audit.deep_audit_ton(self.SAFE)
        out = probe(self.SAFE, "ton_source", findings)
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "mint", "receive(Mint)")
        self.assertBlocked(out, "auth", "receive(SetFee)")
        self.assertBlocked(out, "upgrade", "receive(Upgrade)")
        self.assertBlocked(out, "initialize", "init")

    def test_own_balance_withdraw_and_pause_bypass(self):
        src = """
contract Vault {
  owner: Address; paused: Bool; balances: map<Address, Int>;
  receive(msg: Withdraw) {
    require(!self.paused, "paused");
    let amount: Int = self.balances.get(ctx.sender)!!;
    send(SendParameters{to: ctx.sender, value: amount}); }
  receive(msg: Sweep) {
    send(SendParameters{to: msg.to, value: msg.amount}); }
}
"""
        out = probe(src, "ton")
        self.assertBlocked(out, "withdraw", "receive(Withdraw)")
        self.assertBlocked(out, "pause", "receive(Withdraw)")
        self.assertConfirmed(out, "pause", "receive(Sweep)")
        self.assertConfirmed(out, "withdraw", "receive(Sweep)")


class FunC(LangCase):
    VULN = """
() recv_internal(int my_balance, int msg_value, cell in_msg_full,
                 slice in_msg_body) impure {
  slice sender_address = parse_sender(in_msg_full);
  int op = in_msg_body~load_uint(32);
  if (op == op::mint) { send_raw_message(msg, 0); return (); }
  if (op == op::change_admin) {
    slice admin_address = in_msg_body~load_msg_addr();
    throw_unless(401, equal_slices(sender_address, admin_address));
    set_data(new_data); return (); }
  if (op == op::upgrade) { set_code(new_code); return (); }
}
"""
    SAFE = """
() recv_internal(int my_balance, int msg_value, cell in_msg_full,
                 slice in_msg_body) impure {
  slice sender_address = parse_sender(in_msg_full);
  throw_unless(401, equal_slices(sender_address, admin_address));
  int op = in_msg_body~load_uint(32);
  if (op == op::mint) { send_raw_message(msg, 0); return (); }
  if (op == op::upgrade) { set_code(new_code); return (); }
}
"""

    def test_vuln_ops_and_loaded_admin_shadow_confirmed(self):
        findings, _ = deep_audit.deep_audit_ton(self.VULN)
        out = probe(self.VULN, "ton", findings)
        self.assertConfirmed(out, "auth", "recv_internal:mint")
        r = self.assertConfirmed(out, "auth",
                                 "recv_internal:change_admin")
        self.assertIn("message body", r["evidence"])
        self.assertConfirmed(out, "upgrade", "recv_internal:upgrade")

    def test_prelude_sender_check_blocks_all_ops(self):
        out = probe(self.SAFE, "ton")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "mint", "recv_internal:mint")
        self.assertBlocked(out, "upgrade", "recv_internal:upgrade")

    def test_app_finding_id_set_code(self):
        out = probe(self.VULN, "ton", [{
            "id": "ton-source-set-code",
            "title": "set_code in recv_internal:upgrade",
            "evidence": "set_code(new_code)", "fix": "check sender"}])
        self.assertConfirmed(out, "upgrade", "recv_internal:upgrade")


class GuardShapes(LangCase):
    def test_helper_guard_blocks_and_conditional_guard_does_not(self):
        helper = """
contract J { owner: Address; totalSupply: Int;
  fun requireOwner() { require(ctx.sender == self.owner, "no"); }
  receive(msg: Mint) { self.requireOwner();
    self.totalSupply += msg.amount; } }
"""
        out = probe(helper, "ton")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "mint", "receive(Mint)")
        conditional = """
contract J { owner: Address; totalSupply: Int;
  receive(msg: Mint) {
    if (msg.amount > 100) {
      require(ctx.sender == self.owner, "no"); }
    self.totalSupply += msg.amount; } }
"""
        out = probe(conditional, "ton")
        self.assertConfirmed(out, "mint", "receive(Mint)")

    def test_soroban_admin_param_compared_to_stored_blocked(self):
        src = Soroban.HEAD + """
#[contractimpl] impl C {
  pub fn mint(env: Env, admin: Address, amount: i128) {
    admin.require_auth();
    let stored: Address = env.storage().instance()
        .get(&DataKey::Admin).unwrap();
    if admin != stored { panic!("no"); }
    env.storage().instance().set(&DataKey::Supply, &amount); }
}
"""
        out = probe(src, "rust")
        self.assertNoConfirmed(out)
        self.assertBlocked(out, "mint", "mint")

    def test_app_scan_findings_integration(self):
        import app
        out = probe(Anchor.VULN, "rust",
                    app.scan_rust(Anchor.VULN)["findings"])
        self.assertEqual(out["summary"]["confirmed"], 3)
        self.assertEqual(out["summary"]["inconclusive"], 0)
        out = probe(Anchor.SAFE, "rust",
                    app.scan_rust(Anchor.SAFE)["findings"])
        self.assertNoConfirmed(out)
        self.assertEqual(out["summary"]["inconclusive"], 0)
        out = probe(SuiMove.VULN, "move",
                    app.scan_move(SuiMove.VULN)["findings"])
        self.assertEqual(out["summary"]["confirmed"], 4)
        out = probe(Tact.SAFE, "ton",
                    app.scan_ton_source(Tact.SAFE)["findings"])
        self.assertNoConfirmed(out)


class InconclusiveAndBounds(LangCase):
    def test_unlocated_move_mint_stays_inconclusive(self):
        # the pre-existing test_cockroach expectation, preserved
        out = cr.probe_source(
            "module a::m {}", [{"id": "deep-move-unguarded-mint",
                                 "evidence": "mint", "fix": "cap"}],
            language="move")
        self.assertTrue(out["results"])
        self.assertTrue(all(r["verdict"] == "inconclusive"
                            for r in out["results"]))

    def test_empty_source_and_unknown_language_inconclusive(self):
        for src, lang in (("", "rust"), ("fn mint() {}", "haskell")):
            out = cr.probe_source(
                src, [{"id": "deep-rust-unguarded-mint",
                       "evidence": "mint", "fix": "guard"}],
                language=lang)
            self.assertTrue(out["results"])
            self.assertTrue(all(r["verdict"] == "inconclusive"
                                for r in out["results"]))

    def test_ambiguous_same_name_inconclusive(self):
        src = """
module a::t { public entry fun mint(amount: u64) {
  let c = coin::mint(&mut cap, amount, ctx); } }
module b::t { public entry fun mint(cap: &AdminCap, amount: u64) {
  let c = coin::mint(&mut cap, amount, ctx); } }
"""
        out = probe(src, "move", [{
            "id": "deep-move-unguarded-mint",
            "title": "mint() mints without a capability",
            "evidence": "mint", "fix": "cap"}])
        finding_results = [r for r in out["results"]
                           if r["finding_id"]]
        self.assertEqual([r["verdict"] for r in finding_results],
                         ["inconclusive"])

    def test_mint_stub_without_action_inconclusive(self):
        src = ("use soroban_sdk::{contract, contractimpl, Env};\n"
               "#[contract] pub struct C;\n#[contractimpl] impl C {\n"
               "  pub fn mint(env: Env, amount: i128) { } }\n")
        out = probe(src, "rust")
        self.assertNoConfirmed(out)
        self.assertEqual(hits(out, "mint", "mint",
                              "inconclusive") != [], True)

    def test_bounded_and_never_live(self):
        src = "".join(
            f"pub fn mint_{i}(ctx: Context<X>, amount: u64) "
            f"-> Result<()> {{ token::mint_to(c, amount)?; Ok(()) }}\n"
            for i in range(300))
        t0 = time.process_time()
        out = probe(src, "rust")
        self.assertLess(time.process_time() - t0, 10)
        self.assertFalse(out["live_attack"])
        self.assertLessEqual(len(out["results"]), cr.MAX_PROBES)
        self.assertIn("No transaction was sent", out["note"])


if __name__ == "__main__":
    unittest.main()
