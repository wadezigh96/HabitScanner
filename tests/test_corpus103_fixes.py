"""Regression tests for the corpus103 FN/FP fixes + cockroach wiring.

Corpus103 measured 48/50 vulnerable, 47/53 safe. The misses were:
FN Aptos public claim_cap (move_to AdminCap), FN FunC op::upgrade
set_code behind a guarded sibling branch; FP timestamp-randomness
on deadline+signature-hash, FP timelock execute of a queued value,
FP NEAR assert_eq!(predecessor, self.owner), FP CosmWasm migrate,
FP Sui own-coin split withdraw. Each class gets a vulnerable and a
safe case here so the fix cannot silently re-open the hole.
Also: meta.cockroach is now wired for every source language, not
just Solidity.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402
import cli  # noqa: E402

P = "pragma solidity 0.8.24;\n"
S = P + ("contract Vault{address public owner;address public treasury;"
         "uint256 public fee;uint256 public total;"
         "mapping(address=>uint256) public bal;\n")
GUARD = "modifier onlyOwner(){require(msg.sender==owner);_;} "
NEAR = ("use near_sdk::{near_bindgen,env,AccountId};"
        "#[near_bindgen] pub struct C{owner:AccountId,fee:u64}"
        "#[near_bindgen] impl C{")
COSMWASM = "use cosmwasm_std::{DepsMut,MessageInfo,Response,StdResult,StdError};"


def ids(result):
    return [f["id"] for f in result["findings"]]


def high_critical(result):
    return [(f["id"], f["severity"]) for f in result["findings"]
            if f["severity"] in ("high", "critical")]


class CockroachWiring(unittest.TestCase):
    CASES = [
        ("rust/anchor", lambda: app.scan_rust(
            "use anchor_lang::prelude::*; #[program] pub mod p {"
            " use super::*;"
            " pub fn set_fee(ctx:Context<SetFee>,fee:u64)->Result<()>"
            "{ctx.accounts.state.fee=fee;Ok(())}}"
            " #[derive(Accounts)] pub struct SetFee<'info>{"
            "#[account(mut)] pub state:Account<'info,State>}"
            " #[account] pub struct State{pub authority:Pubkey,"
            "pub fee:u64}")),
        ("near_source", lambda: app.scan_near_source(
            NEAR + "pub fn set_fee(&mut self,fee:u64){self.fee=fee;}}")),
        ("soroban_source", lambda: app.scan_soroban_source(
            "use soroban_sdk::{contract,contractimpl,Env};"
            " #[contract] pub struct C; #[contractimpl] impl C{"
            " pub fn set_fee(env:Env,fee:u32){"
            "env.storage().instance().set(&symbol_short!(\"fee\"),"
            "&fee);}}")),
        ("cosmwasm_source", lambda: app.scan_cosmwasm_source(
            COSMWASM + "pub fn execute_set_fee(deps:DepsMut,"
            "info:MessageInfo,fee:u64)->StdResult<Response>{"
            "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
            "Ok(Response::new())}")),
        ("move/sui", lambda: app.scan_move(
            "module a::m { public struct Pool has key "
            "{ id: UID, total: u64 }"
            " public entry fun mint(pool: &mut Pool, amount: u64)"
            " { pool.total = pool.total + amount; } }")),
        ("move/aptos", lambda: app.scan_move(
            "module 0xabc::m { struct State has key { fee: u64 }"
            " public entry fun set_fee(admin: &signer, fee: u64)"
            " acquires State {"
            " borrow_global_mut<State>(@0xabc).fee = fee; } }")),
        ("ton_source", lambda: app.scan_ton_source(
            "contract Jetton { owner: Address; totalSupply: Int;"
            " receive(msg: Mint) { self.totalSupply += msg.amount;"
            " } }")),
    ]

    def test_meta_cockroach_for_every_source_language(self):
        for name, scan in self.CASES:
            with self.subTest(language=name):
                cr = scan()["meta"].get("cockroach")
                self.assertIsInstance(cr, dict)
                self.assertEqual(set(cr["summary"]),
                                 {"confirmed", "blocked", "inconclusive"})
                self.assertFalse(cr["live_attack"])
                self.assertIsInstance(cr["results"], list)

    def test_delegated_rust_kinds_keep_cockroach(self):
        # scan_rust delegates NEAR/Soroban/CosmWasm by markers.
        r = app.scan_rust(
            COSMWASM + "pub fn execute_set_fee(deps:DepsMut,"
            "info:MessageInfo,fee:u64)->StdResult<Response>{"
            "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
            "Ok(Response::new())}")
        self.assertEqual(r["kind"], "cosmwasm_source")
        self.assertIn("cockroach", r["meta"])

    def test_exception_safe_and_bounded_findings(self):
        findings = [{"id": "x"}] * (app.MAX_FINDINGS + 50)
        seen = {}

        def fake_probe(src, fds, language=None):
            seen["n"] = len(fds)
            seen["language"] = language
            return {"summary": {"confirmed": 0, "blocked": 0,
                                "inconclusive": 0}, "results": []}

        with mock.patch.object(app._cockroach, "probe_source",
                               fake_probe):
            meta = app._with_cockroach({}, "src", findings, "move")
        self.assertEqual(seen["n"], app.MAX_FINDINGS)
        self.assertEqual(seen["language"], "move")
        self.assertIn("cockroach", meta)

        with mock.patch.object(app._cockroach, "probe_source",
                               side_effect=RuntimeError("boom")):
            meta = app._with_cockroach({}, "src", findings, "rust")
        self.assertEqual(meta["cockroach"]["error"],
                         "simulation failed")
        self.assertEqual(meta["cockroach"]["results"], [])

    def test_oversized_source_inconclusive_not_null(self):
        src = "\n".join(f"pub fn f{i}(){{}}" for i in range(2501))
        meta = app._with_cockroach({}, src, [], "rust")
        self.assertEqual(meta["cockroach"]["summary"]["inconclusive"],
                         1)

    def test_cli_renders_cockroach_generically(self):
        # CLI/web read meta.cockroach with no per-kind gate.
        r = app.scan_move(
            "module a::m { public struct Pool has key "
            "{ id: UID, total: u64 }"
            " public entry fun mint(pool: &mut Pool, amount: u64)"
            " { pool.total = pool.total + amount; } }")
        self.assertIn("Cockroach agent (local simulation",
                      cli.format_human(r))


class AptosClaimCap(unittest.TestCase):
    VULN = ("module 0xabc::m { struct AdminCap has key { }"
            " struct State has key { fee: u64 }"
            " public entry fun claim_cap(account: &signer) {"
            "  move_to(account, AdminCap { }); }"
            " public entry fun set_fee(admin: &signer, fee: u64)"
            " acquires State {"
            "  assert!(exists<AdminCap>(signer::address_of(admin)), 1);"
            "  borrow_global_mut<State>(@0xabc).fee = fee; } }")

    def test_anyone_claims_admin_cap(self):
        r = app.scan_move(self.VULN)
        self.assertIn("deep-move-public-init", ids(r))

    def test_signer_checked_setup_is_safe(self):
        src = ("module 0xabc::m { struct AdminCap has key { }"
               " struct State has key { fee: u64 }"
               " public entry fun setup(account: &signer) {"
               "  assert!(signer::address_of(account) == @0xabc, 1);"
               "  move_to(account, AdminCap { }); }"
               " public entry fun set_fee(admin: &signer, fee: u64)"
               " acquires State {"
               "  assert!(exists<AdminCap>(signer::address_of(admin)), 1);"
               "  borrow_global_mut<State>(@0xabc).fee = fee; } }")
        self.assertEqual(high_critical(app.scan_move(src)), [])

    def test_cap_to_hardcoded_address_is_not_factory(self):
        src = ("module a::m { public struct AdminCap has key { id: UID }"
               " public entry fun setup(ctx: &mut TxContext) {"
               "  transfer::transfer(AdminCap { id: object::new(ctx) },"
               "   @0xadmin); } }")
        self.assertNotIn("deep-move-public-init",
                         ids(app.scan_move(src)))


class FuncUpgradeBranch(unittest.TestCase):
    HEAD = ("() recv_internal(int my_balance, int msg_value,"
            " cell in_msg_full, slice in_msg_body) impure {"
            " slice sender_address = parse_sender(in_msg_full);"
            " int op = in_msg_body~load_uint(32); ")

    def test_unguarded_upgrade_after_guarded_branch(self):
        # One line on purpose: stripping from a single ";" used to
        # delete every branch after the first statement.
        src = (self.HEAD +
               "if (op == op::change_admin) {"
               " throw_unless(401, equal_slices(sender_address,"
               " admin_address)); set_data(new_data); return (); }"
               " if (op == op::upgrade) { set_code(new_code);"
               " return (); } }")
        self.assertIn("deep-ton-unguarded-upgrade",
                      ids(app.scan_ton_source(src)))

    def test_guarded_upgrade_branch_is_safe(self):
        src = (self.HEAD +
               "if (op == op::upgrade) {"
               " throw_unless(401, equal_slices(sender_address,"
               " admin_address)); set_code(new_code); return (); } }")
        r = app.scan_ton_source(src)
        self.assertNotIn("deep-ton-unguarded-upgrade", ids(r))
        self.assertEqual(high_critical(r), [])

    def test_nested_conditional_guard_still_flagged(self):
        src = (self.HEAD +
               "if (op == op::upgrade) { if (msg_value > 0) {"
               " throw_unless(401, equal_slices(sender_address,"
               " admin_address)); } set_code(new_code);"
               " return (); } }")
        self.assertIn("deep-ton-unguarded-upgrade",
                      ids(app.scan_ton_source(src)))


class TimestampRandomness(unittest.TestCase):
    def test_deadline_plus_signature_hash_is_safe(self):
        src = (S + "mapping(address=>uint256) public nonces; "
               "function redeem(uint256 amount,uint256 deadline,"
               "uint8 v,bytes32 r,bytes32 s) external {"
               "require(block.timestamp<=deadline);"
               "bytes32 h=keccak256(abi.encode(msg.sender,amount,"
               "nonces[msg.sender]++,deadline));"
               "address signer=ecrecover(h,v,r,s);"
               "require(signer!=address(0)&&signer==owner);"
               "bal[msg.sender]+=amount;} }")
        r = app.scan_solidity(src)
        self.assertNotIn("timestamp-randomness", ids(r))
        self.assertEqual(high_critical(r), [])

    def test_permit_deadline_is_safe(self):
        src = (S + "mapping(address=>uint256) public nonces;"
               "mapping(address=>mapping(address=>uint256)) "
               "public allowance; "
               "function permit(address o,address sp,uint256 value,"
               "uint256 deadline,uint8 v,bytes32 r,bytes32 s) external {"
               "require(block.timestamp<=deadline);"
               "bytes32 h=keccak256(abi.encode(o,sp,value,"
               "nonces[o]++,deadline));"
               "address signer=ecrecover(h,v,r,s);"
               "require(signer!=address(0)&&signer==o);"
               "allowance[o][sp]=value;} }")
        self.assertNotIn("timestamp-randomness",
                         ids(app.scan_solidity(src)))

    def test_timestamp_in_hash_modulo_is_randomness(self):
        src = (S + "address[] public players; "
               "function pick() external {"
               " uint256 idx = uint256(keccak256(abi.encodePacked("
               "block.timestamp,msg.sender))) % players.length;"
               " bal[players[idx]]+=1; } }")
        self.assertIn("timestamp-randomness",
                      ids(app.scan_solidity(src)))

    def test_timestamp_modulo_winner_is_randomness(self):
        src = (S + "address[] public players; address public winner; "
               "function pick() external {"
               " winner = players[block.timestamp % players.length];"
               " } }")
        self.assertIn("timestamp-randomness",
                      ids(app.scan_solidity(src)))

    def test_timestamp_alias_modulo_is_randomness(self):
        src = (S + "address[] public players; address public winner; "
               "function pick() external {"
               " uint256 t = block.timestamp;"
               " winner = players[t % players.length]; } }")
        self.assertIn("timestamp-randomness",
                      ids(app.scan_solidity(src)))


class TimelockExecute(unittest.TestCase):
    HEAD = (S + "uint256 public delay; uint256 public pendingFee; "
            "mapping(bytes32=>uint256) public eta; " + GUARD)

    def test_queued_value_execute_is_safe(self):
        src = (self.HEAD +
               "function queue(uint256 f) external onlyOwner"
               "{require(f<=1000);pendingFee=f;"
               "eta[bytes32(0)]=block.timestamp+delay;} "
               "function setFee() external "
               "{require(eta[bytes32(0)]!=0&&"
               "block.timestamp>=eta[bytes32(0)]);"
               "eta[bytes32(0)]=0;fee=pendingFee;} }")
        r = app.scan_solidity(src)
        self.assertNotIn("deep-timelock-bypass", ids(r))
        self.assertEqual(high_critical(r), [])

    def test_direct_setter_param_is_bypass(self):
        src = (self.HEAD +
               "function queue() external onlyOwner"
               "{eta[bytes32(0)]=block.timestamp+delay;} "
               "function setFee(uint256 f) external "
               "{require(f<=1000);fee=f;} }")
        self.assertIn("deep-timelock-bypass",
                      ids(app.scan_solidity(src)))

    def test_unguarded_queue_is_bypass(self):
        src = (self.HEAD +
               "function queue(uint256 f) external "
               "{pendingFee=f;eta[bytes32(0)]=block.timestamp+delay;} "
               "function setFee() external "
               "{require(eta[bytes32(0)]!=0&&"
               "block.timestamp>=eta[bytes32(0)]);"
               "fee=pendingFee;} }")
        self.assertIn("deep-timelock-bypass",
                      ids(app.scan_solidity(src)))

    def test_execute_without_eta_check_is_bypass(self):
        src = (self.HEAD +
               "function queue(uint256 f) external onlyOwner"
               "{pendingFee=f;eta[bytes32(0)]=block.timestamp+delay;} "
               "function setFee() external {fee=pendingFee;} }")
        self.assertIn("deep-timelock-bypass",
                      ids(app.scan_solidity(src)))


class NearPredecessorGuard(unittest.TestCase):
    def test_assert_eq_predecessor_stored_owner_is_safe(self):
        src = (NEAR + "pub fn set_owner(&mut self,new_owner:AccountId){"
               "assert_eq!(env::predecessor_account_id(),self.owner,"
               "\"only owner\");self.owner=new_owner;}}")
        r = app.scan_near_source(src)
        self.assertNotIn("deep-rust-unguarded-sensitive-write", ids(r))
        self.assertEqual(high_critical(r), [])

    def test_assert_eq_predecessor_param_is_bypass(self):
        src = (NEAR + "pub fn set_owner(&mut self,owner:AccountId,"
               "new_owner:AccountId){"
               "assert_eq!(env::predecessor_account_id(),owner);"
               "self.owner=new_owner;}}")
        self.assertIn("deep-rust-unguarded-sensitive-write",
                      ids(app.scan_near_source(src)))

    def test_no_predecessor_check_still_flagged(self):
        src = NEAR + "pub fn set_fee(&mut self,fee:u64){self.fee=fee;}}"
        self.assertIn("deep-rust-unguarded-sensitive-write",
                      ids(app.scan_near_source(src)))


class CosmwasmMigrate(unittest.TestCase):
    def test_migrate_chain_admin_is_safe(self):
        src = (COSMWASM + "pub fn migrate(deps:DepsMut,fee:u64)"
               "->StdResult<Response>{"
               "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
               "Ok(Response::new())}")
        r = app.scan_cosmwasm_source(src)
        self.assertNotIn("deep-rust-unguarded-sensitive-write", ids(r))
        self.assertEqual(high_critical(r), [])
        self.assertIn("cosmwasm-migrate-entry", ids(r))

    def test_execute_set_fee_without_sender_still_flagged(self):
        src = (COSMWASM + "pub fn migrate(deps:DepsMut,fee:u64)"
               "->StdResult<Response>{"
               "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
               "Ok(Response::new())}"
               "pub fn execute_set_fee(deps:DepsMut,info:MessageInfo,"
               "fee:u64)->StdResult<Response>{"
               "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
               "Ok(Response::new())}")
        self.assertIn("deep-rust-unguarded-sensitive-write",
                      ids(app.scan_cosmwasm_source(src)))


class SuiOwnCoinWithdraw(unittest.TestCase):
    def test_own_coin_split_to_sender_is_safe(self):
        src = ("module a::m { public entry fun withdraw"
               "(coin: &mut Coin<T>, amount: u64, ctx: &mut TxContext) {"
               " let c = coin::split(coin, amount, ctx);"
               " transfer::public_transfer(c,"
               " tx_context::sender(ctx)); } }")
        r = app.scan_move(src)
        self.assertNotIn("move-unguarded-admin", ids(r))
        self.assertNotIn("move-public-entry-transfer", ids(r))
        self.assertEqual(high_critical(r), [])

    def test_pool_withdraw_without_cap_still_flagged(self):
        src = ("module a::m { public struct Pool has key "
               "{ id: UID, balance: Balance<T> }"
               " public entry fun withdraw(pool: &mut Pool,"
               " amount: u64, ctx: &mut TxContext) {"
               " let c = coin::extract(&mut pool.balance, amount, ctx);"
               " transfer::public_transfer(c,"
               " tx_context::sender(ctx)); } }")
        r = app.scan_move(src)
        self.assertIn("deep-move-unguarded-withdraw", ids(r))
        self.assertTrue(high_critical(r))

    def test_admin_cap_pool_withdraw_is_safe(self):
        src = ("module a::m { public struct AdminCap has key { id: UID }"
               " public struct Pool has key "
               "{ id: UID, balance: Balance<T> }"
               " public entry fun withdraw(_: &AdminCap, pool: &mut Pool,"
               " amount: u64, ctx: &mut TxContext) {"
               " let c = coin::extract(&mut pool.balance, amount, ctx);"
               " transfer::public_transfer(c,"
               " tx_context::sender(ctx)); } }")
        self.assertEqual(high_critical(app.scan_move(src)), [])


if __name__ == "__main__":
    unittest.main()
