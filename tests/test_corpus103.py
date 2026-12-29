"""Corpus-103 re-measurement (29 Dec 2026 audit follow-up).

The exact 103-case audit corpus (vulnerable 33/50, safe 42/53 before
fixes) was NOT found stored in this repo: tests/test_audit4_accuracy.py
keeps only a 23-vulnerable / 24-safe mini corpus per proven class and
tests/test_corpus.py keeps 28/18; CHANGELOG.md records only the mini
corpus numbers. This file therefore rebuilds an equivalent-coverage
labelled corpus -- 50 vulnerable + 53 safe -- over the same classes
(binding guards that bind nobody, helper/conditional guards, Anchor
close/wrapping, reinitializer/VRF, signature/permit binding, pause
mismatch, oracle/allowance/reentrancy bypasses) and languages
(Solidity, Anchor, NEAR, Soroban, CosmWasm, Sui Move, Aptos Move,
TON Tact/FunC), with fresh variants rather than copies of the mini
corpus. It is a re-measurement, not a replay of the original 103.

Definitions (honest, fixed before running):
- Vulnerable DETECTED: at least one finding with severity >= medium
  whose id contains one of the case's expected relevant substrings.
  An unrelated medium+ finding does not count as detection.
- Safe CLEAN: no critical/high finding at all. Medium/low/info
  findings on safe cases are allowed (counted in the printout) --
  they are noise, not counted as false positives here.
- Cockroach (Solidity subset only): fraction of vulnerable cases with
  any "confirmed" verdict, and of safe cases with any "confirmed"
  verdict (should be 0). Cockroach only probes findings the scanner
  emitted, so a safe case with no findings yields no verdict, not a
  "blocked" -- that asymmetry is printed, not hidden.

This test MEASURES and prints; it does not lock in 100%. It stays
green while FN/FP remain, printing each FN/FP as a structured line
(name, language, expected, got ids+severities, score) so the numbers
can be tracked and fixed. It only asserts corpus shape (50/53,
unique names, language coverage) and that every case scans.
"""
import json
import os
import sys
import unittest
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402
import cockroach_agent  # noqa: E402

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

P = "pragma solidity 0.8.24;\n"
S = P + ("contract Vault{address public owner;address public treasury;"
         "uint256 public fee;uint256 public total;"
         "mapping(address=>uint256) public bal;\n")
GUARD = "modifier onlyOwner(){require(msg.sender==owner);_;} "
ANCHOR = "use anchor_lang::prelude::*; #[program] pub mod p { use super::*;"
NEAR = ("use near_sdk::borsh::{self,BorshDeserialize,BorshSerialize};"
        "use near_sdk::{near_bindgen,env,AccountId};"
        "#[near_bindgen] #[derive(BorshDeserialize,BorshSerialize)]"
        "pub struct C{owner:AccountId,balance:u128,fee:u64}"
        "#[near_bindgen] impl C{")
SOROBAN = ("use soroban_sdk::{contract,contractimpl,Address,Env,BytesN};"
           "#[contract] pub struct C; #[contractimpl] impl C{")
COSMWASM = "use cosmwasm_std::{DepsMut,MessageInfo,Response,StdResult,StdError};"

# (name, language, scan kind, source, expected id substrings)
VULN = [
    # ---- Solidity (23) ----
    ("sol param guard called with stored treasury", "solidity", "solidity",
     S + "modifier onlyTreasurer(address who){require(who==treasury);_;} "
         "function setFeeBps(uint256 f) external onlyTreasurer(treasury)"
         "{require(f<=1000);fee=f;} }",
     ("auth-bypass-param-guard", "unguarded-sensitive-write",
      "paired-setter")),
    ("sol onlyOwner(msg.sender) binds nobody", "solidity", "solidity",
     S + "modifier onlyOwner(address who){require(msg.sender==who);_;} "
         "function setTreasury(address t) external onlyOwner(msg.sender)"
         "{treasury=t;} }",
     ("auth-bypass-param-guard", "unguarded-sensitive-write",
      "paired-setter")),
    ("sol empty onlyGuardian modifier mint", "solidity", "solidity",
     S + "modifier onlyGuardian(){_;} "
         "function mintRewards(address to,uint256 a) external onlyGuardian"
         "{total+=a;bal[to]+=a;} }",
     ("unguarded-mint",)),
    ("sol empty nonReentrant CEI withdraw", "solidity", "solidity",
     S + "modifier nonReentrant(){_;} function withdraw() external "
         "nonReentrant {uint256 a=bal[msg.sender];"
         "payable(msg.sender).transfer(a);bal[msg.sender]=0;} }",
     ("reentrancy",)),
    ("sol claimAdmin takes ownership", "solidity", "solidity",
     S + "function claimAdmin() external {owner=msg.sender;} }",
     ("sensitive-write", "paired-setter")),
    ("sol free rewards claim credits caller", "solidity", "solidity",
     S + "function claimRewards(uint256 a) external "
         "{total+=a;bal[msg.sender]+=a;} }",
     ("unguarded-credit", "unguarded-mint")),
    ("sol sweep treasury to arbitrary address", "solidity", "solidity",
     S + "function sweep(address to) external "
         "{payable(to).transfer(address(this).balance);} }",
     ("unguarded-withdraw",)),
    ("sol oracle updatedAt destructured unchecked", "solidity", "solidity",
     S + "interface F{function latestRoundData() external view returns"
         "(uint80,int256,uint256,uint256,uint80);} F feed; "
         "function quote() external view returns(int256)"
         "{(,int256 p,,uint256 updatedAt,)=feed.latestRoundData();"
         "return p;} }",
     ("oracle-staleness", "chainlink-staleness")),
    ("sol oracle constant fallback on catch", "solidity", "solidity",
     S + "interface F{function latestRoundData() external view returns"
         "(uint80,int256,uint256,uint256,uint80);} F feed; "
         "function quote() external view returns(int256)"
         "{try feed.latestRoundData() returns(uint80,int256 p,uint256,"
         "uint256 updatedAt,uint80){require(block.timestamp-updatedAt"
         "<=3600);return p;}catch{return 1;}} }",
     ("oracle-fallback",)),
    ("sol guarded fee setter has no bound", "solidity", "solidity",
     S + GUARD + "function setFee(uint256 f) external onlyOwner{fee=f;} }",
     ("unbounded-fee",)),
    ("sol unchecked arithmetic on parameter", "solidity", "solidity",
     S + "function addRewards(uint256 a) external "
         "{unchecked{total+=a;}} }",
     ("unchecked-arithmetic",)),
    ("sol transferFrom without allowance", "solidity", "solidity",
     S + "function transferFrom(address from,address to,uint256 a) "
         "external returns(bool){bal[from]-=a;bal[to]+=a;return true;} }",
     ("transferfrom-no-allowance", "allowance")),
    ("sol transferFrom checks allowance[from][from]",
     "solidity", "solidity",
     S + "mapping(address=>mapping(address=>uint256)) public allowance; "
         "function transferFrom(address from,address to,uint256 a) "
         "external returns(bool){require(allowance[from][from]>=a);"
         "allowance[from][from]-=a;bal[from]-=a;bal[to]+=a;"
         "return true;} }",
     ("allowance-bypass", "allowance")),
    ("sol transferFrom allowance only gt zero", "solidity", "solidity",
     S + "mapping(address=>mapping(address=>uint256)) public allowance; "
         "function transferFrom(address from,address to,uint256 a) "
         "external returns(bool){require(allowance[from][msg.sender]>0);"
         "bal[from]-=a;bal[to]+=a;return true;} }",
     ("allowance-bypass", "allowance")),
    ("sol signature signer never bound", "solidity", "solidity",
     S + "mapping(address=>uint256) public nonces; "
         "function redeem(uint256 a,uint8 v,bytes32 r,bytes32 s) external "
         "{address signer=ecrecover(keccak256(abi.encode(a,"
         "nonces[msg.sender]++)),v,r,s);bal[msg.sender]+=a;total+=a;} }",
     ("signature-signer-bypass", "signature")),
    ("sol signature nonce never consumed", "solidity", "solidity",
     S + "mapping(address=>uint256) public nonces; "
         "function redeem(uint256 a,uint8 v,bytes32 r,bytes32 s) external {"
         "bytes32 h=keccak256(abi.encode(msg.sender,a,nonces[msg.sender]));"
         "address signer=ecrecover(h,v,r,s);require(signer==owner);"
         "bal[msg.sender]+=a;total+=a;} }",
     ("signature-nonce-not-consumed", "signature-replay")),
    ("sol signature amount not in hash", "solidity", "solidity",
     S + "mapping(address=>uint256) public nonces; "
         "function redeem(uint256 amount,uint8 v,bytes32 r,bytes32 s) "
         "external {bytes32 h=keccak256(abi.encode(msg.sender,"
         "nonces[msg.sender]++));address signer=ecrecover(h,v,r,s);"
         "require(signer==owner);bal[msg.sender]+=amount;"
         "total+=amount;} }",
     ("signature-amount-not-bound",)),
    ("sol permit without deadline", "solidity", "solidity",
     S + "mapping(address=>uint256) public nonces;"
         "mapping(address=>mapping(address=>uint256)) public allowance; "
         "function permit(address o,address sp,uint256 value,"
         "uint8 v,bytes32 r,bytes32 s) external {"
         "bytes32 h=keccak256(abi.encode(o,sp,value,nonces[o]++));"
         "address signer=ecrecover(h,v,r,s);""require(signer!=address(0)&&signer==o);"
         "allowance[o][sp]=value;} }",
     ("permit-no-deadline",)),
    ("sol reinitializer(3) no auth resets owner", "solidity", "solidity",
     S + "function initializeV3(address o,address t) external "
         "reinitializer(3) {owner=o;treasury=t;} }",
     ("unprotected-initialize", "unguarded-sensitive-write")),
    ("sol rawFulfillRandomWords open to anyone", "solidity", "solidity",
     S + "address public coordinator; "
         "function rawFulfillRandomWords(uint256 id,"
         "uint256[] calldata w) external {bal[msg.sender]+=w[0];"
         "total+=w[0];} }",
     ("vrf-callback",)),
    ("sol pause sets paused withdraw checks other var",
     "solidity", "solidity",
     S + "bool public paused; bool public tradingHalted; " + GUARD +
     "function pause() external onlyOwner {paused=true;} "
     "function withdraw() external {require(!tradingHalted);"
     "uint256 a=bal[msg.sender];bal[msg.sender]=0;"
     "payable(msg.sender).transfer(a);} }",
     ("pause-var-mismatch", "pause-bypass")),
    ("sol fee write via unguarded internal helper",
     "solidity", "solidity",
     S + "function _applyFee(uint256 f) internal {fee=f;} "
         "function updateFee(uint256 f) external "
         "{require(f<=1000);_applyFee(f);} }",
     ("unguarded-sensitive-write", "paired-setter")),
    ("sol conditional guard helper only above threshold",
     "solidity", "solidity",
     S + "function _checkOwner() internal view "
         "{require(msg.sender==owner);} "
         "function setFee(uint256 f) external "
         "{if(f>500){_checkOwner();}require(f<=1000);fee=f;} }",
     ("unguarded-sensitive-write", "paired-setter")),
    # ---- Anchor / Solana Rust (6) ----
    ("anchor any signer mints", "anchor-rust", "rust",
     ANCHOR + "pub fn mint_tokens(ctx:Context<MintCtx>,amount:u64)"
     "->Result<()>{ctx.accounts.state.total+=amount;Ok(())}}"
     "#[derive(Accounts)] pub struct MintCtx<'info>{"
     "#[account(mut)] pub state:Account<'info,State>,"
     "pub payer:Signer<'info>}"
     "#[account] pub struct State{pub total:u64,pub authority:Pubkey}",
     ("unguarded-mint",)),
    ("anchor close to arbitrary payout account", "anchor-rust", "rust",
     ANCHOR + "pub fn close_vault(ctx:Context<CloseVault>)->Result<()>"
     "{Ok(())}}"
     "#[derive(Accounts)] pub struct CloseVault<'info>{"
     "#[account(mut,close=payout)] pub vault:Account<'info,Vault>,"
     "/// CHECK: payout"
     "#[account(mut)] pub payout:AccountInfo<'info>}"
     "#[account] pub struct Vault{pub authority:Pubkey}",
     ("close-recipient", "unguarded-withdraw")),
    ("anchor wrapping_add on balance total", "anchor-rust", "rust",
     ANCHOR + "pub fn credit(ctx:Context<Cred>,amount:u64)->Result<()>{"
     "let s=&mut ctx.accounts.state;"
     "s.total=s.total.wrapping_add(amount);Ok(())}}"
     "#[derive(Accounts)] pub struct Cred<'info>{"
     "#[account(mut)] pub state:Account<'info,State>}"
     "#[account] pub struct State{pub total:u64}",
     ("wrapping-arithmetic",)),
    ("anchor init_if_needed reinitializes authority",
     "anchor-rust", "rust",
     ANCHOR + "pub fn initialize(ctx:Context<InitCtx>)->Result<()>{"
     "ctx.accounts.state.authority=ctx.accounts.authority.key();Ok(())}}"
     "#[derive(Accounts)] pub struct InitCtx<'info>{"
     "#[account(init_if_needed,payer=authority,space=64)]"
     "pub state:Account<'info,State>,"
     "#[account(mut)] pub authority:Signer<'info>,"
     "pub system_program:Program<'info,System>}"
     "#[account] pub struct State{pub authority:Pubkey}",
     ("reinitialize", "init-if-needed", "unprotected-initialize")),
    ("anchor set_fee with no signer account", "anchor-rust", "rust",
     ANCHOR + "pub fn set_fee(ctx:Context<SetFee>,fee:u64)->Result<()>{"
     "ctx.accounts.state.fee=fee;Ok(())}}"
     "#[derive(Accounts)] pub struct SetFee<'info>{"
     "#[account(mut)] pub state:Account<'info,State>}"
     "#[account] pub struct State{pub authority:Pubkey,pub fee:u64}",
     ("unguarded-sensitive-write", "paired-unguarded")),
    ("anchor withdraw vault any signer", "anchor-rust", "rust",
     ANCHOR + "pub fn withdraw(ctx:Context<WithdrawCtx>,amount:u64)"
     "->Result<()>{ctx.accounts.vault.balance-=amount;Ok(())}}"
     "#[derive(Accounts)] pub struct WithdrawCtx<'info>{"
     "#[account(mut)] pub vault:Account<'info,Vault>,"
     "pub payer:Signer<'info>}"
     "#[account] pub struct Vault{pub authority:Pubkey,pub balance:u64}",
     ("unguarded-withdraw",)),
    # ---- NEAR Rust (4) ----
    ("near set_owner checks signer against new owner",
     "near-rust", "near_source",
     NEAR + "pub fn set_owner(&mut self,new_owner:AccountId){"
     "assert_eq!(env::signer_account_id(),new_owner);"
     "self.owner=new_owner;}}",
     ("near-signer-auth", "unguarded-sensitive-write",
      "near-unchecked-predecessor")),
    ("near set_fee no predecessor check", "near-rust", "near_source",
     NEAR + "pub fn set_fee(&mut self,fee:u64){self.fee=fee;}}",
     ("unguarded-sensitive-write", "near-no-predecessor-check",
      "near-privileged-no-auth")),
    ("near payable deposit ignores attached deposit",
     "near-rust", "near_source",
     NEAR + "#[payable] pub fn deposit(&mut self,amount:u128){"
     "self.balance+=amount;}}",
     ("near-payable-no-deposit-check", "unguarded-credit")),
    ("near initialize re-runnable overwrites owner",
     "near-rust", "near_source",
     NEAR + "pub fn initialize(&mut self,owner:AccountId){"
     "self.owner=owner;}}",
     ("near-unprotected-init", "reinitialize",
      "unguarded-sensitive-write")),
    # ---- Soroban Rust (4) ----
    ("soroban admin parameter require_auth set_fee",
     "soroban-rust", "rust",
     SOROBAN + "pub fn set_fee(env:Env,admin:Address,fee:u32){"
     "admin.require_auth();"
     "env.storage().instance().set(&symbol_short!(\"fee\"),&fee);}}",
     ("unguarded-sensitive-write", "paired-unguarded")),
    ("soroban mint without require_auth", "soroban-rust", "rust",
     SOROBAN + "pub fn mint(env:Env,to:Address,amount:i128){"
     "let total:i128=env.storage().instance()"
     ".get(&symbol_short!(\"total\")).unwrap_or(0);"
     "env.storage().instance()"
     ".set(&symbol_short!(\"total\"),&(total+amount));}}",
     ("unguarded-mint", "soroban-missing-require-auth")),
    ("soroban initialize overwrites admin no has check",
     "soroban-rust", "rust",
     SOROBAN + "pub fn initialize(env:Env,admin:Address){"
     "env.storage().instance()"
     ".set(&symbol_short!(\"admin\"),&admin);}}",
     ("reinitialize", "unprotected-initialize", "public-init",
      "unguarded-sensitive-write")),
    ("soroban upgrade wasm without auth", "soroban-rust", "rust",
     SOROBAN + "pub fn upgrade(env:Env,new_wasm_hash:BytesN<32>){"
     "env.deployer().update_current_contract_wasm(new_wasm_hash);}}",
     ("unguarded-upgrade", "soroban-unguarded-upgrade")),
    # ---- CosmWasm Rust (3) ----
    ("cosmwasm sender compared to admin parameter",
     "cosmwasm-rust", "rust",
     COSMWASM + "pub fn execute_set_fee(deps:DepsMut,info:MessageInfo,"
     "admin:String,fee:u64)->StdResult<Response>{"
     "if info.sender!=admin{return Err(StdError::generic_err(\"x\"));}"
     "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
     "Ok(Response::new())}",
     ("unguarded-sensitive-write", "paired-unguarded")),
    ("cosmwasm execute_mint no sender check", "cosmwasm-rust", "rust",
     COSMWASM + "pub fn execute_mint(deps:DepsMut,info:MessageInfo,"
     "amount:u64)->StdResult<Response>{"
     "CONFIG.update(deps.storage,|mut c|{c.total+=amount;Ok(c)})?;"
     "Ok(Response::new())}",
     ("unguarded-mint", "cosmwasm-missing-sender-check")),
    ("cosmwasm execute_update_config no sender check",
     "cosmwasm-rust", "rust",
     COSMWASM + "pub fn execute_update_config(deps:DepsMut,"
     "info:MessageInfo,fee:u64)->StdResult<Response>{"
     "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
     "Ok(Response::new())}",
     ("unguarded-sensitive-write", "cosmwasm-missing-sender-check")),
    # ---- Sui Move (4) ----
    ("sui AdminCap has copy drop set_fee", "sui-move", "move",
     "module a::m { public struct AdminCap has copy, drop { }"
     " public struct Pool has key { id: UID, fee: u64 }"
     " public entry fun set_fee(_: &AdminCap, pool: &mut Pool, fee: u64)"
     " { pool.fee = fee; } }",
     ("unguarded-sensitive-write", "paired-unguarded", "copyable")),
    ("sui public factory mints AdminCap", "sui-move", "move",
     "module a::m { public struct AdminCap has key, store { id: UID }"
     " public struct Pool has key { id: UID, fee: u64 }"
     " public fun make_admin_cap(ctx: &mut TxContext): AdminCap"
     " { AdminCap { id: object::new(ctx) } }"
     " public entry fun set_fee(_: &AdminCap, pool: &mut Pool, fee: u64)"
     " { pool.fee = fee; } }",
     ("unguarded-sensitive-write", "paired-unguarded", "public-init")),
    ("sui public setup transfers cap to caller", "sui-move", "move",
     "module a::m { public struct AdminCap has key { id: UID }"
     " public entry fun setup(ctx: &mut TxContext) {"
     "  transfer::transfer(AdminCap { id: object::new(ctx) },"
     "   tx_context::sender(ctx)); } }",
     ("public-init",)),
    ("sui mint total without capability", "sui-move", "move",
     "module a::m { public struct Pool has key { id: UID, total: u64 }"
     " public entry fun mint(pool: &mut Pool, amount: u64)"
     " { pool.total = pool.total + amount; } }",
     ("unguarded-mint",)),
    # ---- Aptos Move (3) ----
    ("aptos mint signer never checked", "aptos-move", "move",
     "module 0xabc::m { struct State has key { total: u64 }"
     " public entry fun mint(admin: &signer, amount: u64)"
     " acquires State {"
     "  borrow_global_mut<State>(@0xabc).total += amount; } }",
     ("unguarded-mint", "unguarded-admin")),
    ("aptos set_fee signer never checked", "aptos-move", "move",
     "module 0xabc::m { struct State has key { fee: u64 }"
     " public entry fun set_fee(admin: &signer, fee: u64)"
     " acquires State {"
     "  borrow_global_mut<State>(@0xabc).fee = fee; } }",
     ("unguarded-sensitive-write", "unguarded-admin")),
    ("aptos anyone claims AdminCap resource", "aptos-move", "move",
     "module 0xabc::m { struct AdminCap has key { }"
     " struct State has key { fee: u64 }"
     " public entry fun claim_cap(account: &signer) {"
     "  move_to(account, AdminCap { }); }"
     " public entry fun set_fee(admin: &signer, fee: u64)"
     " acquires State {"
     "  assert!(exists<AdminCap>(signer::address_of(admin)), 1);"
     "  borrow_global_mut<State>(@0xabc).fee = fee; } }",
     ("public-init", "unguarded-admin", "unguarded-sensitive-write")),
    # ---- TON Tact / FunC (3) ----
    ("tact msg.sender field compared to owner", "ton-tact", "ton_source",
     "contract Jetton { owner: Address; fee: Int;"
     " receive(msg: SetFee) { require(msg.sender == self.owner, \"no\");"
     "  self.fee = msg.fee; } }",
     ("unguarded-sensitive-write", "paired-unguarded",
      "unguarded-handler")),
    ("tact mint handler no sender check", "ton-tact", "ton_source",
     "contract Jetton { owner: Address; totalSupply: Int;"
     " receive(msg: Mint) { self.totalSupply += msg.amount; } }",
     ("unguarded-handler", "unguarded-mint", "ton-unguarded")),
    ("func upgrade op set_code no sender check", "ton-func", "ton_source",
     "() recv_internal(int my_balance, int msg_value, cell in_msg_full,"
     " slice in_msg_body) impure {"
     " slice sender_address = parse_sender(in_msg_full);"
     " int op = in_msg_body~load_uint(32);"
     " if (op == op::change_admin) {"
     "  throw_unless(401, equal_slices(sender_address, admin_address));"
     "  set_data(new_data); return (); }"
     " if (op == op::upgrade) { set_code(new_code); return (); } }",
     ("unguarded-upgrade", "unguarded-handler")),
]

# (name, language, scan kind, source)
SAFE = [
    # ---- Solidity (24) ----
    ("sol onlyRole nested roles capped mint", "solidity", "solidity",
     S + "mapping(bytes32=>mapping(address=>bool)) public roles; "
         "bytes32 public constant MINTER=keccak256(\"MINTER\"); "
         "modifier onlyRole(bytes32 r){require(roles[r][msg.sender]);_;} "
         "function mint(address to,uint256 a) external onlyRole(MINTER)"
         "{require(total+a<=1000);total+=a;bal[to]+=a;} }"),
    ("sol onlyOwner(owner) param is stored owner",
     "solidity", "solidity",
     S + "modifier onlyOwner(address who){require(msg.sender==who);_;} "
         "function setFee(uint256 f) external onlyOwner(owner)"
         "{require(f<=1000);fee=f;} }"),
    ("sol oracle helper checks staleness", "solidity", "solidity",
     S + "interface F{function latestRoundData() external view returns"
         "(uint80,int256,uint256,uint256,uint80);} F feed; "
         "function _checkStale(uint256 ts) internal view "
         "{require(ts!=0&&block.timestamp-ts<=3600);} "
         "function quote() external view returns(int256){"
         "(,int256 p,,uint256 ts,)=feed.latestRoundData();"
         "_checkStale(ts);require(p>0);return p;} }"),
    ("sol oracle free var staleness and positive",
     "solidity", "solidity",
     S + "interface F{function latestRoundData() external view returns"
         "(uint80,int256,uint256,uint256,uint80);} F feed; "
         "function quote() external view returns(int256){"
         "(,int256 p,,uint256 lastUpdate,)=feed.latestRoundData();"
         "require(p>0&&lastUpdate>0&&"
         "block.timestamp-lastUpdate<=3600);return p;} }"),
    ("sol initialize onlyOwner", "solidity", "solidity",
     S + GUARD +
     "function initialize(address o) external onlyOwner{owner=o;} }"),
    ("sol initialize one-time flag", "solidity", "solidity",
     S + "bool public setupDone; "
         "function initialize(address o) external "
         "{require(!setupDone);setupDone=true;owner=o;} }"),
    ("sol reinitialize onlyOwner reinitializer",
     "solidity", "solidity",
     S + GUARD + "function initializeV2(address o) external onlyOwner "
         "reinitializer(2) {owner=o;} }"),
    ("sol vrf fulfill internal only", "solidity", "solidity",
     S + "function fulfillRandomWords(uint256 id,"
         "uint256[] calldata w) internal {bal[owner]+=w[0];} }"),
    ("sol vrf coordinator checked", "solidity", "solidity",
     S + "address public coordinator; "
         "function rawFulfillRandomWords(uint256 id,"
         "uint256[] calldata w) external "
         "{require(msg.sender==coordinator);bal[owner]+=w[0];} }"),
    ("sol signature nonce consumed amount deadline bound",
     "solidity", "solidity",
     S + "mapping(address=>uint256) public nonces; "
         "function redeem(uint256 amount,uint256 deadline,"
         "uint8 v,bytes32 r,bytes32 s) external {"
         "require(block.timestamp<=deadline);"
         "bytes32 h=keccak256(abi.encode(msg.sender,amount,"
         "nonces[msg.sender]++,deadline));"
         "address signer=ecrecover(h,v,r,s);"
         "require(signer!=address(0)&&signer==owner);""bal[msg.sender]+=amount;} }"),
    ("sol permit with deadline", "solidity", "solidity",
     S + "mapping(address=>uint256) public nonces;"
         "mapping(address=>mapping(address=>uint256)) public allowance; "
         "function permit(address o,address sp,uint256 value,"
         "uint256 deadline,uint8 v,bytes32 r,bytes32 s) external {"
         "require(block.timestamp<=deadline);"
         "bytes32 h=keccak256(abi.encode(o,sp,value,nonces[o]++,deadline));"
         "address signer=ecrecover(h,v,r,s);""require(signer!=address(0)&&signer==o);"
         "allowance[o][sp]=value;} }"),
    ("sol pause var matches withdraw check", "solidity", "solidity",
     S + "bool public isPaused; " + GUARD +
     "function pause() external onlyOwner {isPaused=true;} "
     "function withdraw() external {require(!isPaused);"
     "uint256 a=bal[msg.sender];bal[msg.sender]=0;"
     "payable(msg.sender).transfer(a);} }"),
    ("sol fee helper only called by guarded setter",
     "solidity", "solidity",
     S + GUARD + "function _applyFee(uint256 f) internal {fee=f;} "
         "function setFee(uint256 f) external onlyOwner "
         "{require(f<=1000);_applyFee(f);} }"),
    ("sol guard helper unconditional", "solidity", "solidity",
     S + "function _checkOwner() internal view "
         "{require(msg.sender==owner);} "
         "function setFee(uint256 f) external {_checkOwner();"
         "require(f<=1000);fee=f;} }"),
    ("sol guarded capped mint", "solidity", "solidity",
     S + "uint256 public constant MAX_SUPPLY=1000; " + GUARD +
     "function mint(address to,uint256 a) external onlyOwner"
     "{require(total+a<=MAX_SUPPLY);total+=a;bal[to]+=a;} }"),
    ("sol CEI nonReentrant own withdraw", "solidity", "solidity",
     S + "bool locked; modifier nonReentrant(){require(!locked);"
         "locked=true;_;locked=false;} "
         "function withdraw() external nonReentrant "
         "{uint256 a=bal[msg.sender];bal[msg.sender]=0;"
         "(bool ok,)=msg.sender.call{value:a}(\"\");require(ok);} }"),
    ("sol transferFrom allowance checked and spent",
     "solidity", "solidity",
     S + "mapping(address=>mapping(address=>uint256)) public allowance; "
         "function transferFrom(address from,address to,uint256 a) "
         "external returns(bool){uint256 al=allowance[from][msg.sender];"
         "require(al>=a);allowance[from][msg.sender]=al-a;"
         "bal[from]-=a;bal[to]+=a;return true;} }"),
    ("sol payable buy checks msg.value", "solidity", "solidity",
     S + "uint256 public price; function buy(uint256 a) external payable "
         "{require(msg.value>=price*a);bal[msg.sender]+=a;total+=a;} }"),
    ("sol blacklist checked on both paths", "solidity", "solidity",
     S + "mapping(address=>bool) public blacklist; "
         "mapping(address=>mapping(address=>uint256)) public allowance; "
         "function transfer(address to,uint256 a) external returns(bool)"
         "{require(!blacklist[msg.sender]);bal[msg.sender]-=a;"
         "bal[to]+=a;return true;} "
         "function transferFrom(address from,address to,uint256 a) "
         "external returns(bool){require(!blacklist[from]);"
         "require(allowance[from][msg.sender]>=a);"
         "allowance[from][msg.sender]-=a;bal[from]-=a;bal[to]+=a;"
         "return true;} }"),
    ("sol pause checked on both payout paths", "solidity", "solidity",
     S + "bool public paused; bool locked; "
         "modifier whenNotPaused(){require(!paused);_;} "
         "modifier nonReentrant(){require(!locked);locked=true;_;"
         "locked=false;} " + GUARD +
         "function pause() external onlyOwner{paused=true;} "
         "function withdraw() external whenNotPaused nonReentrant"
         "{uint256 a=bal[msg.sender];bal[msg.sender]=0;"
         "(bool ok,)=msg.sender.call{value:a}(\"\");require(ok);} "
         "function claim() external whenNotPaused nonReentrant"
         "{uint256 a=bal[msg.sender];bal[msg.sender]=0;"
         "(bool ok,)=msg.sender.call{value:a}(\"\");require(ok);} }"),
    ("sol role grant onlyOwner zero checked", "solidity", "solidity",
     S + "mapping(address=>bool) public admins; " + GUARD +
     "function grantAdmin(address u) external onlyOwner"
     "{require(u!=address(0));admins[u]=true;} }"),
    ("sol timelock queued value bound then executed",
     "solidity", "solidity",
     S + "uint256 public delay; uint256 public pendingFee; "
         "mapping(bytes32=>uint256) public eta; " + GUARD +
         "function queue(uint256 f) external onlyOwner"
         "{require(f<=1000);pendingFee=f;"
         "eta[bytes32(0)]=block.timestamp+delay;} "
         "function setFee() external "
         "{require(eta[bytes32(0)]!=0&&"
         "block.timestamp>=eta[bytes32(0)]);"
         "eta[bytes32(0)]=0;fee=pendingFee;} }"),
    ("sol weth deposit mints against msg.value", "solidity", "solidity",
     P + "contract WETH{address public owner;"
         "uint256 public _totalSupply;"
         "mapping(address=>uint256) public bal;"
         "modifier onlyOwner(){require(msg.sender==owner);_;} "
         "function _mint(address to,uint256 a) internal "
         "{_totalSupply+=a;bal[to]+=a;} "
         "function deposit() public payable "
         "{_mint(msg.sender,msg.value);} "
         "function bridgeBurn(uint256 a) external onlyOwner "
         "{_totalSupply-=a;} }"),
    ("sol self-call only via guarded entry", "solidity", "solidity",
     S + GUARD +
     "function admin() external {require(msg.sender==address(this));"
     "fee=99;} function poke() external onlyOwner{this.admin();} }"),
    # ---- Anchor / Solana Rust (6) ----
    ("anchor has_one authority capped mint", "anchor-rust", "rust",
     ANCHOR + "pub fn mint_tokens(ctx:Context<MintCtx>,amount:u64)"
     "->Result<()>{require!(ctx.accounts.state.total+amount<=1000,"
     "ErrorCode::Cap);ctx.accounts.state.total+=amount;Ok(())}}"
     "#[derive(Accounts)] pub struct MintCtx<'info>{"
     "#[account(mut,has_one=authority)] pub state:Account<'info,State>,"
     "pub authority:Signer<'info>}"
     "#[account] pub struct State{pub total:u64,pub authority:Pubkey}",
     ),
    ("anchor close to bound authority", "anchor-rust", "rust",
     ANCHOR + "pub fn close_vault(ctx:Context<CloseVault>)->Result<()>"
     "{Ok(())}}"
     "#[derive(Accounts)] pub struct CloseVault<'info>{"
     "#[account(mut,close=authority,has_one=authority)]"
     "pub vault:Account<'info,Vault>,pub authority:Signer<'info>}"
     "#[account] pub struct Vault{pub authority:Pubkey}"),
    ("anchor checked_add credit has_one", "anchor-rust", "rust",
     ANCHOR + "pub fn credit(ctx:Context<Cred>,amount:u64)->Result<()>{"
     "let s=&mut ctx.accounts.state;"
     "s.total=s.total.checked_add(amount).unwrap();Ok(())}}"
     "#[derive(Accounts)] pub struct Cred<'info>{"
     "#[account(mut,has_one=authority)] pub state:Account<'info,State>,"
     "pub authority:Signer<'info>}"
     "#[account] pub struct State{pub total:u64,pub authority:Pubkey}"),
    ("anchor init once authority is signer", "anchor-rust", "rust",
     ANCHOR + "pub fn initialize(ctx:Context<InitCtx>)->Result<()>{"
     "ctx.accounts.state.authority=ctx.accounts.authority.key();Ok(())}}"
     "#[derive(Accounts)] pub struct InitCtx<'info>{"
     "#[account(init,payer=authority,space=64)]"
     "pub state:Account<'info,State>,"
     "#[account(mut)] pub authority:Signer<'info>,"
     "pub system_program:Program<'info,System>}"
     "#[account] pub struct State{pub authority:Pubkey}"),
    ("anchor set_fee has_one bounded", "anchor-rust", "rust",
     ANCHOR + "pub fn set_fee(ctx:Context<SetFee>,fee:u64)->Result<()>{"
     "require!(fee<=1000,ErrorCode::Fee);"
     "ctx.accounts.state.fee=fee;Ok(())}}"
     "#[derive(Accounts)] pub struct SetFee<'info>{"
     "#[account(mut,has_one=authority)] pub state:Account<'info,State>,"
     "pub authority:Signer<'info>}"
     "#[account] pub struct State{pub authority:Pubkey,pub fee:u64}"),
    ("anchor withdraw has_one authority", "anchor-rust", "rust",
     ANCHOR + "pub fn withdraw(ctx:Context<WithdrawCtx>,amount:u64)"
     "->Result<()>{ctx.accounts.vault.balance-=amount;Ok(())}}"
     "#[derive(Accounts)] pub struct WithdrawCtx<'info>{"
     "#[account(mut,has_one=authority)] pub vault:Account<'info,Vault>,"
     "pub authority:Signer<'info>}"
     "#[account] pub struct Vault{pub authority:Pubkey,pub balance:u64}"),
    # ---- NEAR Rust (4) ----
    ("near set_owner predecessor is stored owner",
     "near-rust", "near_source",
     NEAR + "pub fn set_owner(&mut self,new_owner:AccountId){"
     "assert_eq!(env::predecessor_account_id(),self.owner,"
     "\"only owner\");self.owner=new_owner;}}"),
    ("near init asserts state does not exist", "near-rust", "near_source",
     NEAR + "#[init] pub fn new(owner:AccountId)->Self{"
     "assert!(!env::state_exists(),\"already initialized\");"
     "Self{owner,balance:0,fee:0}}}"),
    ("near payable deposit checks attached deposit",
     "near-rust", "near_source",
     NEAR + "#[payable] pub fn deposit(&mut self){"
     "let amount=env::attached_deposit();"
     "assert!(amount>0,\"deposit required\");"
     "self.balance=self.balance.checked_add(amount)"
     ".expect(\"overflow\");}}"),
    ("near callback is private", "near-rust", "near_source",
     NEAR + "#[private] pub fn on_done(&mut self,"
     "#[callback_result] r:Result<u128,near_sdk::PromiseError>){}}"),
    # ---- Soroban Rust (4) ----
    ("soroban stored admin require_auth set_fee",
     "soroban-rust", "rust",
     SOROBAN + "pub fn set_fee(env:Env,fee:u32){"
     "let admin:Address=env.storage().instance()"
     ".get(&symbol_short!(\"admin\")).unwrap();"
     "admin.require_auth();"
     "env.storage().instance().set(&symbol_short!(\"fee\"),&fee);}}"),
    ("soroban initialize has check panics", "soroban-rust", "rust",
     SOROBAN + "pub fn initialize(env:Env,admin:Address){"
     "if env.storage().instance().has(&symbol_short!(\"admin\")){"
     "panic!(\"already\");}"
     "env.storage().instance()"
     ".set(&symbol_short!(\"admin\"),&admin);}}"),
    ("soroban mint stored admin require_auth", "soroban-rust", "rust",
     SOROBAN + "pub fn mint(env:Env,to:Address,amount:i128){"
     "let admin:Address=env.storage().instance()"
     ".get(&symbol_short!(\"admin\")).unwrap();"
     "admin.require_auth();"
     "let total:i128=env.storage().instance()"
     ".get(&symbol_short!(\"total\")).unwrap_or(0);"
     "env.storage().instance()"
     ".set(&symbol_short!(\"total\"),&(total+amount));}}"),
    ("soroban upgrade stored admin require_auth",
     "soroban-rust", "rust",
     SOROBAN + "pub fn upgrade(env:Env,new_wasm_hash:BytesN<32>){"
     "let admin:Address=env.storage().instance()"
     ".get(&symbol_short!(\"admin\")).unwrap();"
     "admin.require_auth();"
     "env.deployer().update_current_contract_wasm(new_wasm_hash);}}"),
    # ---- CosmWasm Rust (4) ----
    ("cosmwasm stored admin check set_fee", "cosmwasm-rust", "rust",
     COSMWASM + "pub fn execute_set_fee(deps:DepsMut,info:MessageInfo,"
     "fee:u64)->StdResult<Response>{"
     "let cfg=CONFIG.load(deps.storage)?;"
     "if info.sender!=cfg.admin{"
     "return Err(StdError::generic_err(\"x\"));}"
     "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
     "Ok(Response::new())}"),
    ("cosmwasm mint stored admin check", "cosmwasm-rust", "rust",
     COSMWASM + "pub fn execute_mint(deps:DepsMut,info:MessageInfo,"
     "amount:u64)->StdResult<Response>{"
     "let cfg=CONFIG.load(deps.storage)?;"
     "if info.sender!=cfg.admin{"
     "return Err(StdError::generic_err(\"x\"));}"
     "CONFIG.update(deps.storage,|mut c|{"
     "c.total=c.total.checked_add(amount).unwrap();Ok(c)})?;"
     "Ok(Response::new())}"),
    ("cosmwasm update_config stored admin check",
     "cosmwasm-rust", "rust",
     COSMWASM + "pub fn execute_update_config(deps:DepsMut,"
     "info:MessageInfo,fee:u64)->StdResult<Response>{"
     "let cfg=CONFIG.load(deps.storage)?;"
     "if info.sender!=cfg.admin{"
     "return Err(StdError::generic_err(\"x\"));}"
     "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
     "Ok(Response::new())}"),
    ("cosmwasm migrate is chain-admin only entry",
     "cosmwasm-rust", "rust",
     COSMWASM + "pub fn migrate(deps:DepsMut,fee:u64)"
     "->StdResult<Response>{"
     "CONFIG.update(deps.storage,|mut c|{c.fee=fee;Ok(c)})?;"
     "Ok(Response::new())}"),
    # ---- Sui Move (4) ----
    ("sui real AdminCap key only init to sender", "sui-move", "move",
     "module a::m { public struct AdminCap has key { id: UID }"
     " public struct Pool has key { id: UID, fee: u64 }"
     " public entry fun set_fee(_: &AdminCap, pool: &mut Pool, fee: u64)"
     " { pool.fee = fee; }"
     " fun init(ctx: &mut TxContext) {"
     "  transfer::transfer(AdminCap { id: object::new(ctx) },"
     "   tx_context::sender(ctx)); } }"),
    ("sui own coin split withdraw", "sui-move", "move",
     "module a::m { public entry fun withdraw(coin: &mut Coin<T>,"
     " amount: u64, ctx: &mut TxContext) {"
     "  let c = coin::split(coin, amount, ctx);"
     "  transfer::public_transfer(c, tx_context::sender(ctx)); } }"),
    ("sui TreasuryCap mint bounded", "sui-move", "move",
     "module a::m { public entry fun mint(cap: &mut TreasuryCap<T>,"
     " amount: u64, recipient: address, ctx: &mut TxContext) {"
     "  assert!(amount <= 1000000, 1);"
     "  transfer::public_transfer(coin::mint(cap, amount, ctx),"
     "   recipient); } }"),
    ("sui AdminCap withdraw from pool", "sui-move", "move",
     "module a::m { public struct AdminCap has key { id: UID }"
     " public struct Pool has key { id: UID, balance: Balance<T> }"
     " public entry fun withdraw(_: &AdminCap, pool: &mut Pool,"
     " amount: u64, ctx: &mut TxContext) {"
     "  let c = coin::extract(&mut pool.balance, amount, ctx);"
     "  transfer::public_transfer(c, tx_context::sender(ctx)); } }"),
    # ---- Aptos Move (3) ----
    ("aptos mint signer asserted module address",
     "aptos-move", "move",
     "module 0xabc::m { struct State has key { total: u64 }"
     " public entry fun mint(admin: &signer, amount: u64)"
     " acquires State {"
     "  assert!(signer::address_of(admin) == @0xabc, 1);"
     "  borrow_global_mut<State>(@0xabc).total += amount; } }"),
    ("aptos set_fee AdminCap resource at signer",
     "aptos-move", "move",
     "module 0xabc::m { struct AdminCap has key { }"
     " struct State has key { fee: u64 }"
     " public entry fun set_fee(admin: &signer, fee: u64)"
     " acquires State {"
     "  assert!(exists<AdminCap>(signer::address_of(admin)), 1);"
     "  borrow_global_mut<State>(@0xabc).fee = fee; } }"),
    ("aptos withdraw signer asserted module address",
     "aptos-move", "move",
     "module 0xabc::m { struct State has key { total: u64 }"
     " public entry fun withdraw(admin: &signer, amount: u64)"
     " acquires State {"
     "  assert!(signer::address_of(admin) == @0xabc, 1);"
     "  borrow_global_mut<State>(@0xabc).total -= amount; } }"),
    # ---- TON Tact / FunC (4) ----
    ("tact ctx.sender mint", "ton-tact", "ton_source",
     "contract Jetton { owner: Address; totalSupply: Int;"
     " receive(msg: Mint) { require(ctx.sender == self.owner, \"no\");"
     "  self.totalSupply += msg.amount; } }"),
    ("tact sender() set fee", "ton-tact", "ton_source",
     "contract Jetton { owner: Address; fee: Int;"
     " receive(msg: SetFee) { require(sender() == self.owner, \"no\");"
     "  self.fee = msg.fee; } }"),
    ("func guarded upgrade op", "ton-func", "ton_source",
     "() recv_internal(int my_balance, int msg_value, cell in_msg_full,"
     " slice in_msg_body) impure {"
     " slice sender_address = parse_sender(in_msg_full);"
     " int op = in_msg_body~load_uint(32);"
     " if (op == op::upgrade) {"
     "  throw_unless(401, equal_slices(sender_address, admin_address));"
     "  set_code(new_code); return (); } }"),
    ("tact public counter increment harmless", "ton-tact", "ton_source",
     "contract Counter { counter: Int;"
     " receive(msg: Increment) { self.counter += 1; } }"),
]


def _scan(kind, src):
    return app.handle_scan({"kind": kind, "source": src})


def measure():
    """Run the whole corpus; return a structured report dict."""
    fn, fp, detected, clean = [], [], 0, 0
    sol_vuln_confirmed = sol_vuln = 0
    sol_safe_confirmed = sol_safe = 0
    cockroach_vuln_not_confirmed, cockroach_safe_confirmed = [], []
    safe_medium_plus = 0
    for name, lang, kind, src, expected in VULN:
        r = _scan(kind, src)
        hits = [(f["id"], f["severity"]) for f in r["findings"]
                if SEV.get(f["severity"], 0) >= SEV["medium"]
                and any(e in f["id"] for e in expected)]
        if hits:
            detected += 1
        else:
            fn.append({
                "case": name, "language": lang, "kind": kind,
                "expected_any_of": list(expected),
                "got": [(f["id"], f["severity"])
                        for f in r["findings"]],
                "score": r.get("score")})
        if lang == "solidity":
            sol_vuln += 1
            out = cockroach_agent.probe_source(src, r["findings"])
            if any(x["verdict"] == "confirmed" for x in out["results"]):
                sol_vuln_confirmed += 1
            else:
                cockroach_vuln_not_confirmed.append({
                    "case": name,
                    "verdicts": [(x["family"], x["verdict"])
                                 for x in out["results"]]})
    for name, lang, kind, src in SAFE:
        r = _scan(kind, src)
        bad = [(f["id"], f["severity"]) for f in r["findings"]
               if f["severity"] in ("high", "critical")]
        safe_medium_plus += sum(
            1 for f in r["findings"]
            if SEV.get(f["severity"], 0) >= SEV["medium"])
        if bad:
            fp.append({
                "case": name, "language": lang, "kind": kind,
                "expected": "no high/critical finding",
                "got_high_critical": bad,
                "got_all": [(f["id"], f["severity"])
                            for f in r["findings"]],
                "score": r.get("score")})
        else:
            clean += 1
        if lang == "solidity":
            sol_safe += 1
            out = cockroach_agent.probe_source(src, r["findings"])
            conf = [(x["family"], x["finding_id"])
                    for x in out["results"]
                    if x["verdict"] == "confirmed"]
            if conf:
                sol_safe_confirmed += 1
                cockroach_safe_confirmed.append(
                    {"case": name, "confirmed": conf})
    return {
        "vulnerable_detected": f"{detected}/{len(VULN)}",
        "safe_clean": f"{clean}/{len(SAFE)}",
        "false_negatives": fn,
        "false_positives": fp,
        "safe_medium_plus_findings_total": safe_medium_plus,
        "cockroach_solidity_vuln_any_confirmed":
            f"{sol_vuln_confirmed}/{sol_vuln}",
        "cockroach_solidity_safe_any_confirmed":
            f"{sol_safe_confirmed}/{sol_safe}",
        "cockroach_vuln_not_confirmed": cockroach_vuln_not_confirmed,
        "cockroach_safe_confirmed": cockroach_safe_confirmed,
        "vuln_by_language": dict(Counter(c[1] for c in VULN)),
        "safe_by_language": dict(Counter(c[1] for c in SAFE)),
    }


class Corpus103Shape(unittest.TestCase):
    def test_shape_50_vuln_53_safe_unique_coverage(self):
        report_hint = (f"VULN={len(VULN)} SAFE={len(SAFE)} "
                       f"vuln_langs={Counter(c[1] for c in VULN)} "
                       f"safe_langs={Counter(c[1] for c in SAFE)}")
        self.assertEqual(len(VULN), 50, report_hint)
        self.assertEqual(len(SAFE), 53, report_hint)
        names = [c[0] for c in VULN] + [c[0] for c in SAFE]
        self.assertEqual(len(names), len(set(names)), report_hint)
        want_langs = {"solidity", "anchor-rust", "near-rust",
                      "soroban-rust", "cosmwasm-rust", "sui-move",
                      "aptos-move", "ton-tact", "ton-func"}
        self.assertTrue(want_langs <= {c[1] for c in VULN}, report_hint)
        self.assertTrue(want_langs <= {c[1] for c in SAFE}, report_hint)


class Corpus103Measure(unittest.TestCase):
    def test_measure_and_print(self):
        report = measure()
        print("\nCORPUS103 " + json.dumps(
            {k: v for k, v in report.items()
             if k not in ("false_negatives", "false_positives")},
            sort_keys=True))
        for row in report["false_negatives"]:
            print("CORPUS103 FN " + json.dumps(row, sort_keys=True))
        for row in report["false_positives"]:
            print("CORPUS103 FP " + json.dumps(row, sort_keys=True))
        # Measurement only: FN/FP above do not fail this test. The
        # only hard assertions are that the measurement ran over the
        # full labelled corpus.
        self.assertEqual(
            int(report["vulnerable_detected"].split("/")[1]), 50,
            json.dumps(report, sort_keys=True))
        self.assertEqual(
            int(report["safe_clean"].split("/")[1]), 53,
            json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
