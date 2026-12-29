"""Audit-4 accuracy regressions: DEEP + COCKROACH only.

Mini corpus for the proven FN/FP classes from the 29 Dec 2026 accuracy
audit (vulnerable 33/50, safe 42/53 on the full corpus). Each vulnerable
case must produce the named deep finding; each safe case must produce
no high/critical deep finding. Cockroach verdicts are checked for the
override / wrong-spender / init-flag / oracle-helper classes.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cockroach_agent  # noqa: E402
import deep_audit  # noqa: E402

P = "pragma solidity 0.8.24;\n"
S = P + ("contract C{address public owner;uint256 public fee;"
         "uint256 public total;mapping(address=>uint256) public bal;\n")
GUARD = "modifier onlyOwner(){require(msg.sender==owner);_;} "

SOL = deep_audit.deep_audit
RUST = deep_audit.deep_audit_rust
MOVE = deep_audit.deep_audit_move
APTOS = lambda s: deep_audit.deep_audit_move(s, aptos=True)  # noqa: E731
TON = deep_audit.deep_audit_ton


def deep_ids(fn, src):
    findings, _meta = fn(src)
    return findings


VULN = [
    # --- binding guards that bind nobody ---
    ("sol param-shadow onlyOwner(msg.sender)", SOL,
     S + "modifier onlyOwner(address who){require(msg.sender==who);_;} "
         "function setFee(uint256 f) external onlyOwner(msg.sender)"
         "{require(f<=1000);fee=f;} }",
     ("auth-bypass-param-guard", "unguarded-sensitive-write",
      "paired-setter")),
    ("soroban admin param require_auth", RUST,
     "use soroban_sdk::{contract,contractimpl,Address,Env};"
     "#[contract] pub struct C; #[contractimpl] impl C{"
     " pub fn set_fee(env:Env, admin:Address, fee:u32){"
     "  admin.require_auth();"
     "  env.storage().instance().set(&symbol_short!(\"fee\"),&fee); } }",
     ("unguarded-sensitive-write", "paired-unguarded")),
    ("cosmwasm info.sender != param", RUST,
     "use cosmwasm_std::{DepsMut,MessageInfo,Response,StdResult};"
     "pub fn execute_set_fee(deps:DepsMut, info:MessageInfo,"
     " admin:String, fee:u64) -> StdResult<Response> {"
     " if info.sender != admin { return Err(StdError::generic_err(\"x\")); }"
     " CONFIG.update(deps.storage, |mut c| { c.fee = fee; Ok(c) })?;"
     " Ok(Response::new()) }",
     ("unguarded-sensitive-write", "paired-unguarded")),
    ("tact msg.sender field", TON,
     "contract Jetton { owner: Address; fee: Int;"
     " receive(msg: SetFee) { require(msg.sender == self.owner, \"no\");"
     "  self.fee = msg.fee; } }",
     ("unguarded-sensitive-write", "paired-unguarded",
      "unguarded-handler")),
    ("sui AdminCap copy/drop", MOVE,
     "module a::m { public struct AdminCap has copy, drop { }"
     " public struct Pool has key { id: UID, fee: u64 }"
     " public entry fun set_fee(_: &AdminCap, pool: &mut Pool, fee: u64)"
     " { pool.fee = fee; } }",
     ("unguarded-sensitive-write", "paired-unguarded")),
    ("sui AdminCap public factory", MOVE,
     "module a::m { public struct AdminCap has key, store { id: UID }"
     " public struct Pool has key { id: UID, fee: u64 }"
     " public fun make_cap(ctx: &mut TxContext): AdminCap"
     " { AdminCap { id: object::new(ctx) } }"
     " public entry fun set_fee(_: &AdminCap, pool: &mut Pool, fee: u64)"
     " { pool.fee = fee; } }",
     ("unguarded-sensitive-write", "paired-unguarded", "public-init")),
    ("sui public setup transfers cap", MOVE,
     "module a::m { public struct AdminCap has key { id: UID }"
     " public entry fun setup(ctx: &mut TxContext) {"
     "  transfer::transfer(AdminCap { id: object::new(ctx) },"
     "   tx_context::sender(ctx)); } }",
     ("public-init",)),
    # --- Anchor close / wrapping ---
    ("anchor close=recipient arbitrary", RUST,
     "use anchor_lang::prelude::*; #[program] pub mod p { use super::*;"
     " pub fn close_vault(ctx: Context<CloseVault>) -> Result<()> { Ok(()) } }"
     "#[derive(Accounts)] pub struct CloseVault<'info> {"
     " #[account(mut, close = recipient)]"
     " pub vault: Account<'info, Vault>,"
     " /// CHECK: recipient"
     " #[account(mut)] pub recipient: AccountInfo<'info> }"
     "#[account] pub struct Vault { pub authority: Pubkey }",
     ("close-recipient", "unguarded-withdraw")),
    ("anchor wrapping_add balance", RUST,
     "use anchor_lang::prelude::*; #[program] pub mod p { use super::*;"
     " pub fn credit(ctx: Context<Cred>, amount: u64) -> Result<()> {"
     "  let s = &mut ctx.accounts.state;"
     "  s.total = s.total.wrapping_add(amount); Ok(()) } }"
     "#[derive(Accounts)] pub struct Cred<'info> {"
     " #[account(mut)] pub state: Account<'info, State> }"
     "#[account] pub struct State { pub total: u64 }",
     ("wrapping-arithmetic",)),
    # --- reinitializer / VRF ---
    ("sol reinitialize no guard", SOL,
     S + "function reinitialize(address o) external {owner=o;} }",
     ("unprotected-initialize",)),
    ("sol reinitializer(2) no auth sets owner", SOL,
     S + "function initializeV2(address o) external reinitializer(2)"
         "{owner=o;} }",
     ("unprotected-initialize", "unguarded-sensitive-write")),
    ("sol empty local reinitializer modifier", SOL,
     S + "modifier reinitializer(uint256 v){_;} "
         "function initializeV2(address o) external reinitializer(2)"
         "{owner=o;} }",
     ("unprotected-initialize",)),
    ("sol vrf fulfill open", SOL,
     S + "address public coordinator; "
         "function fulfillRandomWords(uint256 id, uint256[] calldata w)"
         " external { bal[msg.sender] += w[0]; total += w[0]; } }",
     ("vrf-callback",)),
    ("sol rawFulfillRandomWords open", SOL,
     S + "function rawFulfillRandomWords(uint256 id,"
         " uint256[] calldata w) external { owner = msg.sender; } }",
     ("vrf-callback", "unguarded-sensitive-write")),
    # --- signature binding ---
    ("sol nonce never consumed", SOL,
     S + "mapping(address=>uint256) public nonces; "
         "function claim(uint256 a,uint8 v,bytes32 r,bytes32 s) external {"
         " bytes32 h = keccak256(abi.encode(msg.sender, a,"
         "  nonces[msg.sender]));"
         " address signer = ecrecover(h, v, r, s);"
         " require(signer == owner); bal[msg.sender] += a; total += a; } }",
     ("signature-nonce-not-consumed", "signature-replay")),
    ("sol amount not in hash", SOL,
     S + "mapping(address=>uint256) public nonces; "
         "function claim(uint256 amount,uint8 v,bytes32 r,bytes32 s)"
         " external {"
         " bytes32 h = keccak256(abi.encode(msg.sender,"
         "  nonces[msg.sender]++));"
         " address signer = ecrecover(h, v, r, s);"
         " require(signer == owner); bal[msg.sender] += amount;"
         " total += amount; } }",
     ("signature-amount-not-bound",)),
    ("sol permit no deadline", SOL,
     S + "mapping(address=>uint256) public nonces;"
         "mapping(address=>mapping(address=>uint256)) public allowance; "
         "function permit(address o,address sp,uint256 value,"
         " uint8 v,bytes32 r,bytes32 s) external {"
         " bytes32 h = keccak256(abi.encode(o, sp, value,"
         "  nonces[o]++));"
         " address signer = ecrecover(h, v, r, s);"
         " require(signer == o); allowance[o][sp] = value; } }",
     ("permit-no-deadline",)),
    # --- pause var mismatch ---
    ("sol pause var mismatch", SOL,
     S + "bool public paused; bool public isPaused; " + GUARD +
     "function pause() external onlyOwner { paused = true; } "
     "function withdraw() external { require(!isPaused);"
     " uint256 a = bal[msg.sender]; bal[msg.sender] = 0;"
     " payable(msg.sender).transfer(a); } }",
     ("pause-var-mismatch", "pause-bypass")),
    # --- helper write propagation ---
    ("sol fee via internal helper", SOL,
     S + "function _setFee(uint256 f) internal { fee = f; } "
         "function setFee(uint256 f) external { _setFee(f); } }",
     ("unguarded-sensitive-write", "paired-setter")),
    ("sol role via internal helper", SOL,
     S + "mapping(address=>bool) public admins; "
         "function _grant(address u) internal { admins[u] = true; } "
         "function grant(address u) external { _grant(u); } }",
     ("role-bypass", "unguarded-sensitive-write")),
    # --- conditional guard helper ---
    ("sol conditional guard helper call", SOL,
     S + GUARD +
     "function _check() internal view { require(msg.sender == owner); } "
     "function setFee(uint256 f) external {"
     " if (f > 100) { _check(); } require(f <= 1000); fee = f; } }",
     ("unguarded-sensitive-write", "paired-setter")),
    ("sol conditional guard in helper", SOL,
     S + "bool public strict; "
         "function _check() internal view {"
         " if (strict) { require(msg.sender == owner); } } "
         "function setFee(uint256 f) external { _check();"
         " require(f <= 1000); fee = f; } }",
     ("unguarded-sensitive-write", "paired-setter")),
    ("sol guard or-condition", SOL,
     S + "bool public open; "
         "function setFee(uint256 f) external {"
         " require(msg.sender == owner || open);"
         " require(f <= 1000); fee = f; } }",
     ("unguarded-sensitive-write", "paired-setter")),
]

SAFE = [
    ("sol onlyRole nested roles", SOL,
     S + "mapping(bytes32=>mapping(address=>bool)) public roles; "
         "bytes32 public constant MINTER = keccak256(\"MINTER\"); "
         "modifier onlyRole(bytes32 r){require(roles[r][msg.sender]);_;} "
         "function mint(address to,uint256 a) external onlyRole(MINTER)"
         "{require(total+a<=1000); total+=a; bal[to]+=a;} }"),
    ("sol onlyOwner(owner) param vs stored", SOL,
     S + "modifier onlyOwner(address who){require(msg.sender==who);_;} "
         "function setFee(uint256 f) external onlyOwner(owner)"
         "{require(f<=1000);fee=f;} }"),
    ("sol oracle helper checks staleness", SOL,
     S + "interface F{function latestRoundData() external view returns"
         "(uint80,int256,uint256,uint256,uint80);} F feed; "
         "function _checkStale(uint256 ts) internal view {"
         " require(ts != 0 && block.timestamp - ts <= 3600); } "
         "function price() external view returns(int256) {"
         " (,int256 p,,uint256 ts,) = feed.latestRoundData();"
         " _checkStale(ts); return p; } }"),
    ("sol oracle free var staleness", SOL,
     S + "interface F{function latestRoundData() external view returns"
         "(uint80,int256,uint256,uint256,uint80);} F feed; "
         "function price() external view returns(int256) {"
         " (,int256 p,,uint256 lastUpdate,) = feed.latestRoundData();"
         " require(lastUpdate > 0 &&"
         "  block.timestamp - lastUpdate <= 3600); return p; } }"),
    ("sol initialize onlyOwner", SOL,
     S + GUARD +
     "function initialize(address o) external onlyOwner { owner = o; } }"),
    ("sol initialize flag variant", SOL,
     S + "bool public setupDone; "
         "function initialize(address o) external {"
         " require(!setupDone); setupDone = true; owner = o; } }"),
    ("sol reinitialize onlyOwner reinitializer", SOL,
     S + GUARD +
     "function initializeV2(address o) external onlyOwner"
     " reinitializer(2) { owner = o; } }"),
    ("sol vrf internal fulfill", SOL,
     S + "function fulfillRandomWords(uint256 id,"
         " uint256[] calldata w) internal { bal[owner] += w[0]; } }"),
    ("sol vrf coordinator checked", SOL,
     S + "address public coordinator; "
         "function rawFulfillRandomWords(uint256 id,"
         " uint256[] calldata w) external {"
         " require(msg.sender == coordinator); bal[owner] += w[0]; } }"),
    ("sol signature nonce consumed amount bound", SOL,
     S + "mapping(address=>uint256) public nonces; "
         "function claim(uint256 amount,uint256 deadline,"
         " uint8 v,bytes32 r,bytes32 s) external {"
         " require(block.timestamp <= deadline);"
         " bytes32 h = keccak256(abi.encode(msg.sender, amount,"
         "  nonces[msg.sender]++, deadline));"
         " address signer = ecrecover(h, v, r, s);"
         " require(signer == owner); bal[msg.sender] += amount; } }"),
    ("sol permit with deadline", SOL,
     S + "mapping(address=>uint256) public nonces;"
         "mapping(address=>mapping(address=>uint256)) public allowance; "
         "function permit(address o,address sp,uint256 value,"
         " uint256 deadline,uint8 v,bytes32 r,bytes32 s) external {"
         " require(block.timestamp <= deadline);"
         " bytes32 h = keccak256(abi.encode(o, sp, value,"
         "  nonces[o]++, deadline));"
         " address signer = ecrecover(h, v, r, s);"
         " require(signer == o); allowance[o][sp] = value; } }"),
    ("sol pause var matches", SOL,
     S + "bool public isPaused; " + GUARD +
     "function pause() external onlyOwner { isPaused = true; } "
     "function withdraw() external { require(!isPaused);"
     " uint256 a = bal[msg.sender]; bal[msg.sender] = 0;"
     " payable(msg.sender).transfer(a); } }"),
    ("sol weth deposit supply via helper", SOL,
     P + "contract WETH { uint256 public _totalSupply;"
         " mapping(address=>uint256) public bal;"
         " function _mint(address to,uint256 a) internal {"
         "  _totalSupply += a; bal[to] += a; }"
         " function deposit() public payable {"
         "  _mint(msg.sender, msg.value); }"
         " function bridgeBurn(uint256 a) external onlyOwner {"
         "  _totalSupply -= a; }"
         " modifier onlyOwner(){require(msg.sender==owner);_;} "
         "address public owner; }"),
    ("sol fee helper guarded caller", SOL,
     S + GUARD +
     "function _setFee(uint256 f) internal { fee = f; } "
     "function setFee(uint256 f) external onlyOwner {"
     " require(f <= 1000); _setFee(f); } }"),
    ("sol guard helper unconditional", SOL,
     S + "function _check() internal view {"
         " require(msg.sender == owner); } "
         "function setFee(uint256 f) external { _check();"
         " require(f <= 1000); fee = f; } }"),
    ("soroban stored admin require_auth", RUST,
     "use soroban_sdk::{contract,contractimpl,Address,Env};"
     "#[contract] pub struct C; #[contractimpl] impl C{"
     " pub fn set_fee(env:Env, fee:u32){"
     "  let admin: Address = env.storage().instance()"
     "   .get(&symbol_short!(\"admin\")).unwrap();"
     "  admin.require_auth();"
     "  env.storage().instance().set(&symbol_short!(\"fee\"),&fee); } }"),
    ("soroban init has once", RUST,
     "use soroban_sdk::{contract,contractimpl,Address,Env};"
     "#[contract] pub struct C; #[contractimpl] impl C{"
     " pub fn initialize(env:Env, admin:Address){"
     "  if env.storage().instance().has(&symbol_short!(\"admin\")) {"
     "   panic!(\"already\"); }"
     "  env.storage().instance().set(&symbol_short!(\"admin\"),&admin);"
     " } }"),
    ("cosmwasm stored admin check", RUST,
     "use cosmwasm_std::{DepsMut,MessageInfo,Response,StdResult};"
     "pub fn execute_set_fee(deps:DepsMut, info:MessageInfo,"
     " fee:u64) -> StdResult<Response> {"
     " let cfg = CONFIG.load(deps.storage)?;"
     " if info.sender != cfg.admin {"
     "  return Err(StdError::generic_err(\"x\")); }"
     " CONFIG.update(deps.storage, |mut c| { c.fee = fee; Ok(c) })?;"
     " Ok(Response::new()) }"),
    ("tact ctx.sender real", TON,
     "contract Jetton { owner: Address; fee: Int;"
     " receive(msg: SetFee) { require(ctx.sender == self.owner, \"no\");"
     "  self.fee = msg.fee; } }"),
    ("sui own coin withdraw", MOVE,
     "module a::m { public entry fun withdraw(coin: &mut Coin<T>,"
     " amount: u64, ctx: &mut TxContext) {"
     "  let c = coin::split(coin, amount, ctx);"
     "  transfer::public_transfer(c, tx_context::sender(ctx)); } }"),
    ("sui real cap guarded", MOVE,
     "module a::m { public struct AdminCap has key { id: UID }"
     " public struct Pool has key { id: UID, fee: u64 }"
     " public entry fun set_fee(_: &AdminCap, pool: &mut Pool, fee: u64)"
     " { pool.fee = fee; }"
     " fun init(ctx: &mut TxContext) {"
     "  transfer::transfer(AdminCap { id: object::new(ctx) },"
     "   tx_context::sender(ctx)); } }"),
    ("aptos cap resource at signer", APTOS,
     "module 0xabc::m { struct AdminCap has key { }"
     " struct State has key { fee: u64 }"
     " public entry fun set_fee(admin: &signer, fee: u64)"
     " acquires State {"
     "  assert!(exists<AdminCap>(signer::address_of(admin)), 1);"
     "  borrow_global_mut<State>(@0xabc).fee = fee; } }"),
    ("anchor close to bound authority", RUST,
     "use anchor_lang::prelude::*; #[program] pub mod p { use super::*;"
     " pub fn close_vault(ctx: Context<CloseVault>) -> Result<()> { Ok(()) } }"
     "#[derive(Accounts)] pub struct CloseVault<'info> {"
     " #[account(mut, close = authority, has_one = authority)]"
     " pub vault: Account<'info, Vault>,"
     " pub authority: Signer<'info> }"
     "#[account] pub struct Vault { pub authority: Pubkey }"),
    ("anchor checked_add", RUST,
     "use anchor_lang::prelude::*; #[program] pub mod p { use super::*;"
     " pub fn credit(ctx: Context<Cred>, amount: u64) -> Result<()> {"
     "  let s = &mut ctx.accounts.state;"
     "  s.total = s.total.checked_add(amount).unwrap(); Ok(()) } }"
     "#[derive(Accounts)] pub struct Cred<'info> {"
     " #[account(mut)] pub state: Account<'info, State> }"
     "#[account] pub struct State { pub total: u64 }"),
]


class MiniCorpus(unittest.TestCase):
    def test_vulnerable_detected(self):
        missed = []
        for name, fn, src, expected in VULN:
            findings = deep_ids(fn, src)
            got = [f["id"] for f in findings]
            if not any(any(e in g for g in got) for e in expected):
                missed.append((name, got))
        self.assertEqual(missed, [],
                         f"{len(VULN) - len(missed)}/{len(VULN)} detected")

    def test_safe_no_high_or_critical(self):
        bad = []
        for name, fn, src in SAFE:
            findings = deep_ids(fn, src)
            hits = [(f["id"], f["severity"]) for f in findings
                    if f["severity"] in ("high", "critical")]
            if hits:
                bad.append((name, hits))
        self.assertEqual(bad, [],
                         f"{len(SAFE) - len(bad)}/{len(SAFE)} clean")

    def test_every_new_finding_has_fix(self):
        for name, fn, src, _e in VULN:
            for f in deep_ids(fn, src):
                self.assertTrue(f["fix"].strip(), (name, f["id"]))
                self.assertTrue(f["why"].strip(), (name, f["id"]))


def _probe(src):
    findings, _meta = deep_audit.deep_audit(src)
    return cockroach_agent.probe_source(src, findings)


class CockroachAudit4(unittest.TestCase):
    def test_override_picks_correct_function(self):
        # Base guarded mint first, derived override unguarded second:
        # the finding points at the override; verdict must be about it.
        src = (P + "contract Base{address public owner;"
               "uint256 public total;"
               "modifier onlyOwner(){require(msg.sender==owner);_;} "
               "function mint(uint256 a) public virtual onlyOwner"
               "{require(total+a<=1000); total+=a;} }\n"
               "contract Child is Base{"
               "function mint(uint256 a) public override {total+=a;} }\n")
        out = _probe(src)
        hits = [r for r in out["results"] if r["family"] == "mint"]
        self.assertTrue(any(r["verdict"] == "confirmed" for r in hits),
                        hits)

    def test_allowance_wrong_spender_confirmed(self):
        src = (S + "mapping(address=>mapping(address=>uint256))"
               " public allowance; "
               "function transferFrom(address from,address to,uint256 a)"
               " external returns(bool){"
               "require(allowance[from][from]>=a);"
               "allowance[from][from]-=a;bal[from]-=a;bal[to]+=a;"
               "return true;} }")
        out = _probe(src)
        hits = [r for r in out["results"] if r["family"] == "allowance"]
        self.assertTrue(any(r["verdict"] == "confirmed" for r in hits),
                        hits)

    def test_init_flag_never_set_confirmed(self):
        src = (S + "bool public initialized; "
               "function initialize(address o) external {"
               "require(!initialized); owner=o;} }")
        out = _probe(src)
        hits = [r for r in out["results"] if r["family"] == "initialize"]
        self.assertTrue(any(r["verdict"] == "confirmed" for r in hits),
                        hits)

    def test_oracle_helper_blocked(self):
        src = [s for n, _f, s in SAFE
               if n == "sol oracle helper checks staleness"][0]
        out = _probe(src)
        hits = [r for r in out["results"] if r["family"] == "oracle"]
        self.assertTrue(hits, out["summary"])
        self.assertTrue(all(r["verdict"] == "blocked" for r in hits),
                        hits)


class CpuBounds(unittest.TestCase):
    def test_match_not_quadratic_on_nested_contracts(self):
        # Many contract keywords nested in one unclosed body: each
        # _match used to rescan to EOF.
        src = P + "".join(
            f"contract C{i} {{ function f{i}() external {{ }} "
            for i in range(3000))
        t0 = time.process_time()
        _f, meta = deep_audit.deep_audit(src)
        self.assertLess(time.process_time() - t0, 15.0)  # loose: catches quadratic, not CI load
        self.assertIn("functions_analyzed", meta)

    def test_function_cap_labels_partial(self):
        src = P + "contract T{uint256 public fee;\n" + "".join(
            f"function f{i}() external {{ fee = {i}; }}\n"
            for i in range(deep_audit.MAX_FUNCTIONS_ANALYZED + 500)) + "}"
        _f, meta = deep_audit.deep_audit(src)
        self.assertTrue(meta.get("partial"), meta.get("functions_analyzed"))
        self.assertGreater(meta.get("functions_skipped", 0), 0)
        self.assertIn("partial", meta.get("coverage", ""))

    def test_deadline_cooperative(self):
        src = P + "contract T{uint256 public fee;\n" + "".join(
            f"function f{i}() external {{ fee = {i}; }}\n"
            for i in range(3000)) + "}"
        _f, meta = deep_audit.deep_audit(
            src, deadline=time.monotonic() - 1)
        self.assertTrue(meta.get("partial"), meta)


if __name__ == "__main__":
    unittest.main()
