"""Phase-7 accounting/reentrancy + non-EVM detectors: general
shapes only, no incident names/addresses. Each vuln shape has a
safe counterpart that must not fire the new detector."""
import unittest

import app

HEAD = "pragma solidity 0.8.24;\n"
IERC20 = ("interface IERC20 { function transfer(address,uint) "
          "external returns (bool); function balanceOf(address) "
          "external view returns (uint); }")


def ids(r):
    return {f["id"] for f in r["findings"]}


class RefundBeforeAccounting(unittest.TestCase):
    VULN = HEAD + """
contract L { IERC20 token; uint public totalBorrows;
  mapping(address=>uint) public debt;
  function repayBorrowBehalf(address borrower, uint amount)
      external {
    uint excess = amount - debt[borrower];
    token.transfer(msg.sender, excess);
    totalBorrows -= debt[borrower];
    debt[borrower] = 0; }
  function redeem(uint shares) external {
    uint rate = totalBorrows / 1000;
    token.transfer(msg.sender, shares * rate); } }
""" + IERC20
    SAFE = HEAD + """
contract L { IERC20 token; uint public totalBorrows;
  mapping(address=>uint) public debt; bool locked;
  modifier nonReentrant() { require(!locked); locked = true; _;
    locked = false; }
  function repayBorrowBehalf(address borrower, uint amount)
      external nonReentrant {
    uint excess = amount - debt[borrower];
    totalBorrows -= debt[borrower];
    debt[borrower] = 0;
    token.transfer(msg.sender, excess); }
  function redeem(uint shares) external nonReentrant {
    token.transfer(msg.sender, shares); } }
""" + IERC20

    def test_refund_before_debt_update(self):
        self.assertIn("deep-refund-before-accounting",
                      ids(app.scan_solidity(self.VULN)))

    def test_accounting_first_safe(self):
        self.assertNotIn("deep-refund-before-accounting",
                         ids(app.scan_solidity(self.SAFE)))


class DuplicateRegistration(unittest.TestCase):
    def test_duplicate_pair(self):
        src = HEAD + """
contract R { address[] public pairs;
  mapping(address=>uint) public pairIndex;
  function registerPair(address pair) external {
    pairs.push(pair);
    pairIndex[pair] = pairs.length; } }
"""
        self.assertIn("deep-duplicate-registration",
                      ids(app.scan_solidity(src)))

    def test_existence_checked_safe(self):
        src = HEAD + """
contract R { address[] public pairs;
  mapping(address=>bool) public registered;
  function registerPair(address pair) external {
    require(!registered[pair]);
    registered[pair] = true;
    pairs.push(pair); } }
"""
        self.assertNotIn("deep-duplicate-registration",
                         ids(app.scan_solidity(src)))


class SettleRawBalance(unittest.TestCase):
    def test_settle_off_raw_balance(self):
        src = HEAD + """
contract S { IERC20 token;
  function settle(address user) external {
    uint owed = token.balanceOf(address(this));
    token.transfer(user, owed); } }
""" + IERC20
        self.assertIn("deep-settle-raw-balance-netting",
                      ids(app.scan_solidity(src)))

    def test_settle_off_ledger_safe(self):
        src = HEAD + """
contract S { IERC20 token;
  mapping(address=>uint) public ledger;
  function settle(address user) external {
    uint owed = ledger[user];
    ledger[user] -= owed;
    token.transfer(user, owed); } }
""" + IERC20
        self.assertNotIn("deep-settle-raw-balance-netting",
                         ids(app.scan_solidity(src)))


class RewardCheckpoint(unittest.TestCase):
    VULN = HEAD + """
contract F { IERC20 token; uint public accRewardPerShare;
  mapping(address=>uint) public amount;
  mapping(address=>uint) public rewardDebt;
  function deposit(uint amt) external {
    amount[msg.sender] += amt; }
  function claim() external {
    uint pending = accRewardPerShare * amount[msg.sender]
      - rewardDebt[msg.sender];
    token.transfer(msg.sender, pending); } }
""" + IERC20
    SAFE = HEAD + """
contract F { IERC20 token; uint public accRewardPerShare;
  mapping(address=>uint) public amount;
  mapping(address=>uint) public rewardDebt;
  function deposit(uint amt) external {
    amount[msg.sender] += amt;
    rewardDebt[msg.sender] =
      accRewardPerShare * amount[msg.sender]; }
  function claim() external {
    uint pending = accRewardPerShare * amount[msg.sender]
      - rewardDebt[msg.sender];
    rewardDebt[msg.sender] =
      accRewardPerShare * amount[msg.sender];
    token.transfer(msg.sender, pending); } }
""" + IERC20

    def test_missing_checkpoint(self):
        self.assertIn("deep-reward-checkpoint-missing",
                      ids(app.scan_solidity(self.VULN)))

    def test_checkpointed_safe(self):
        self.assertNotIn("deep-reward-checkpoint-missing",
                         ids(app.scan_solidity(self.SAFE)))


class HarvestAndCallback(unittest.TestCase):
    def test_permissionless_harvest(self):
        src = HEAD + """
contract V { IERC20 token; uint public totalAssets;
  mapping(address=>uint) public shares;
  function harvest() external {
    totalAssets = token.balanceOf(address(this));
    shares[msg.sender] += totalAssets / 100; } }
""" + IERC20
        self.assertIn("deep-permissionless-harvest-reprice",
                      ids(app.scan_solidity(src)))

    def test_guarded_harvest_safe(self):
        src = HEAD + """
contract V { IERC20 token; uint public totalAssets;
  address public owner;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function harvest() external onlyOwner {
    totalAssets = token.balanceOf(address(this)); } }
""" + IERC20
        self.assertNotIn("deep-permissionless-harvest-reprice",
                         ids(app.scan_solidity(src)))

    def test_unauthenticated_callback(self):
        src = HEAD + """
contract C { IERC20 token;
  function uniswapV3SwapCallback(int a, int b, bytes calldata d)
      external {
    (address victim, uint amt) = abi.decode(d, (address, uint));
    token.transfer(victim, amt); } }
""" + IERC20
        self.assertIn("deep-callback-caller-unvalidated",
                      ids(app.scan_solidity(src)))

    def test_authenticated_callback_safe(self):
        src = HEAD + """
contract C { IERC20 token; address public pool;
  function uniswapV3SwapCallback(int a, int b, bytes calldata d)
      external {
    require(msg.sender == pool);
    token.transfer(pool, 1); } }
""" + IERC20
        self.assertNotIn("deep-callback-caller-unvalidated",
                         ids(app.scan_solidity(src)))

    def test_selector_only_receiver_safe(self):
        src = HEAD + """
contract C {
  function onERC721Received(address, address, uint, bytes calldata)
      external pure returns (bytes4) {
    return this.onERC721Received.selector; } }
"""
        self.assertNotIn("deep-callback-caller-unvalidated",
                         ids(app.scan_solidity(src)))


class ReadonlyReentrancyPrice(unittest.TestCase):
    def test_price_view_during_callback(self):
        src = HEAD + """
contract V { IERC20 token; uint public totalShares;
  mapping(address=>uint) public balances;
  function getPrice() external view returns (uint) {
    return token.balanceOf(address(this)) / totalShares; }
  function withdraw(uint amt) external {
    token.transfer(msg.sender, amt);
    balances[msg.sender] -= amt;
    totalShares -= amt; } }
""" + IERC20
        self.assertIn("deep-readonly-reentrancy-price",
                      ids(app.scan_solidity(src)))

    def test_locked_price_view_safe(self):
        src = HEAD + """
contract V { IERC20 token; uint public totalShares; bool locked;
  mapping(address=>uint) public balances;
  function getPrice() external view returns (uint) {
    require(!locked);
    return token.balanceOf(address(this)) / totalShares; }
  function withdraw(uint amt) external {
    token.transfer(msg.sender, amt);
    balances[msg.sender] -= amt; } }
""" + IERC20
        self.assertNotIn("deep-readonly-reentrancy-price",
                         ids(app.scan_solidity(src)))


class RustChains(unittest.TestCase):
    def test_field_eq_no_reduction(self):
        src = """
pub struct U256 { pub limbs: [u64; 4] }
#[derive(PartialEq, Eq, Hash)]
pub struct Fr { pub inner: U256 }
pub const MODULUS: u64 = 7;
impl Fr { pub fn zero() -> Self { Fr { inner: U256 {
  limbs: [0; 4] } } } }
"""
        r = app.scan_rust(src)
        self.assertIn("deep-rust-field-eq-no-reduction", ids(r))
        self.assertLessEqual(r["score"], 74)

    def test_field_eq_reduced_safe(self):
        src = """
pub struct U256 { pub limbs: [u64; 4] }
#[derive(PartialEq, Eq)]
pub struct Fr { pub inner: U256 }
impl Fr {
  pub fn reduce(&self) -> U256 { self.inner }
  pub fn from_bytes(b: [u8; 32]) -> Self {
    Fr { inner: U256 { limbs: [0; 4] } } } }
"""
        self.assertNotIn("deep-rust-field-eq-no-reduction",
                         ids(app.scan_rust(src)))

    def test_oracle_ema_unbounded(self):
        src = """
pub struct State { pub oracle_price_ema: u128,
  pub last_price: u128 }
pub fn provide_liquidity(state: &mut State, leftover_a: u128,
    leftover_b: u128) {
  state.last_price = leftover_a * 1_000_000 / leftover_b; }
pub fn update_price(state: &mut State) {
  let spot = state.last_price;
  state.oracle_price_ema = (state.oracle_price_ema * 9 + spot)
    / 10; }
"""
        self.assertIn("deep-rust-oracle-ema-unbounded",
                      ids(app.scan_rust(src)))

    def test_oracle_ema_bounded_safe(self):
        src = """
pub struct State { pub oracle_price_ema: u128 }
pub fn update_price(state: &mut State, spot: u128) {
  let deviation = spot.abs_diff(state.oracle_price_ema);
  assert!(deviation <= state.oracle_price_ema / 10);
  state.oracle_price_ema = (state.oracle_price_ema * 9 + spot)
    / 10; }
"""
        self.assertNotIn("deep-rust-oracle-ema-unbounded",
                         ids(app.scan_rust(src)))

    def test_share_live_balance(self):
        src = """
pub struct Vault { pub total_shares: u64 }
pub fn deposit(vault: &mut Vault, amount: u64,
    vault_balance: u64) -> u64 {
  let shares = amount * vault.total_shares / vault_balance;
  vault.total_shares += shares; shares }
"""
        self.assertIn("deep-rust-share-price-live-balance",
                      ids(app.scan_rust(src)))

    def test_share_virtual_offset_safe(self):
        src = """
pub struct Vault { pub total_shares: u64 }
pub fn deposit(vault: &mut Vault, amount: u64,
    vault_balance: u64) -> u64 {
  let virtual_offset: u64 = 1000;
  let shares = amount * (vault.total_shares + virtual_offset)
    / (vault_balance + 1);
  vault.total_shares += shares; shares }
"""
        self.assertNotIn("deep-rust-share-price-live-balance",
                         ids(app.scan_rust(src)))

    def test_oracle_no_freshness(self):
        src = """
pub fn borrow(amount: u64) -> u64 {
  let price = oracle::get_price();
  amount * price }
"""
        self.assertIn("deep-rust-oracle-price-no-freshness",
                      ids(app.scan_rust(src)))

    def test_oracle_fresh_safe(self):
        src = """
pub fn borrow(amount: u64, clock: u64) -> u64 {
  let (price, publish_time) = oracle::get_price();
  assert!(clock - publish_time <= 60);
  amount * price }
"""
        self.assertNotIn("deep-rust-oracle-price-no-freshness",
                         ids(app.scan_rust(src)))


class MoveAndSoroban(unittest.TestCase):
    def test_move_share_live_balance(self):
        src = """
module vault::pool {
  public entry fun deposit(pool: &mut Pool, amount: u64) {
    let total_shares = pool.total_shares;
    let shares = amount * total_shares
      / balance::value(&pool.reserve);
    pool.total_shares = total_shares + shares; } }
"""
        self.assertIn("deep-move-share-price-live-balance",
                      ids(app.scan_move(src)))

    def test_soroban_debit_auth_mismatch(self):
        src = ("use soroban_sdk::{contract, contractimpl, "
               "Address, Env};\n#[contract] pub struct C;\n"
               "#[contractimpl] impl C { pub fn sweep(env: Env, "
               "from: Address, to: Address, amount: i128) { "
               "to.require_auth(); "
               "token.transfer(&from, &to, &amount); } }")
        r = app.scan_rust(src)
        self.assertEqual(r["kind"], "soroban_source")
        self.assertIn("deep-soroban-debit-auth-mismatch", ids(r))

    def test_soroban_debit_auth_safe(self):
        src = ("use soroban_sdk::{contract, contractimpl, "
               "Address, Env};\n#[contract] pub struct C;\n"
               "#[contractimpl] impl C { pub fn sweep(env: Env, "
               "from: Address, to: Address, amount: i128) { "
               "from.require_auth(); "
               "token.transfer(&from, &to, &amount); } }")
        self.assertNotIn("deep-soroban-debit-auth-mismatch",
                         ids(app.scan_rust(src)))


class BenchKillTestFixes(unittest.TestCase):
    """FP shapes from Hermes + DeepSeek kill-test, verified."""

    def test_delta_settle_safe(self):
        src = HEAD + """
contract S { IERC20 token;
  function fill(address to, uint amt) external {
    uint balBefore = token.balanceOf(address(this));
    token.transfer(to, amt);
    uint delta = token.balanceOf(address(this)) - balBefore;
    token.transfer(to, delta); } }
""" + IERC20
        self.assertNotIn("deep-settle-raw-balance-netting",
                         ids(app.scan_solidity(src)))

    def test_harvest_total_assets_sync_safe(self):
        src = HEAD + """
contract V { IERC20 token; uint public totalAssets;
  function harvest() external {
    uint profit = token.balanceOf(address(this)) - totalAssets;
    if (profit > 0) totalAssets += profit; } }
""" + IERC20
        self.assertNotIn("deep-permissionless-harvest-reprice",
                         ids(app.scan_solidity(src)))

    def test_rust_stored_total_assets_safe(self):
        src = """
pub struct Vault { pub total_shares: u64, pub total_assets: u64 }
pub fn deposit(vault: &mut Vault, amount: u64) -> u64 {
  let shares = amount * vault.total_shares / vault.total_assets;
  vault.total_shares += shares; shares }
"""
        self.assertNotIn("deep-rust-share-price-live-balance",
                         ids(app.scan_rust(src)))

    def test_soroban_admin_clawback_safe(self):
        src = ("use soroban_sdk::{contract, contractimpl, "
               "Address, Env};\n#[contract] pub struct C;\n"
               "#[contractimpl] impl C { pub fn claw(env: Env, "
               "admin: Address, from: Address, amount: i128) { "
               "admin.require_auth(); "
               "token.clawback(&from, &amount); } }")
        self.assertNotIn("deep-soroban-debit-auth-mismatch",
                         ids(app.scan_rust(src)))

    def test_idempotent_bool_registration_safe(self):
        src = HEAD + """
contract R { mapping(address=>bool) public isMarket;
  function addMarket(address m) external { isMarket[m] = true; } }
"""
        self.assertNotIn("deep-duplicate-registration",
                         ids(app.scan_solidity(src)))


if __name__ == "__main__":
    unittest.main()
