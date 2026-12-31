"""Holdout #6 miss-class fixes: general detectors, no incident
names/addresses. Each vuln shape has a safe counterpart."""
import unittest

import app

HEAD = "pragma solidity 0.8.24;\n"
IERC20 = ("interface IERC20 { function transfer(address,uint) "
          "external returns (bool); function approve(address,uint) "
          "external returns (bool); }")


def ids(r):
    return {f["id"] for f in r["findings"]}


def sev(r, fid):
    return [f["severity"] for f in r["findings"] if f["id"] == fid]


class ReentrancyStateAfterCall(unittest.TestCase):
    VULN = HEAD + """
contract V { mapping(address=>uint) public debt;
  mapping(address=>uint) public collateral; IERC20 token;
  function borrow(uint amount) external {
    require(collateral[msg.sender] >= amount);
    token.transfer(msg.sender, amount);
    debt[msg.sender] += amount; }
  function withdrawCollateral(uint amount) external {
    collateral[msg.sender] -= amount;
    token.transfer(msg.sender, amount); } }
""" + IERC20
    SAFE = HEAD + """
contract V { mapping(address=>uint) public balances; bool locked;
  modifier nonReentrant() { require(!locked); locked = true; _;
    locked = false; }
  function withdraw(uint amt) external nonReentrant {
    require(balances[msg.sender] >= amt);
    balances[msg.sender] -= amt;
    (bool ok,) = msg.sender.call{value: amt}(""); require(ok); } }
"""

    def test_token_out_then_debt_write_high(self):
        r = app.scan_solidity(self.VULN)
        self.assertIn("deep-reentrancy-cei", ids(r))
        self.assertIn("high", sev(r, "deep-reentrancy-cei"))

    def test_cross_function_shared_state(self):
        r = app.scan_solidity(self.VULN)
        self.assertIn("deep-cross-function-reentrancy", ids(r))

    def test_cei_safe_clean(self):
        r = app.scan_solidity(self.SAFE)
        self.assertNotIn("deep-reentrancy-cei", ids(r))
        self.assertNotIn("deep-cross-function-reentrancy", ids(r))

    def test_guard_asymmetry_cross_function(self):
        src = HEAD + """
contract V { mapping(address=>uint) public balances; bool locked;
  modifier nonReentrant() { require(!locked); locked = true; _;
    locked = false; }
  function withdraw(uint amt) external nonReentrant {
    (bool ok,) = msg.sender.call{value: amt}(""); require(ok);
    balances[msg.sender] -= amt; }
  function claim(uint amt) external {
    balances[msg.sender] -= amt;
    (bool ok,) = msg.sender.call{value: amt}(""); require(ok); } }
"""
        r = app.scan_solidity(src)
        self.assertIn("deep-cross-function-reentrancy", ids(r))


class ClaimAmountUnbound(unittest.TestCase):
    def test_unbound_critical(self):
        src = HEAD + """
contract D { IERC20 token; mapping(address=>bool) claimed;
  function claim(uint256 amount) external {
    require(!claimed[msg.sender]); claimed[msg.sender] = true;
    token.transfer(msg.sender, amount); } }
""" + IERC20
        r = app.scan_solidity(src)
        self.assertIn("deep-claim-amount-unbound", ids(r))
        self.assertIn("critical", sev(r, "deep-claim-amount-unbound"))

    def test_proof_not_binding_amount(self):
        src = HEAD + """
contract D { IERC20 token; bytes32 root;
  function claim(uint256 amount, bytes32[] calldata proof) external {
    bytes32 leaf = keccak256(abi.encodePacked(msg.sender));
    require(MerkleProof.verify(proof, root, leaf));
    token.transfer(msg.sender, amount); } }
""" + IERC20
        self.assertIn("deep-claim-proof-not-bound",
                      ids(app.scan_solidity(src)))

    def test_recorded_balance_safe(self):
        src = HEAD + """
contract D { IERC20 token; mapping(address=>uint) claimable;
  function claim(uint256 amount) external {
    require(amount <= claimable[msg.sender]);
    claimable[msg.sender] -= amount;
    token.transfer(msg.sender, amount); } }
""" + IERC20
        r = app.scan_solidity(src)
        self.assertNotIn("deep-claim-amount-unbound", ids(r))
        self.assertNotIn("deep-claim-proof-not-bound", ids(r))

    def test_proof_binding_amount_safe(self):
        src = HEAD + """
contract D { IERC20 token; bytes32 root;
  mapping(address=>bool) claimed;
  function claim(uint256 amount, bytes32[] calldata proof) external {
    require(!claimed[msg.sender]); claimed[msg.sender] = true;
    bytes32 leaf = keccak256(abi.encodePacked(msg.sender, amount));
    require(MerkleProof.verify(proof, root, leaf));
    token.transfer(msg.sender, amount); } }
""" + IERC20
        r = app.scan_solidity(src)
        self.assertNotIn("deep-claim-amount-unbound", ids(r))
        self.assertNotIn("deep-claim-proof-not-bound", ids(r))


class RouterTarget(unittest.TestCase):
    VULN = HEAD + """
contract Facet { struct SwapData { address callTo; address approveTo;
    bytes callData; uint amount; } IERC20 token;
  function swap(SwapData calldata d) external {
    token.approve(d.approveTo, d.amount);
    (bool ok,) = d.callTo.call(d.callData); require(ok); } }
""" + IERC20
    SAFE = HEAD + """
contract Facet { struct SwapData { address callTo; address approveTo;
    bytes callData; uint amount; } IERC20 token;
  mapping(address=>bool) allowedTarget;
  function swap(SwapData calldata d) external {
    require(allowedTarget[d.callTo]);
    require(allowedTarget[d.approveTo]);
    token.approve(d.approveTo, d.amount);
    (bool ok,) = d.callTo.call(d.callData); require(ok); } }
""" + IERC20

    def test_facet_target_flagged(self):
        r = app.scan_solidity(self.VULN)
        self.assertTrue(ids(r) & {"deep-router-target-unvalidated",
                                  "deep-arbitrary-call"})
        self.assertLess(r["score"], 75)

    def test_allowlisted_router_clean(self):
        r = app.scan_solidity(self.SAFE)
        self.assertNotIn("deep-router-target-unvalidated", ids(r))
        self.assertNotIn("deep-arbitrary-call", ids(r))
        self.assertNotIn("ast-taint-arbitrary-call", ids(r))

    def test_approve_only_router(self):
        src = HEAD + """
contract Router { IERC20 token;
  function route(address spender, uint amount) external {
    token.approve(spender, amount); } }
""" + IERC20
        self.assertIn("deep-router-target-unvalidated",
                      ids(app.scan_solidity(src)))


class SpotOracleAndPnl(unittest.TestCase):
    def test_spot_borrow(self):
        src = HEAD + """
contract L { IPair pair; mapping(address=>uint) collateral;
  mapping(address=>uint) debt;
  function borrow(uint amount) external {
    (uint r0, uint r1,) = pair.getReserves();
    uint price = r1 * 1e18 / r0;
    require(collateral[msg.sender] * price >= amount);
    debt[msg.sender] += amount; } }
interface IPair { function getReserves() external view
  returns (uint,uint,uint); }
"""
        self.assertIn("deep-spot-oracle-in-borrow-path",
                      ids(app.scan_solidity(src)))

    def test_chainlink_borrow_clean(self):
        src = HEAD + """
contract L { IFeed feed; mapping(address=>uint) collateral;
  mapping(address=>uint) debt;
  function borrow(uint amount) external {
    (, int price,, uint updatedAt,) = feed.latestRoundData();
    require(price > 0 && block.timestamp - updatedAt <= 3600);
    require(collateral[msg.sender] * uint(price) >= amount);
    debt[msg.sender] += amount; } }
interface IFeed { function latestRoundData() external view
  returns (uint80,int,uint,uint,uint80); }
"""
        self.assertNotIn("deep-spot-oracle-in-borrow-path",
                         ids(app.scan_solidity(src)))

    def test_share_price_pnl(self):
        src = HEAD + """
contract Vault {
  function getAum() public view returns (uint) { return 0; }
  function getGlobalShortPnl() public view returns (int) { return 0; }
  function buyShares(uint amount) external returns (uint) {
    uint aum = getAum() + uint(getGlobalShortPnl());
    uint sharePrice = aum / 1000;
    return amount / sharePrice; } }
"""
        self.assertIn("deep-share-price-unrealized-pnl",
                      ids(app.scan_solidity(src)))


class ChainShapes(unittest.TestCase):
    def test_move_as_rust_rerouted_and_amount_unbound(self):
        src = ("module vault::pool { struct Pool has key, store "
               "{ id: UID, balance: Balance<COIN> } "
               "public entry fun claim(pool: &mut Pool, amount: u64, "
               "ctx: &mut TxContext) { let c = coin::take("
               "&mut pool.balance, amount, ctx); "
               "transfer::public_transfer(c, "
               "tx_context::sender(ctx)); } }")
        r = app.scan_rust(src)
        self.assertEqual(r["kind"], "move")
        self.assertIn("deep-move-amount-unbound", ids(r))
        self.assertLess(r["score"], 75)

    def test_solidity_as_rust_rerouted(self):
        src = HEAD + """
contract Vault { function withdraw(address to, uint amt) external {
  payable(to).transfer(amt); } }
"""
        r = app.scan_rust(src)
        self.assertEqual(r["kind"], "solidity")
        self.assertLess(r["score"], 90)

    def test_ton_sender_amount_unbound(self):
        src = """
() recv_internal(int my_balance, int msg_value, cell in_msg_full,
                 slice in_msg_body) impure {
  slice sender_address =
    in_msg_full.begin_parse().load_msg_addr();
  int op = in_msg_body~load_uint(32);
  if (op == op::swap) {
    int amount_in = in_msg_body~load_coins();
    var msg = begin_cell().store_uint(0x18, 6)
      .store_slice(sender_address).store_coins(amount_in * 2);
    send_raw_message(msg.end_cell(), 1); }
}
"""
        r = app.scan_ton_source(src)
        self.assertIn("deep-ton-sender-amount-unbound", ids(r))

    def test_soroban_amount_unbound(self):
        src = ("use soroban_sdk::{contract, contractimpl, Address, "
               "Env};\n#[contract] pub struct C;\n"
               "#[contractimpl] impl C { pub fn claim(env: Env, "
               "recipient: Address, amount: i128) { "
               "recipient.require_auth(); "
               "token.transfer(&env.current_contract_address(), "
               "&recipient, &amount); } }")
        r = app.scan_rust(src)
        self.assertEqual(r["kind"], "soroban_source")
        self.assertIn("deep-soroban-amount-unbound", ids(r))

    def test_zcash_transparent_value_and_coverage(self):
        src = "\n".join(
            "fn f%d(value_balance: i64, amount: u64) -> i64 { "
            "let mut value_balance = value_balance; "
            "value_balance += amount as i64; value_balance }" % i
            for i in range(25))
        r = app.scan_zcash_source(src)
        self.assertIn("deep-zec-transparent-value-unchecked", ids(r))
        self.assertIn("coverage-unverified", ids(r))
        self.assertLessEqual(r["score"], 74)

    def test_unknown_kind_never_a(self):
        r = app.summarize("bogus_kind", [], {})
        self.assertLessEqual(r["score"], 74)
        self.assertNotEqual(r["grade"], "A")

    def test_pattern_only_source_never_a(self):
        r = app.summarize("zcash_source", [],
                          {"lines": 200, "zcash": True})
        self.assertLessEqual(r["score"], 89)


if __name__ == "__main__":
    unittest.main()
