"""Phase-2 regression tests (2026-12-31 holdout misses):
logic/accounting + arbitrary-call + signature detectors, and
score precision on safe controls (WETH/DAI shapes)."""
import unittest

import app

HEAD = "pragma solidity 0.8.24;\n"


def ids(r):
    return {f["id"] for f in r["findings"]}


def sev(r, fid):
    return [f["severity"] for f in r["findings"] if f["id"] == fid]


class ArbitraryCall(unittest.TestCase):
    def test_route_execute_flagged(self):
        r = app.scan_solidity(HEAD + """
contract Z { struct Step { address target; bytes data; }
  function execute(Step[] calldata steps) external {
    for (uint i = 0; i < steps.length; i++) {
      (bool ok, ) = steps[i].target.call(steps[i].data);
      require(ok);
    } } }""")
        self.assertIn("deep-arbitrary-call", ids(r))

    def test_guarded_execute_clean(self):
        r = app.scan_solidity(HEAD + """
contract Z { address public owner;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function execute(address target, bytes calldata data)
      external onlyOwner {
    (bool ok, ) = target.call(data); require(ok);
  } }""")
        self.assertNotIn("deep-arbitrary-call", ids(r))

    def test_allowlisted_target_clean(self):
        r = app.scan_solidity(HEAD + """
contract Z { mapping(address => bool) public allowedTarget;
  function execute(address target, bytes calldata data) external {
    require(allowedTarget[target], "target");
    (bool ok, ) = target.call(data); require(ok);
  } }""")
        self.assertNotIn("deep-arbitrary-call", ids(r))


class AllowanceSpend(unittest.TestCase):
    def test_buy_for_victim_flagged(self):
        r = app.scan_solidity(HEAD + """
interface T { function transferFrom(address, address, uint256)
  external returns (bool); }
contract B { T public token;
  function buyFor(address user, uint256 amt) external {
    token.transferFrom(user, msg.sender, amt);
  } }""")
        self.assertIn("deep-allowance-spend-third-party", ids(r))

    def test_own_funds_clean(self):
        r = app.scan_solidity(HEAD + """
interface T { function transferFrom(address, address, uint256)
  external returns (bool); }
contract B { T public token;
  function buy(uint256 amt) external {
    token.transferFrom(msg.sender, address(this), amt);
  } }""")
        self.assertNotIn("deep-allowance-spend-third-party", ids(r))


class AdminNamed(unittest.TestCase):
    def test_buy_by_admin_flagged(self):
        r = app.scan_solidity(HEAD + """
contract M { uint256 public price;
  function buyBYAdmin(address to, uint256 amt) external payable {
    price = amt;
  } }""")
        self.assertIn("deep-admin-function-unguarded", ids(r))

    def test_set_trusted_forwarder_critical(self):
        r = app.scan_solidity(HEAD + """
contract C { address public trustedForwarder;
  function setTrustedForwarder(address f) external {
    trustedForwarder = f;
  } }""")
        self.assertEqual(
            sev(r, "deep-unguarded-sensitive-write"), ["critical"])

    def test_bare_set_address_flagged(self):
        r = app.scan_solidity(HEAD + """
contract P { address public token;
  function set(address t) external { token = t; } }""")
        self.assertIn("deep-config-setter-unguarded", ids(r))

    def test_guarded_setter_clean(self):
        r = app.scan_solidity(HEAD + """
contract P { address public owner; address public token;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function setToken(address t) external onlyOwner { token = t; } }""")
        self.assertNotIn("deep-config-setter-unguarded", ids(r))
        self.assertNotIn("deep-admin-function-unguarded", ids(r))


class Accounting(unittest.TestCase):
    def test_vault_share_inflation_flagged(self):
        r = app.scan_solidity(HEAD + """
interface T { function balanceOf(address) external view
  returns (uint256); }
contract V { T public asset; uint256 public totalSupply;
  mapping(address => uint256) public shares;
  function deposit(uint256 assets) external returns (uint256 s) {
    s = assets * totalSupply / asset.balanceOf(address(this));
    shares[msg.sender] += s; totalSupply += s;
  } }""")
        self.assertIn("deep-vault-share-inflation", ids(r))

    def test_withdraw_no_burn_flagged(self):
        r = app.scan_solidity(HEAD + """
interface T { function transfer(address, uint256) external
  returns (bool); }
contract V { T public token;
  mapping(address => uint256) public shares;
  function withdrawInvestment(uint256 amt) external {
    token.transfer(msg.sender, amt);
  } }""")
        self.assertIn("deep-withdraw-no-share-burn", ids(r))

    def test_withdraw_burns_clean(self):
        r = app.scan_solidity(HEAD + """
interface T { function transfer(address, uint256) external
  returns (bool); }
contract V { T public token;
  mapping(address => uint256) public shares;
  function withdraw(uint256 amt) external {
    shares[msg.sender] -= amt;
    token.transfer(msg.sender, amt);
  } }""")
        self.assertNotIn("deep-withdraw-no-share-burn", ids(r))


class Signature(unittest.TestCase):
    def test_permit_token_not_confirmed(self):
        r = app.scan_solidity(HEAD + """
interface T { function permit(address, address, uint256, uint256,
    uint8, bytes32, bytes32) external;
  function transferFrom(address, address, uint256) external
    returns (bool); }
contract R {
  function pull(address token, address owner, uint256 amt,
      uint256 dl, uint8 v, bytes32 r, bytes32 s) external {
    T(token).permit(owner, address(this), amt, dl, v, r, s);
    T(token).transferFrom(owner, msg.sender, amt);
  } }""")
        self.assertIn("deep-permit-token-not-confirmed", ids(r))

    def test_dai_style_permit_no_critical(self):
        # DAI shape: holder == ecrecover(...) inline (reversed
        # comparison) was a critical FP in the holdout.
        r = app.scan_solidity(HEAD + """
contract D { mapping(address => uint256) public nonces;
  mapping(address => mapping(address => uint256)) public allowance;
  bytes32 public DOMAIN_SEPARATOR;
  function permit(address holder, address spender, uint256 value,
      uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
    require(block.timestamp <= deadline);
    bytes32 hash = keccak256(abi.encode(DOMAIN_SEPARATOR, holder,
        spender, value, nonces[holder]++, deadline));
    require(holder == ecrecover(hash, v, r, s));
    allowance[holder][spender] = value;
  } }""")
        self.assertNotIn("deep-signature-signer-bypass", ids(r))
        self.assertFalse([f for f in r["findings"]
                          if f["severity"] in ("critical", "high")])
        self.assertGreaterEqual(r["score"], 90)


class Precision(unittest.TestCase):
    def test_weth_like_not_d_grade(self):
        r = app.scan_solidity("pragma solidity 0.4.19;\n" + """
contract W { mapping(address => uint256) public balanceOf;
  function deposit() public payable {
    balanceOf[msg.sender] += msg.value;
  }
  function withdraw(uint256 wad) public {
    require(balanceOf[msg.sender] >= wad);
    balanceOf[msg.sender] -= wad;
    msg.sender.transfer(wad);
  } }""")
        self.assertEqual(sev(r, "old-solidity"), ["medium"])
        self.assertGreaterEqual(r["score"], 75)

    def test_old_solidity_safemath_low(self):
        r = app.scan_solidity("pragma solidity 0.5.17;\n" + """
contract W { using SafeMath for uint256; uint256 public x;
  function f(uint256 a) public { x = x.add(a); } }""")
        self.assertEqual(sev(r, "old-solidity"), ["low"])


if __name__ == "__main__":
    unittest.main()
