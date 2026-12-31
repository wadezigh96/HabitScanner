"""Phase-3 regressions from fresh holdout 2 (2026-12-31):
Sentiment/Sturdy A-grade oracle misses, LendfMe ERC777, Pike proxy
shell, Socket size limit, crit/high noise gating."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402
import deep_audit  # noqa: E402

P = "pragma solidity 0.8.24;\n"


def ids(r):
    return [f["id"] for f in r["findings"]]


class OracleView(unittest.TestCase):
    def test_balancer_lp_live_balance(self):
        src = P + """
interface IVault { function getPoolTokens(bytes32 id) external view
  returns (address[] memory, uint256[] memory, uint256); }
interface IPool { function getPoolId() external view returns (bytes32);
  function getNormalizedWeights() external view returns (uint256[] memory);
  function totalSupply() external view returns (uint256); }
contract WeightedBalancerLPOracle {
  IVault vault;
  function getPrice(address token) external view returns (uint) {
    (, uint256[] memory balances,) = vault.getPoolTokens(IPool(token).getPoolId());
    uint256[] memory weights = IPool(token).getNormalizedWeights();
    uint invariant = balances[0] * weights[0];
    return invariant / IPool(token).totalSupply();
  }
}"""
        r = app.scan_solidity(src)
        self.assertIn("deep-lp-live-balance-oracle", ids(r))
        self.assertLess(r["score"], 90)

    def test_latest_answer_no_staleness(self):
        src = P + """
interface IChainlinkAggregator { function latestAnswer() external view returns (int256); }
contract SturdyOracle {
  function getAssetPrice(address asset) public view returns (uint256) {
    int256 price = IChainlinkAggregator(asset).latestAnswer();
    require(price > 0);
    return uint256(price);
  }
}"""
        r = app.scan_solidity(src)
        self.assertIn("deep-latest-answer-no-staleness", ids(r))


class Erc777(unittest.TestCase):
    def test_transfer_before_accounting(self):
        src = P + """
contract MoneyMarket {
  mapping(address => uint) public principal;
  uint public totalSupply;
  function doTransferIn(address a, address f, uint amt) internal returns (bool) { return true; }
  function supply(address asset, uint amount) public {
    doTransferIn(asset, msg.sender, amount);
    principal[msg.sender] += amount;
    totalSupply += amount;
  }
}"""
        r = app.scan_solidity(src)
        self.assertIn("deep-erc777-hook-reentrancy", ids(r))

    def test_cei_order_clean(self):
        src = P + """
contract MoneyMarket {
  mapping(address => uint) public principal;
  uint public totalSupply;
  bool locked;
  modifier nonReentrant() { require(!locked); locked = true; _; locked = false; }
  function doTransferIn(address a, address f, uint amt) internal returns (bool) { return true; }
  function supply(address asset, uint amount) public nonReentrant {
    principal[msg.sender] += amount;
    totalSupply += amount;
    doTransferIn(asset, msg.sender, amount);
  }
}"""
        r = app.scan_solidity(src)
        self.assertNotIn("deep-erc777-hook-reentrancy", ids(r))


class ProxyShell(unittest.TestCase):
    def test_shell_without_implementation_partial(self):
        src = P + """
contract ERC1967Proxy {
  bytes32 internal constant _IMPLEMENTATION_SLOT =
    0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
  fallback() external payable {
    address impl;
    assembly { impl := sload(_IMPLEMENTATION_SLOT) }
    (bool ok,) = impl.delegatecall(msg.data);
    require(ok);
  }
}"""
        r = app.scan_solidity(src)
        self.assertIn("proxy-initialize-unverified", ids(r))
        self.assertLessEqual(r["score"], 74)


class NoiseGating(unittest.TestCase):
    def test_backed_liquidity_mint_burn_not_critical(self):
        src = P + """
interface IERC20 { function transferFrom(address f, address t, uint a) external returns (bool); }
contract Pool {
  IERC20 token; uint public totalPooled; uint public fees;
  function _mint(address to, uint a) internal {}
  function _burn(address from, uint a) internal {}
  function addLiquidity(uint amount) external {
    token.transferFrom(msg.sender, address(this), amount);
    totalPooled += amount;
    _mint(msg.sender, amount);
  }
  function removeLiquidity(uint amount) external {
    _burn(msg.sender, amount);
    totalPooled -= amount;
  }
  function swap(uint amount) external { fees += amount / 100; }
}"""
        findings, _ = deep_audit.deep_audit(src)
        bad = [f for f in findings if f["severity"] in ("critical", "high")]
        self.assertEqual(bad, [])

    def test_free_mint_still_critical(self):
        src = P + """
contract T {
  function _mint(address to, uint a) internal {}
  function mint(address to, uint a) external { _mint(to, a); }
}"""
        findings, _ = deep_audit.deep_audit(src)
        self.assertIn("deep-unguarded-mint", [f["id"] for f in findings])

    def test_governance_and_self_call_guards(self):
        src = P + """
contract G {
  address public governanceAddress; uint public votingPeriod;
  function setGovernanceAddress(address g) external {
    require(msg.sender == governanceAddress);
    governanceAddress = g;
  }
  function setVotingPeriod(uint v) external {
    require(msg.sender == address(this));
    votingPeriod = v;
  }
}"""
        findings, _ = deep_audit.deep_audit(src)
        bad = [f for f in findings if f["severity"] in ("critical", "high")]
        self.assertEqual(bad, [])


class SizeLimits(unittest.TestCase):
    def test_source_cap_covers_socket_class(self):
        self.assertGreaterEqual(app.MAX_SOURCE_CHARS, 702_913)


if __name__ == "__main__":
    unittest.main()
