"""Phase-5 regressions from fresh logic/accounting holdout
(2026-12-31, point 5): Platypus solvency-after-payout, Hopelend/
MahaLend liquidity-index inflation, Wise pseudo-pool shares,
Onyx unvalidated oToken, ElasticSwap internal-vs-live reserves,
Jimbo rebalance slippage, Level epoch claim, same-token swap,
Velocore fee multiplier, Vyper-as-Solidity + coverage floor."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402
import deep_audit  # noqa: E402

P = "pragma solidity 0.8.24;\n"


def ids(src):
    findings, _ = deep_audit.deep_audit(src)
    return [f["id"] for f in findings]


class SolvencyAfterPayout(unittest.TestCase):
    VULN = P + """
interface IERC20 { function transfer(address t, uint a) external returns (bool); }
interface ITreasure { function isSolvent(address u, address t, bool b)
  external view returns (bool, uint); }
contract Master {
  struct User { uint amount; uint rewardDebt; }
  mapping(address => User) public userInfo;
  IERC20 lpToken; ITreasure platypusTreasure;
  function emergencyWithdraw(uint pid) public {
    User storage user = userInfo[msg.sender];
    lpToken.transfer(msg.sender, user.amount);
    user.amount = 0;
    user.rewardDebt = 0;
    (bool isSolvent,) = platypusTreasure.isSolvent(
      msg.sender, address(lpToken), true);
    require(isSolvent, "insolvent");
  }
}"""
    SAFE = P + """
interface IERC20 { function transfer(address t, uint a) external returns (bool); }
interface ITreasure { function isSolvent(address u, address t, bool b)
  external view returns (bool, uint); }
contract Master {
  struct User { uint amount; }
  mapping(address => User) public userInfo;
  IERC20 lpToken; ITreasure platypusTreasure;
  function emergencyWithdraw(uint pid) public {
    User storage user = userInfo[msg.sender];
    (bool isSolvent,) = platypusTreasure.isSolvent(
      msg.sender, address(lpToken), true);
    require(isSolvent, "insolvent");
    uint amt = user.amount;
    user.amount = 0;
    lpToken.transfer(msg.sender, amt);
  }
}"""

    def test_vuln(self):
        self.assertIn("deep-solvency-check-after-payout",
                      ids(self.VULN))

    def test_safe(self):
        self.assertNotIn("deep-solvency-check-after-payout",
                         ids(self.SAFE))
        self.assertNotIn("deep-emergency-withdraw-no-solvency",
                         ids(self.SAFE))


class LiquidityIndex(unittest.TestCase):
    VULN = P + """
library ReserveLogic {
  function cumulateToLiquidityIndex(uint totalLiquidity, uint amount)
    internal pure returns (uint) {
    return amount * 1e27 / totalLiquidity + 1e27;
  }
}
contract Pool {
  function supply(address asset, uint amount) external {
    uint idx = ReserveLogic.cumulateToLiquidityIndex(1000, amount);
    idx;
  }
}"""
    SAFE = P + """
library ReserveLogic {
  uint constant MINIMUM_LIQUIDITY = 1000;
  function cumulateToLiquidityIndex(uint totalLiquidity, uint amount)
    internal pure returns (uint) {
    require(totalLiquidity >= MINIMUM_LIQUIDITY);
    return amount * 1e27 / totalLiquidity + 1e27;
  }
}
contract Pool {
  function supply(address asset, uint amount) external {
    uint idx = ReserveLogic.cumulateToLiquidityIndex(1000, amount);
    idx;
  }
}"""

    def test_vuln(self):
        self.assertIn("deep-liquidity-index-inflation",
                      ids(self.VULN))

    def test_safe_seeded(self):
        self.assertNotIn("deep-liquidity-index-inflation",
                         ids(self.SAFE))


class PseudoPoolShares(unittest.TestCase):
    def test_vuln(self):
        src = P + """
contract Wise {
  struct Pool { uint pseudoTotalPool; uint totalDepositShares; }
  mapping(address => Pool) public lendingPoolData;
  function depositExactAmount(address poolToken, uint amount)
    external returns (uint shares) {
    Pool storage p = lendingPoolData[poolToken];
    shares = p.totalDepositShares * amount / p.pseudoTotalPool;
    p.pseudoTotalPool += amount;
    p.totalDepositShares += shares;
  }
}"""
        self.assertIn("deep-pseudo-pool-share-inflation", ids(src))


class ClaimEpoch(unittest.TestCase):
    VULN = P + """
interface IERC20 { function transfer(address t, uint a) external returns (bool); }
contract Referral {
  IERC20 token; mapping(uint => uint) public rewardPerEpoch;
  function claimMultiple(uint[] calldata epoches, address to) external {
    uint total;
    for (uint i = 0; i < epoches.length; i++) {
      total += rewardPerEpoch[epoches[i]];
    }
    token.transfer(to, total);
  }
}"""
    SAFE = P + """
interface IERC20 { function transfer(address t, uint a) external returns (bool); }
contract Referral {
  IERC20 token; mapping(uint => uint) public rewardPerEpoch;
  mapping(uint => mapping(address => bool)) public claimed;
  function claimMultiple(uint[] calldata epoches, address to) external {
    uint total;
    for (uint i = 0; i < epoches.length; i++) {
      require(!claimed[epoches[i]][msg.sender], "claimed");
      claimed[epoches[i]][msg.sender] = true;
      total += rewardPerEpoch[epoches[i]];
    }
    token.transfer(to, total);
  }
}"""

    def test_vuln(self):
        self.assertIn("deep-claim-epoch-not-marked", ids(self.VULN))

    def test_safe(self):
        self.assertNotIn("deep-claim-epoch-not-marked",
                         ids(self.SAFE))


class UnvalidatedMarket(unittest.TestCase):
    VULN = P + """
interface IOErc20 {
  function underlying() external view returns (address);
  function borrowBalanceCurrent(address b) external returns (uint);
  function liquidateBorrow(address b, uint a, address c)
    external returns (uint);
}
contract NFTLiquidation {
  function liquidateWithSingleRepay(address borrower,
      address oTokenCollateral, address oTokenRepay,
      uint repayAmount) external {
    uint borrowed = IOErc20(oTokenRepay).borrowBalanceCurrent(borrower);
    address underlying = IOErc20(oTokenRepay).underlying();
    IOErc20(oTokenRepay).liquidateBorrow(
      borrower, borrowed, oTokenCollateral);
  }
}"""
    SAFE = P + """
interface IOErc20 {
  function underlying() external view returns (address);
  function borrowBalanceCurrent(address b) external returns (uint);
  function liquidateBorrow(address b, uint a, address c)
    external returns (uint);
}
interface IComptroller {
  function markets(address t) external view returns (bool, uint, bool);
}
contract NFTLiquidation {
  IComptroller comptroller;
  function liquidateWithSingleRepay(address borrower,
      address oTokenCollateral, address oTokenRepay,
      uint repayAmount) external {
    (, , bool isListed) = comptroller.markets(oTokenRepay);
    require(isListed, "unlisted");
    uint borrowed = IOErc20(oTokenRepay).borrowBalanceCurrent(borrower);
    IOErc20(oTokenRepay).liquidateBorrow(
      borrower, borrowed, oTokenCollateral);
  }
}"""

    def test_vuln(self):
        self.assertIn("deep-unvalidated-market-token", ids(self.VULN))

    def test_safe_listed(self):
        self.assertNotIn("deep-unvalidated-market-token",
                         ids(self.SAFE))


class SameTokenSwap(unittest.TestCase):
    VULN = P + """
interface IERC20 { function transfer(address t, uint a) external returns (bool); }
contract Pool {
  mapping(address => uint) public reserves;
  function swap(address tokenIn, address tokenOut, uint amount)
    external {
    reserves[tokenIn] += amount;
    reserves[tokenOut] -= amount;
    IERC20(tokenOut).transfer(msg.sender, amount);
  }
}"""
    SAFE = P + """
interface IERC20 { function transfer(address t, uint a) external returns (bool); }
contract Pool {
  mapping(address => uint) public reserves;
  function swap(address tokenIn, address tokenOut, uint amount)
    external {
    require(tokenIn != tokenOut, "same token");
    reserves[tokenIn] += amount;
    reserves[tokenOut] -= amount;
    IERC20(tokenOut).transfer(msg.sender, amount);
  }
}"""

    def test_vuln(self):
        self.assertIn("deep-same-token-swap-alias", ids(self.VULN))

    def test_safe(self):
        self.assertNotIn("deep-same-token-swap-alias", ids(self.SAFE))


class RebalanceSlippage(unittest.TestCase):
    def test_vuln(self):
        src = P + """
interface IPair { function getActiveId() external view returns (uint24); }
contract Controller {
  IPair pair;
  function shift() public returns (bool) {
    uint24 activeBin = pair.getActiveId();
    _addLiquidity(activeBin);
    return true;
  }
  function _addLiquidity(uint24 bin) internal { bin; }
}"""
        self.assertIn("deep-rebalance-no-slippage", ids(src))


class FeeMultiplier(unittest.TestCase):
    def test_vuln(self):
        src = P + """
contract ConstantProductPool {
  uint public feeMultiplier; uint public fee1e9;
  function velocoreExecute(uint k) external returns (uint) {
    uint effectiveFee1e9 = fee1e9;
    unchecked {
      effectiveFee1e9 = (effectiveFee1e9 * feeMultiplier) / 1e9;
      return 1e18 - ((1e18 - k) * effectiveFee1e9) / 1e9;
    }
  }
}"""
        self.assertIn("deep-fee-multiplier-unbounded", ids(src))


class InternalLiveMismatch(unittest.TestCase):
    def test_vuln(self):
        src = P + """
interface IERC20 {
  function balanceOf(address a) external view returns (uint);
  function transfer(address t, uint a) external returns (bool);
}
contract Exchange {
  struct Internal { uint quoteTokenReserveQty; uint kLast; }
  Internal public internalBalances;
  IERC20 quoteToken; uint public totalSupplyOfLiquidityTokens;
  function removeLiquidity(uint liquidity) external {
    uint reserveQty = quoteToken.balanceOf(address(this));
    uint toReturn = liquidity * reserveQty
      / totalSupplyOfLiquidityTokens;
    internalBalances.quoteTokenReserveQty -= toReturn;
    quoteToken.transfer(msg.sender, toReturn);
  }
}"""
        self.assertIn("deep-internal-live-balance-mismatch",
                      ids(src))


class CoverageFloor(unittest.TestCase):
    def test_vyper_as_solidity_capped(self):
        src = """# pragma version 0.3.10
interface ERC20:
    def balanceOf(_owner: address) -> uint256: view

supply: public(uint256)

@external
def add_liquidity(amount: uint256) -> uint256:
    self.supply += amount
    return self.supply

@external
@view
def get_price() -> uint256:
    return self.supply
"""
        r = app.scan_solidity(src)
        self.assertIn("coverage-unverified",
                      [f["id"] for f in r["findings"]])
        self.assertLessEqual(r["score"], 74)

    def test_math_library_not_a_grade(self):
        src = P + """
library MathU256 {
  function checkedShlw(uint n) internal pure returns (uint) {
    uint mask = 0xffffffffffffffff << 192;
    require(n <= mask, "overflow");
    return n << 64;
  }
  function add(uint a, uint b) internal pure returns (uint) {
    return a + b;
  }
  function mul(uint a, uint b) internal pure returns (uint) {
    return a * b;
  }
  function div(uint a, uint b) internal pure returns (uint) {
    return a / b;
  }
}"""
        r = app.scan_solidity(src)
        self.assertLessEqual(r["score"], 89)
        self.assertNotEqual(r["grade"], "A")


if __name__ == "__main__":
    unittest.main()
