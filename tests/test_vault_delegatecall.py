import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, cockroach_agent

P = "pragma solidity 0.8.24;\n"

VAULT = P + """
contract Vault is ERC4626 {
  function totalAssets() public view returns (uint256) { return 0; }
  function deposit(uint256 assets, address receiver)
      public returns (uint256 shares) {
    shares = previewDeposit(assets);
    asset().safeTransferFrom(msg.sender, address(this), assets);
    _mint(receiver, shares);
  }
  function mint(uint256 shares, address receiver)
      public returns (uint256 assets) {
    assets = previewMint(shares);
    asset().safeTransferFrom(msg.sender, address(this), assets);
    _mint(receiver, shares);
  }
  function previewDeposit(uint256 a) public view returns (uint256) { return a; }
  function previewMint(uint256 s) public view returns (uint256) { return s; }
  function withdraw(uint256 assets, address receiver, address owner)
      public returns (uint256 shares) {
    shares = assets;
    if (msg.sender != owner) _spendAllowance(owner, msg.sender, shares);
    _burn(owner, shares);
    asset().safeTransfer(receiver, assets);
  }
  function redeem(uint256 shares, address receiver, address owner)
      public returns (uint256 assets) {
    assets = shares;
    if (msg.sender != owner) _spendAllowance(owner, msg.sender, shares);
    _burn(owner, shares);
    asset().safeTransfer(receiver, assets);
  }
}
"""

FAKE_EXIT = P + """
contract FakeExit is ERC4626 {
  function totalAssets() public view returns (uint256) { return 0; }
  function withdraw(uint256 assets, address receiver, address owner)
      public {
    _burn(owner, assets);
    asset().safeTransfer(receiver, assets);
  }
}
"""

FAKE_VAULT = P + """
contract Fake is ERC4626 {
  function totalAssets() public view returns (uint256) { return 0; }
  function mint(uint256 shares, address receiver) public {
    _mint(receiver, shares);
  }
}
"""

GUARDED_DC = P + """
contract X { address public owner; address public impl;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function execute(bytes calldata data) external onlyOwner {
    (bool ok, ) = impl.delegatecall(data); require(ok);
  }
}
"""

UNGUARDED_DC = P + """
contract X {
  function execute(address target, bytes calldata data) external {
    (bool ok, ) = target.delegatecall(data); require(ok);
  }
}
"""

PROXY = P + """
contract Proxy { address public implementation;
  fallback() external payable {
    (bool ok, ) = implementation.delegatecall(msg.data); require(ok);
  }
  function _delegate(address target) internal {
    (bool ok, ) = target.delegatecall(msg.data); require(ok);
  }
}
"""


def ids(r):
    return {f["id"] for f in r["findings"]}


def sev(r, fid):
    return [f["severity"] for f in r["findings"] if f["id"] == fid]


class VaultMint(unittest.TestCase):
    def test_erc4626_deposit_mint_not_critical(self):
        r = app.scan_solidity(VAULT)
        self.assertNotIn("deep-unguarded-mint", ids(r))
        self.assertNotIn("unguarded-mint", ids(r))
        crit = [f for f in r["findings"] if f["severity"] == "critical"]
        self.assertEqual(crit, [])

    def test_erc4626_exit_not_critical(self):
        r = app.scan_solidity(VAULT)
        self.assertNotIn("deep-unguarded-withdraw", ids(r))
        self.assertNotIn("deep-unguarded-burn", ids(r))

    def test_fake_exit_without_allowance_still_flagged(self):
        r = app.scan_solidity(FAKE_EXIT)
        self.assertTrue(ids(r) & {"deep-unguarded-withdraw",
                                  "deep-unguarded-burn"})

    def test_fake_vault_free_mint_still_critical(self):
        r = app.scan_solidity(FAKE_VAULT)
        self.assertIn("deep-unguarded-mint", ids(r))
        self.assertEqual(sev(r, "deep-unguarded-mint"), ["critical"])

    def test_cockroach_vault_mint_blocked_not_confirmed(self):
        out = cockroach_agent.probe_source(VAULT, [])
        mint = [x for x in out["results"] if x["family"] == "mint"]
        self.assertTrue(mint)
        self.assertTrue(all(x["verdict"] == "blocked" for x in mint))

    def test_cockroach_fake_vault_confirmed(self):
        out = cockroach_agent.probe_source(FAKE_VAULT, [])
        mint = [x for x in out["results"] if x["family"] == "mint"]
        self.assertTrue(any(x["verdict"] == "confirmed" for x in mint))


class DelegatecallClass(unittest.TestCase):
    def test_guarded_delegatecall_medium_not_critical(self):
        r = app.scan_solidity(GUARDED_DC)
        self.assertIn("deep-guarded-delegatecall", ids(r))
        self.assertEqual(sev(r, "deep-guarded-delegatecall"), ["medium"])
        self.assertNotIn("deep-unguarded-delegatecall", ids(r))
        self.assertNotIn("critical",
                         [f["severity"] for f in r["findings"]
                          if "delegatecall" in f["id"]])

    def test_unguarded_user_target_still_critical(self):
        r = app.scan_solidity(UNGUARDED_DC)
        self.assertIn("deep-unguarded-delegatecall", ids(r))
        self.assertEqual(sev(r, "deep-unguarded-delegatecall"),
                         ["critical"])

    def test_proxy_fallback_medium(self):
        r = app.scan_solidity(PROXY)
        self.assertNotIn("deep-unguarded-delegatecall", ids(r))
        self.assertNotIn("critical",
                         [f["severity"] for f in r["findings"]
                          if "delegatecall" in f["id"]])

    def test_cockroach_guarded_delegatecall_blocked(self):
        r = app.scan_solidity(GUARDED_DC)
        out = cockroach_agent.probe_source(GUARDED_DC, r["findings"])
        up = [x for x in out["results"] if x["family"] == "upgrade"]
        self.assertTrue(up)
        self.assertTrue(all(x["verdict"] == "blocked" for x in up))

    def test_cockroach_unguarded_delegatecall_confirmed(self):
        r = app.scan_solidity(UNGUARDED_DC)
        out = cockroach_agent.probe_source(UNGUARDED_DC, r["findings"])
        up = [x for x in out["results"] if x["family"] == "upgrade"]
        self.assertTrue(any(x["verdict"] == "confirmed" for x in up))

    def test_cockroach_proxy_not_confirmed(self):
        r = app.scan_solidity(PROXY)
        out = cockroach_agent.probe_source(PROXY, r["findings"])
        up = [x for x in out["results"] if x["family"] == "upgrade"]
        self.assertFalse(any(x["verdict"] == "confirmed" for x in up))


if __name__ == "__main__":
    unittest.main()
