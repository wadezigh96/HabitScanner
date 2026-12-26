import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app

VULN_SOL = """
pragma solidity ^0.7.6;
contract Vault {
    mapping(address => uint256) public balances;
    uint256 public unusedThing;
    function withdraw() public {
        uint256 amt = balances[msg.sender];
        msg.sender.call{value: amt}("");
        balances[msg.sender] = 0;
    }
    function mint(address to, uint256 amt) external { _mint(to, amt); }
    function auth() public view returns (bool) { return tx.origin == owner; }
    function kill() external { selfdestruct(payable(msg.sender)); }
    function setOwner(address o) external { owner = o; }
    address public owner;
}
"""
SAFE_SOL = """
pragma solidity 0.8.24;
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
contract Vault is Ownable {
    function setFee(uint256 f) external onlyOwner { fee = f; }
    uint256 public fee;
}
"""
VULN_RUST = """
use anchor_lang::prelude::*;
#[program]
pub mod vault {
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let v = &mut ctx.accounts.vault;
        v.balance -= amount;
        let x = ctx.accounts.thing.try_borrow_data().unwrap();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    pub vault: Account<'info, Vault>,
    /// CHECK: whatever
    pub authority: UncheckedAccount<'info>,
}
"""
SAFE_RUST = """
use anchor_lang::prelude::*;
declare_id!("11111111111111111111111111111111");
#[program]
pub mod vault {
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let v = &mut ctx.accounts.vault;
        v.balance = v.balance.checked_sub(amount).ok_or(ErrorCode::Overflow)?;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority, seeds = [b"vault"], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"""

def ids(result):
    return {f["id"] for f in result["findings"]}

class Solidity(unittest.TestCase):
    def test_vuln_detected(self):
        r = app.scan_solidity(VULN_SOL); got = ids(r)
        for want in ("floating-pragma", "old-solidity", "reentrancy-risk",
                     "unchecked-call", "tx-origin", "selfdestruct",
                     "unguarded-mint", "unused-var"):
            self.assertIn(want, got, want)
        self.assertLess(r["score"], 55)
    def test_safe_cleaner(self):
        r = app.scan_solidity(SAFE_SOL)
        self.assertGreaterEqual(r["score"], 90)
        self.assertNotIn("unguarded-setter", ids(r))
    def test_every_finding_has_fix(self):
        for f in app.scan_solidity(VULN_SOL)["findings"]:
            self.assertTrue(f["fix"] and f["why"] and f["severity"])
    def test_delegatecall_user_data_critical(self):
        r = app.scan_solidity("pragma solidity 0.8.24;\ncontract X{function f(bytes calldata data) external { address(1).delegatecall(data); }}")
        crit = [f for f in r["findings"] if f["severity"] == "critical"]
        self.assertTrue(crit)
    def test_empty(self):
        self.assertIn("empty", ids(app.scan_solidity("  ")))

class Rust(unittest.TestCase):
    def test_vuln_detected(self):
        r = app.scan_rust(VULN_RUST); got = ids(r)
        for want in ("no-signer-check", "unchecked-arithmetic", "unwrap-in-program"):
            self.assertIn(want, got, want)
    def test_safe_cleaner(self):
        r = app.scan_rust(SAFE_RUST)
        self.assertGreater(r["score"], app.scan_rust(VULN_RUST)["score"])
        self.assertNotIn("no-signer-check", ids(r))
        self.assertNotIn("unchecked-arithmetic", ids(r))
    def test_every_finding_has_fix(self):
        for f in app.scan_rust(VULN_RUST)["findings"]:
            self.assertTrue(f["fix"] and f["why"])

class Addresses(unittest.TestCase):
    def test_bad_evm_address(self):
        with self.assertRaises(ValueError):
            app.scan_evm_address("ethereum", "0x123")
    def test_bad_chain(self):
        with self.assertRaises(ValueError):
            app.scan_evm_address("nope", "0x" + "1" * 40)
    def test_bad_solana_address(self):
        with self.assertRaises(ValueError):
            app.scan_solana_address("not!base58")
    def test_b58_roundtrip(self):
        raw = bytes(range(32))
        self.assertEqual(app.b58decode(app.b58encode(raw)), raw)
    def test_unknown_kind(self):
        with self.assertRaises(ValueError):
            app.handle_scan({"kind": "x"})

if __name__ == "__main__":
    unittest.main()
