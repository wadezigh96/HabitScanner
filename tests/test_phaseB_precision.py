"""Phase-B noise/precision regression locks (docs/PRECISION.md).

Each gate gets a positive control (vulnerable shape still fires)
and a negative control (safe shape no longer fires / is honest
severity). Alias dedupe must record suppressed ids, never lose
them silently. Rank: severity, then confidence, then line.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402

SOROBAN = ("use soroban_sdk::{contract, contractimpl, Address, Env};\n"
           "#[contract] pub struct Vault;\n"
           "#[contractimpl] impl Vault {\n")
NEAR = ("use near_sdk::{env, near, AccountId, Promise};\n"
        "#[near(contract_state)] pub struct Vault { owner: AccountId,"
        " balance: u128 }\n#[near] impl Vault {\n")
SOL = "pragma solidity 0.8.24;\n"


def ids(result):
    return {f["id"] for f in result["findings"]}


def sev(result, fid):
    return {f["id"]: f["severity"] for f in result["findings"]}.get(fid)


class AliasDedupe(unittest.TestCase):
    def test_soroban_upgrade_stack_collapses_with_aliases(self):
        r = app.scan_soroban_source(
            SOROBAN + " pub fn upgrade(env: Env, hash: BytesN<32>) {"
            " env.deployer().update_current_contract_wasm(hash); } }\n")
        self.assertIn("deep-soroban-unguarded-upgrade", ids(r))
        self.assertNotIn("soroban-unguarded-upgrade", ids(r))
        self.assertNotIn("deep-rust-unguarded-upgrade-authority",
                         ids(r))
        primary = [f for f in r["findings"]
                   if f["id"] == "deep-soroban-unguarded-upgrade"][0]
        self.assertIn("soroban-unguarded-upgrade",
                      primary.get("aliases", []))
        self.assertIn("soroban-unguarded-upgrade",
                      r["meta"].get("alias_suppressed", []))
        # grade cap still applies: one critical is enough
        self.assertLessEqual(r["score"], 54)

    def test_distinct_loci_do_not_merge(self):
        # Same alias pair at different lines = distinct sites.
        findings = [
            app.finding("deep-soroban-unguarded-upgrade", "a",
                        "critical", "high", "x", "y", "z", 10),
            app.finding("soroban-unguarded-upgrade", "b",
                        "critical", "medium", "x", "y", "z", 90),
        ]
        r = app.summarize("soroban_source", findings, {})
        self.assertEqual(
            {"deep-soroban-unguarded-upgrade",
             "soroban-unguarded-upgrade"}, ids(r))

    def test_rank_confidence_before_line(self):
        findings = [
            app.finding("low-conf-high", "a", "high", "low",
                        "x", "y", "z", 1),
            app.finding("high-conf-high", "b", "high", "high",
                        "x", "y", "z", 50),
            app.finding("crit", "c", "critical", "low",
                        "x", "y", "z", 99),
        ]
        r = app.summarize("solidity", findings, {})
        self.assertEqual(["crit", "high-conf-high", "low-conf-high"],
                         [f["id"] for f in r["findings"]])


class SafeControlGates(unittest.TestCase):
    def test_near_unchecked_arithmetic_medium_not_high(self):
        r = app.scan_near_source(
            NEAR + " pub fn withdraw(&mut self, amount: u128) {"
            " assert_eq!(env::predecessor_account_id(), self.owner);"
            " self.balance -= amount; } }\n")
        self.assertEqual("medium", sev(r, "unchecked-arithmetic"))

    def test_cpi_require_keys_eq_suppresses(self):
        head = ("use anchor_lang::prelude::*;\n"
                "declare_id!(\"11111111111111111111111111111111\");\n")
        safe = head + """
pub fn proxy(ctx: Context<Proxy>) -> Result<()> {
    require_keys_eq!(ctx.accounts.target_program.key(), token::ID);
    let ix = Instruction {
        program_id: ctx.accounts.target_program.key(),
        accounts: vec![],
        data: vec![],
    };
    invoke(&ix, &[])?;
    Ok(())
}
"""
        vuln = safe.replace(
            "    require_keys_eq!(ctx.accounts.target_program.key(),"
            " token::ID);\n", "")
        self.assertNotIn("cpi-unchecked", ids(app.scan_rust(safe)))
        self.assertIn("cpi-unchecked", ids(app.scan_rust(vuln)))

    def test_soroban_debit_auth_self_service(self):
        safe = (SOROBAN + " pub fn sweep(env: Env, from: Address,"
                " to: Address, amount: i128) {"
                " if amount <= 0 { panic!(); } from.require_auth();"
                " token.transfer(&from, &to, &amount); } }\n")
        vuln = safe.replace("from.require_auth(); ", "")
        self.assertNotIn("deep-rust-unguarded-withdraw",
                         ids(app.scan_soroban_source(safe)))
        self.assertIn("deep-soroban-transfer-from-unauthenticated",
                      ids(app.scan_soroban_source(vuln)))

    def test_soroban_bounded_own_claim_not_fake_auth(self):
        safe = (SOROBAN + " pub fn claim(env: Env,"
                " recipient: Address, amount: i128) {"
                " recipient.require_auth();"
                " let balance: i128 = env.storage().persistent()"
                ".get(&recipient).unwrap_or(0);"
                " assert!(amount <= balance);"
                " token.transfer(&env.current_contract_address(),"
                " &recipient, &amount); } }\n")
        vuln = (SOROBAN + " pub fn claim(env: Env,"
                " recipient: Address, amount: i128) {"
                " recipient.require_auth();"
                " token.transfer(&env.current_contract_address(),"
                " &recipient, &amount); } }\n")
        self.assertNotIn("deep-soroban-fake-require-auth",
                         ids(app.scan_soroban_source(safe)))
        self.assertIn("deep-soroban-amount-unbound",
                      ids(app.scan_soroban_source(vuln)))

    def test_tron_tokenvalue_is_value_handling(self):
        hdr = (SOL + "contract Vault {\n address public owner;\n"
               " modifier onlyOwner() { require(msg.sender == owner);"
               " _; }\n")
        safe = (hdr + " mapping(address => uint256) credit;"
                " function buy() public payable {"
                " require(msg.tokenid == 1000001);"
                " credit[msg.sender] += msg.tokenvalue; } }\n")
        vuln = (hdr + " mapping(address => uint256) credit;"
                " function buy(uint256 a) public payable {"
                " credit[msg.sender] += a; } }\n")
        self.assertNotIn("deep-payable-ignores-value",
                         ids(app.scan_tron_source(safe)))
        self.assertIn("deep-payable-ignores-value",
                      ids(app.scan_tron_source(vuln)))

    def test_timestamp_deadline_only_suppressed(self):
        safe = (SOL + "contract T { function f(uint256 deadline)"
                " external view returns (bool) {"
                " require(block.timestamp <= deadline);"
                " return true; } }")
        vuln = (SOL + "contract T { uint256 public t;"
                " function f() external { t = block.timestamp + 7; }"
                " }")
        self.assertNotIn("timestamp-dependence",
                         ids(app.scan_solidity(safe)))
        self.assertIn("timestamp-dependence",
                      ids(app.scan_solidity(vuln)))

    def test_reentrancy_cei_transfer_low_cei_call_medium(self):
        cei_transfer = (SOL + "contract W {"
                        " mapping(address=>uint) public balanceOf;"
                        " function withdraw(uint wad) public {"
                        " require(balanceOf[msg.sender] >= wad);"
                        " balanceOf[msg.sender] -= wad;"
                        " payable(msg.sender).transfer(wad); } }")
        cei_call = (SOL + "contract W {"
                    " mapping(address=>uint) public balances;"
                    " function w() external {"
                    " uint a = balances[msg.sender];"
                    " balances[msg.sender] = 0;"
                    " (bool ok,) = msg.sender.call{value:a}(\"\");"
                    " require(ok); } }")
        self.assertEqual(
            "low", sev(app.scan_solidity(cei_transfer),
                       "reentrancy-risk"))
        self.assertEqual(
            "medium", sev(app.scan_solidity(cei_call),
                          "reentrancy-risk"))

    def test_unwrap_stored_admin_low(self):
        r = app.scan_soroban_source(
            SOROBAN + " pub fn mint(env: Env, to: Address,"
            " amount: i128) { if amount <= 0 { panic!(); }"
            " let admin: Address = env.storage().instance()"
            ".get(&DataKey::Admin).unwrap();"
            " admin.require_auth(); } }\n")
        self.assertEqual("low", sev(r, "unwrap-in-program"))


if __name__ == "__main__":
    unittest.main()
