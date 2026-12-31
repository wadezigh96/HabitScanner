"""Phase-4: fork PoC generator, evidence tiers, status beside score."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402
import cli  # noqa: E402
import poc_generator  # noqa: E402


class Tiers(unittest.TestCase):
    def test_tier_ladder_never_l3_from_scan(self):
        self.assertEqual(poc_generator.evidence_tier(
            {"id": "spot-price-oracle"}), "L0")
        self.assertEqual(poc_generator.evidence_tier(
            {"id": "deep-unguarded-mint"}), "L1")
        self.assertEqual(poc_generator.evidence_tier(
            {"id": "deep-unguarded-mint",
             "cockroach_verdict": "confirmed"}), "L2")


class Scaffold(unittest.TestCase):
    def test_unguarded_mint_scaffold(self):
        out = poc_generator.generate_poc(
            {"id": "deep-unguarded-mint",
             "title": "Deep audit: mint() mints without access control"},
            "0x" + "11" * 20, "ethereum")
        self.assertEqual(out["class"], "unguarded-mint")
        self.assertIn("createSelectFork", out["solidity"])
        self.assertIn("testNegativeControl", out["solidity"])
        self.assertIn("expectRevert", out["solidity"])
        self.assertIn("never mainnet", out["solidity"])
        self.assertIn("0x" + "11" * 20, out["solidity"])

    def test_bad_address_becomes_todo(self):
        out = poc_generator.generate_poc(
            {"id": "deep-arbitrary-call", "title": "performAction() call"},
            "not-an-address")
        self.assertIn("TODO: set the victim", out["solidity"])

    def test_unknown_id_generic(self):
        out = poc_generator.generate_poc({"id": "whatever", "title": "x()"})
        self.assertEqual(out["class"], "generic")

    def test_demo_pair_shape(self):
        sol = poc_generator.demo_solidity()
        self.assertIn("VulnerableVault", sol)
        self.assertIn("SafeVault", sol)
        self.assertIn("testNegativeControlGuardedMint", sol)


class StatusBesideScore(unittest.TestCase):
    def test_status_and_tier_in_result(self):
        r = app.summarize("solidity", [
            app.finding("deep-unguarded-mint", "mint() unguarded",
                        "critical", "high", "function mint() public",
                        "anyone can mint", "add onlyOwner", 3)])
        self.assertIn("not proof of safety", r["status"])
        self.assertEqual(r["findings"][0]["evidence_tier"], "L1")

    def test_cli_poc_demo(self):
        self.assertEqual(cli.main(["poc", "--id", "x", "--demo"]), 0)


if __name__ == "__main__":
    unittest.main()
