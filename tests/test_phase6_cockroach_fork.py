import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import cockroach_fork as cf

INIT_SOURCE = """
contract VulnProxyLogic {
    address public owner;
    bool public initialized;
    function initialize(address o) external {
        owner = o; initialized = true;
    }
    function ownerScore(address a) external view returns (uint256) {
        return a == owner ? 1 : 0;
    }
}
contract SafeProxyLogic {
    address public owner;
    bool public initialized;
    function initialize(address o) external {
        require(!initialized, "already initialized");
        owner = o; initialized = true;
    }
    function ownerScore(address a) external view returns (uint256) {
        return a == owner ? 1 : 0;
    }
}
"""
# Safe variant pre-initialized in constructor would be ideal; here
# negative control uses a guarded mint pair instead for initialize
# class via DEMO, and initialize plan asserts attacker ownership.


class TestPlanValidation(unittest.TestCase):
    def test_demo_plan_valid(self):
        ok, errs = cf.validate_plan(cf.DEMO_PLAN)
        self.assertTrue(ok, errs)

    def test_prose_is_not_proof(self):
        plan, errs = cf.parse_hermes_plan(
            "Trust me, the exploit definitely works, confirmed!")
        self.assertIsNone(plan)
        self.assertTrue(errs)

    def test_hermes_json_extracted_and_validated(self):
        plan, errs = cf.parse_hermes_plan(
            "Here is my plan:\n" + json.dumps(cf.DEMO_PLAN))
        self.assertIsNotNone(plan, errs)

    def test_bad_signature_rejected(self):
        p = json.loads(json.dumps(cf.DEMO_PLAN))
        p["call"]["signature"] = "mint(address); evil()"
        ok, _ = cf.validate_plan(p)
        self.assertFalse(ok)

    def test_hermes_prompt_states_proposal_not_proof(self):
        pr = cf.hermes_prompt({"id": "deep-unguarded-mint"}, "src")
        self.assertIn("not proof", pr)
        self.assertIn("JSON only", pr)


@unittest.skipUnless(cf._forge_bin(), "forge not installed")
class TestForkExecution(unittest.TestCase):
    def test_demo_l3(self):
        out = cf.execute_plan(cf.DEMO_PLAN, cf.DEMO_SOURCE)
        self.assertEqual(out["tier"], "L3", out)
        self.assertTrue(out["negative_control_pass"])

    def test_swapped_variants_not_proven(self):
        p = dict(cf.DEMO_PLAN, contract="SafeVault",
                 safe_contract="VulnerableVault")
        out = cf.execute_plan(p, cf.DEMO_SOURCE)
        self.assertNotEqual(out["tier"], "L3")

    def test_no_safe_variant_caps_at_l2(self):
        p = dict(cf.DEMO_PLAN, safe_contract=None)
        out = cf.execute_plan(p, cf.DEMO_SOURCE)
        self.assertEqual(out["tier"], "L2")
        self.assertTrue(out["exploit_pass"])

    def test_initialize_class_executed(self):
        plan = {
            "finding_id": "deep-unprotected-initialize",
            "contract": "VulnProxyLogic", "safe_contract": None,
            "call": {"signature": "initialize(address)", "args": [
                {"type": "address", "value": "ATTACKER"}]},
            "assert": {"getter": "ownerScore(address)", "args": [
                {"type": "address", "value": "ATTACKER"}],
                "equals": 1}}
        out = cf.execute_plan(plan, INIT_SOURCE)
        self.assertTrue(out["exploit_pass"], out)
        self.assertEqual(out["tier"], "L2")  # no negative control


if __name__ == "__main__":
    unittest.main()
