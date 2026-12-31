import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import cockroach_fork as cf


class TestMainnetPlanValidation(unittest.TestCase):
    def test_demo_plan_valid(self):
        ok, errs = cf.validate_mainnet_plan(cf.DEMO_MAINNET_PLAN)
        self.assertTrue(ok, errs)

    def test_rpc_in_plan_rejected(self):
        p = copy.deepcopy(cf.DEMO_MAINNET_PLAN)
        p["rpc_url"] = "https://evil.example"
        ok, errs = cf.validate_mainnet_plan(p)
        self.assertFalse(ok)
        self.assertTrue(any("operator-supplied" in e for e in errs))

    def test_bad_target_and_steps_rejected(self):
        p = copy.deepcopy(cf.DEMO_MAINNET_PLAN)
        p["target"] = "not-an-address"
        p["steps"] = [{"signature": "x(); evil()", "args": []}]
        ok, _ = cf.validate_mainnet_plan(p)
        self.assertFalse(ok)

    def test_too_many_steps_rejected(self):
        p = copy.deepcopy(cf.DEMO_MAINNET_PLAN)
        p["steps"] = p["steps"] * 20
        ok, _ = cf.validate_mainnet_plan(p)
        self.assertFalse(ok)

    def test_bad_assert_kind_rejected(self):
        p = copy.deepcopy(cf.DEMO_MAINNET_PLAN)
        p["asserts"] = [{"kind": "trust_me"}]
        ok, _ = cf.validate_mainnet_plan(p)
        self.assertFalse(ok)


class TestMainnetGeneration(unittest.TestCase):
    def test_generated_is_local_fork_only(self):
        sol = cf.generate_mainnet_fork_test(cf.DEMO_MAINNET_PLAN)
        self.assertIn("createSelectFork", sol)
        self.assertIn('envString("HABITSCANNER_FORK_RPC")', sol)
        self.assertIn("1200000", sol)
        self.assertIn("testNegativeControl", sol)
        # no RPC endpoint embedded, no broadcast primitives
        self.assertNotIn("http", sol)
        self.assertNotIn("broadcast", sol.lower().replace("signed or broadcast", ""))

    def test_multi_step_and_profit_assert(self):
        sol = cf.generate_mainnet_fork_test(cf.DEMO_MAINNET_PLAN)
        self.assertIn("DynamicPyramid()", sol)
        self.assertIn("collectAllFees()", sol)
        self.assertIn("ATTACKER.balance >= ethBefore", sol)
        self.assertIn("vm.load", sol)

    def test_getter_delta_assert(self):
        p = copy.deepcopy(cf.DEMO_MAINNET_PLAN)
        p["asserts"] = [{"kind": "getter", "getter": "shares(address)",
                         "args": [{"type": "address",
                                   "value": "ATTACKER"}],
                         "delta_at_least": 5}]
        sol = cf.generate_mainnet_fork_test(p)
        self.assertIn("g0Before", sol)


class TestMainnetExecutionHonesty(unittest.TestCase):
    def test_no_rpc_unavailable_not_proven(self):
        env = os.environ.pop("HABITSCANNER_FORK_RPC", None)
        try:
            out = cf.execute_mainnet_plan(cf.DEMO_MAINNET_PLAN)
        finally:
            if env:
                os.environ["HABITSCANNER_FORK_RPC"] = env
        self.assertEqual(out["verdict"], "unavailable")
        self.assertEqual(out["tier"], "L2")

    def test_invalid_plan_inconclusive(self):
        out = cf.execute_mainnet_plan({"mode": "mainnet-fork"})
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertEqual(out["tier"], "L2")

    @unittest.skipUnless(os.environ.get("HABITSCANNER_FORK_RPC"),
                         "live fork RPC not configured")
    def test_rubixi_historical_fork_l3(self):
        out = cf.execute_mainnet_plan(cf.DEMO_MAINNET_PLAN)
        self.assertEqual(out["verdict"], "fork-proven", out)
        self.assertEqual(out["tier"], "L3")


if __name__ == "__main__":
    unittest.main()
