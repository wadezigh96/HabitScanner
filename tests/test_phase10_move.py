"""Phase 10: Move/Sui/Aptos parity + quantum Move + cockroach Move."""
import importlib.util, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, quantum_move, cockroach_move  # noqa
_spec = importlib.util.spec_from_file_location(
    "move_benchmark", os.path.join(os.path.dirname(__file__), "..",
                                   "benchmark", "move_benchmark.py"))
_mb = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_mb)


class DeepMove(unittest.TestCase):
    def test_benchmark_pairs(self):
        r = _mb.run()
        self.assertEqual((r["FN"], r["FP"]), (0, 0), r["rows"])
        self.assertEqual(r["TP"], 8)


class QuantumMove(unittest.TestCase):
    def test_shared_cap_active_capped(self):
        r = quantum_move.scan_quantum_move(
            "module v::v { public struct AdminCap has key { id: UID }"
            " fun init(ctx: &mut TxContext) { transfer::share_object("
            "AdminCap { id: object::new(ctx) }); } }")
        self.assertLessEqual(r["q_score"], 49)
        self.assertTrue(any(f["quantum_severity"] == "active"
                            for f in r["findings"]))

    def test_same_holder_deducted_once(self):
        r = quantum_move.scan_quantum_move(
            "module v::v { public struct AdminCap has key { id: UID }"
            " public entry fun u(c: &mut sui::package::UpgradeCap,"
            " t: &mut TreasuryCap<V>) {} }")
        applied = [d for d in r["deductions"] if d["group"] == "holder"
                   and d["applied"]]
        self.assertEqual(len(applied), 1)
        self.assertEqual(applied[0]["applied"], 40)

    def test_immutable_credit_no_upgrade_deduction(self):
        r = quantum_move.scan_quantum_move(
            "module v::v { fun init(cap: sui::package::UpgradeCap) {"
            " sui::package::make_immutable(cap); } }")
        self.assertNotIn("quantum-move-upgrade-cap-single-key",
                         {f["id"] for f in r["findings"]})

    def test_aptos_signer_and_graph(self):
        r = quantum_move.scan_quantum_move(
            "module 0x1::v { use std::signer; public entry fun f("
            "s: &signer) { assert!(signer::address_of(s) == @0x1, 1);"
            " } }")
        self.assertEqual(r["dialect"], "aptos")
        self.assertIn("quantum-move-signer-authority",
                      {f["id"] for f in r["findings"]})
        self.assertTrue(r["exposure_graph"]["edges"])


class CockroachMove(unittest.TestCase):
    def test_demo_honest_unavailable_without_cli(self):
        out = cockroach_move.execute_demo()
        self.assertIn(out["tier"], ("L2", "L3"))
        if out["tier"] != "L3":
            self.assertEqual(out["verdict"], "unavailable")
            self.assertIn("test_scenario", out["scaffold"])

    def test_plan_validation(self):
        self.assertFalse(cockroach_move.validate_plan({})[0])
        plan, errs = cockroach_move.parse_hermes_plan(
            '{"dialect":"aptos","module":"vault","function":"drain",'
            '"assert":{"kind":"aborts"}}')
        self.assertIsNotNone(plan, errs)
        self.assertIn("expected_failure", cockroach_move.scaffold(plan))


if __name__ == "__main__":
    unittest.main()
