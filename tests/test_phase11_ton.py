import unittest

import app
import cockroach_ton
import quantum_ton
import importlib.util as _ilu
import os as _os
_spec = _ilu.spec_from_file_location(
    "ton_benchmark",
    _os.path.join(_os.path.dirname(__file__), "..", "benchmark",
                  "ton_benchmark.py"))
_mod = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
ton_benchmark_run = _mod.run


class TestPhase11Ton(unittest.TestCase):
    def test_benchmark_pairs(self):
        r = ton_benchmark_run()
        self.assertEqual((r["TP"], r["FN"], r["FP"], r["TN"]),
                         (11, 0, 0, 8))

    def test_quantum_unguarded_upgrade_active_cap(self):
        src = ("() recv_internal(int b, int v, cell f, slice body) "
               "impure { set_code(new_code); }\n")
        r = quantum_ton.scan_quantum_ton(src)
        self.assertIn("quantum-ton-unguarded-upgrade",
                      {f["id"] for f in r["findings"]})
        self.assertLessEqual(r["q_score"], 49)
        self.assertTrue(r["active_high_cap_applied"])

    def test_quantum_immutable_credit(self):
        src = ('contract Counter { counter: Int; init() { '
               'self.counter = 0; } receive(msg: Inc) { '
               'self.counter += 1; } }\nmessage Inc { }\n')
        r = quantum_ton.scan_quantum_ton(src)
        self.assertGreaterEqual(r["q_score"], 90)
        self.assertIn("No set_code upgrade path",
                      {c["label"] for c in r["credits"]})

    def test_cockroach_plan_validation(self):
        ok, _ = cockroach_ton.validate_plan(cockroach_ton.DEMO_PLAN)
        self.assertTrue(ok)
        plan, errs = cockroach_ton.parse_hermes_plan(
            '{"contract":"Vault","handler":"Withdraw",'
            '"assert":{"kind":"vault_drained"}}')
        self.assertIsNotNone(plan)
        bad, errs = cockroach_ton.parse_hermes_plan("prose, no plan")
        self.assertIsNone(bad)
        self.assertTrue(errs)

    def test_cockroach_scaffold_honest(self):
        code = cockroach_ton.scaffold(cockroach_ton.DEMO_PLAN)
        self.assertIn("NEGATIVE CONTROL", code)
        self.assertIn("Never mainnet", code)

    def test_deep_fake_sender_via_scan(self):
        src = ('contract Vault { owner: Address; init(o: Address) '
               '{ self.owner = o; } receive(msg: Withdraw) { '
               'require(ctx.sender == msg.admin, "x"); '
               'send(SendParameters{to: sender(), value: 0, '
               'mode: SendRemainingBalance, bounce: false}); } }\n'
               'message Withdraw { admin: Address; }\n')
        ids = {f["id"] for f in app.scan_ton_source(src)["findings"]}
        self.assertIn("deep-ton-fake-sender-guard", ids)


if __name__ == "__main__":
    unittest.main()
