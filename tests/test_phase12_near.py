import unittest

import app
import cockroach_near
import quantum_near
import importlib.util as _ilu
import os as _os
_spec = _ilu.spec_from_file_location(
    "near_benchmark",
    _os.path.join(_os.path.dirname(__file__), "..", "benchmark",
                  "near_benchmark.py"))
_mod = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
near_benchmark_run = _mod.run

HDR = ('use near_sdk::{env, near, AccountId, Promise};\n'
       '#[near(contract_state)] pub struct Vault { owner: AccountId, '
       'token_id: AccountId, balance: u128 }\n#[near] impl Vault {\n')


class TestPhase12Near(unittest.TestCase):
    def test_benchmark_pairs(self):
        r = near_benchmark_run()
        self.assertEqual((r["TP"], r["FN"], r["FP"], r["TN"]),
                         (11, 0, 0, 8))

    def test_quantum_unguarded_migrate_active_cap(self):
        src = HDR + ' pub fn migrate(&mut self) { self.balance = 0; } }\n'
        r = quantum_near.scan_quantum_near(src)
        self.assertIn("quantum-near-unguarded-upgrade",
                      {f["id"] for f in r["findings"]})
        self.assertLessEqual(r["q_score"], 49)

    def test_quantum_owner_grouped_once(self):
        src = (HDR + ' #[private] pub fn migrate(&mut self) '
               '{ self.balance = 0; } }\n')
        r = quantum_near.scan_quantum_near(src)
        applied = [d["applied"] for d in r["deductions"]
                   if d["group"] == "holder"]
        self.assertEqual(sorted(applied), [0, 40])

    def test_cockroach_plan_validation(self):
        ok, _ = cockroach_near.validate_plan(cockroach_near.DEMO_PLAN)
        self.assertTrue(ok)
        plan, errs = cockroach_near.parse_hermes_plan(
            '{"contract":"Vault","method":"withdraw",'
            '"assert":{"kind":"vault_drained"}}')
        self.assertIsNotNone(plan)
        bad, errs = cockroach_near.parse_hermes_plan("prose, no plan")
        self.assertIsNone(bad)
        self.assertTrue(errs)

    def test_cockroach_scaffold_honest(self):
        code = cockroach_near.scaffold(cockroach_near.DEMO_PLAN)
        self.assertIn("NEGATIVE CONTROL", code)
        self.assertIn("Never mainnet", code)

    def test_deep_fake_predecessor_via_scan(self):
        src = (HDR + ' pub fn withdraw(&mut self, admin: AccountId, '
               'amount: u128) { assert_eq!(env::predecessor_account_id(), '
               'admin); self.balance -= amount; } }\n')
        ids = {f["id"] for f in app.scan_near_source(src)["findings"]}
        self.assertIn("deep-near-fake-predecessor-guard", ids)


if __name__ == "__main__":
    unittest.main()
