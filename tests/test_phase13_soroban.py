import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, quantum_soroban, cockroach_soroban
from benchmark.soroban_benchmark import run

HDR = ('use soroban_sdk::{contract, contractimpl, Address, Env};\n'
       '#[contract] pub struct Vault;\n#[contractimpl] impl Vault {\n')

class Phase13Soroban(unittest.TestCase):
    def test_benchmark(self):
        r = run()
        self.assertEqual((r["TP"], r["FN"], r["FP"]), (13, 0, 0))

    def test_fake_auth_via_app(self):
        src = HDR + ' pub fn withdraw(env: Env, admin: Address, amount: i128) { if amount <= 0 { panic!(); } admin.require_auth(); } }\n'
        ids = {f["id"] for f in app.scan_soroban_source(src)["findings"]}
        self.assertIn("deep-soroban-fake-require-auth", ids)

    def test_constructor_not_reinit(self):
        src = HDR + ' pub fn __constructor(env: Env, admin: Address) { env.storage().instance().set(&DataKey::Admin, &admin); } }\n'
        ids = {f["id"] for f in app.scan_soroban_source(src)["findings"]}
        self.assertNotIn("deep-soroban-reinitialize", ids)

    def test_quantum_fake_auth_capped(self):
        src = HDR + ' pub fn withdraw(env: Env, admin: Address) { admin.require_auth(); } }\n'
        r = quantum_soroban.scan_quantum_soroban(src)
        self.assertLessEqual(r["q_score"], 49)
        self.assertTrue(r["active_high_cap_applied"] or r["q_score"] <= 49)

    def test_quantum_upgrade(self):
        src = HDR + ' pub fn upgrade(env: Env, hash: BytesN<32>) { env.deployer().update_current_contract_wasm(hash); } }\n'
        r = quantum_soroban.scan_quantum_soroban(src)
        self.assertIn("quantum-soroban-unguarded-upgrade",
                      {f["id"] for f in r["findings"]})

    def test_cockroach_plan_validation(self):
        ok, _ = cockroach_soroban.validate_plan(cockroach_soroban.DEMO_PLAN)
        self.assertTrue(ok)
        plan, errs = cockroach_soroban.parse_hermes_plan('{"contract":"Vault","method":"withdraw","assert":{"kind":"vault_drained"}}')
        self.assertIsNotNone(plan)

    def test_cockroach_demo_l3_or_unavailable(self):
        out = cockroach_soroban.execute_demo()
        self.assertIn(out["tier"], ("L3", "L2"))
        if out["tier"] == "L3":
            self.assertEqual(out["verdict"], "soroban-unit-proven")

if __name__ == "__main__":
    unittest.main()
