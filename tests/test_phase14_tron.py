import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, quantum_tron, cockroach_tron
from benchmark.tron_benchmark import run

HDR = ('pragma solidity 0.8.24;\ncontract Vault {\n'
       ' address public owner;\n'
       ' modifier onlyOwner() { require(msg.sender == owner); _; }\n')

class Phase14Tron(unittest.TestCase):
    def test_benchmark(self):
        r = run()
        self.assertEqual((r["TP"], r["FN"], r["FP"]), (13, 0, 0))

    def test_tx_origin_via_app(self):
        src = HDR + ' function withdraw() public { require(tx.origin == owner); payable(msg.sender).transfer(1); } }\n'
        ids = {f["id"] for f in app.scan_tron_source(src)["findings"]}
        self.assertIn("deep-tron-tx-origin-auth", ids)

    def test_guarded_issuer_clean(self):
        src = HDR + ' function mint(address to, uint256 a) public onlyOwner {} }\n'
        ids = {f["id"] for f in app.scan_tron_source(src)["findings"]}
        self.assertNotIn("deep-tron-unguarded-issuer-control", ids)

    def test_quantum_tx_origin_capped(self):
        src = HDR + ' function withdraw() public { require(tx.origin == owner); } }\n'
        r = quantum_tron.scan_quantum_tron(src)
        self.assertLessEqual(r["q_score"], 49)
        self.assertIn("quantum-tron-tx-origin-auth",
                      {f["id"] for f in r["findings"]})

    def test_quantum_unguarded_issuer(self):
        src = 'pragma solidity 0.8.24;\ncontract T { function mint(address to, uint256 a) public {} }\n'
        r = quantum_tron.scan_quantum_tron(src)
        self.assertIn("quantum-tron-unguarded-issuer",
                      {f["id"] for f in r["findings"]})

    def test_cockroach_plan_validation(self):
        ok, _ = cockroach_tron.validate_plan(cockroach_tron.DEMO_PLAN)
        self.assertTrue(ok)
        plan, errs = cockroach_tron.parse_hermes_plan(
            '{"contract":"Vault","method":"withdraw",'
            '"assert":{"kind":"vault_drained"}}')
        self.assertIsNotNone(plan)

    def test_cockroach_nondemo_plan_not_l3(self):
        out = cockroach_tron.execute_plan(
            {"contract": "Other", "method": "drain",
             "assert": {"kind": "reverts"}})
        self.assertNotEqual(out["tier"], "L3")
        ok, errs = cockroach_tron.validate_plan(
            {"contract": "V", "method": "m", "assert": "vault_drained"})
        self.assertFalse(ok)

    def test_cockroach_demo_l3_or_unavailable(self):
        out = cockroach_tron.execute_demo()
        self.assertIn(out["tier"], ("L3", "L2"))
        if out["tier"] == "L3":
            self.assertEqual(out["verdict"], "tron-forge-proven")

if __name__ == "__main__":
    unittest.main()
