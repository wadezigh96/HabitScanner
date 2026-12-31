import unittest
import quantum_evm, quantum_solana, quantum_tron, quantum_pq

class TestPQIntegration(unittest.TestCase):
    def test_old_key_still_live(self):
        src = ("contract V { address public owner; "
               "function verifyMlDsa65() external {} "
               "function withdraw() external onlyOwner {} }")
        r = quantum_evm.scan_quantum_evm(src, "xlayer")
        ids = [f["id"] for f in r["findings"]]
        self.assertIn("quantum-old-key-still-live", ids)
        self.assertLessEqual(r["q_score"], 59)
        self.assertTrue(r["pq_registry"]["old_key_still_live"])
    def test_retired_old_key_no_flag(self):
        src = ("contract V { function verifyMlDsa65() external {} "
               "function retireOldKey() external { "
               "revokeOldKey(); } }")
        r = quantum_evm.scan_quantum_evm(src, "xlayer")
        self.assertNotIn("quantum-old-key-still-live",
                         [f["id"] for f in r["findings"]])
    def test_scheme_not_live_solana_mldsa(self):
        r = quantum_solana.scan_quantum(
            "pub fn f() { ml_dsa_verify(); }")
        self.assertIn("quantum-pq-scheme-not-live",
                      [f["id"] for f in r["findings"]])
    def test_tron_falcon_testnet_only(self):
        r = quantum_tron.scan_quantum_tron(
            "contract V { function verifyFalcon512() public {} }")
        self.assertIn("quantum-pq-scheme-not-live",
                      [f["id"] for f in r["findings"]])
    def test_permit_breakage(self):
        src = ("contract V { function permit(address o, "
               "address s, uint v) external { "
               "ecrecover(bytes32(0), 0, 0, 0); } }")
        r = quantum_evm.scan_quantum_evm(src)
        self.assertIn("quantum-permit-path-classical",
                      [f["id"] for f in r["findings"]])
    def test_unaudited_verifier_cap(self):
        src = ("contract V { /* unaudited verifier contract */ "
               "function verifyMlDsa() external {} }")
        r = quantum_evm.scan_quantum_evm(src)
        self.assertIn("quantum-pq-unaudited-verifier",
                      [f["id"] for f in r["findings"]])
        for c in r["credits"]:
            if "PQ" in c["label"]:
                self.assertLessEqual(c["points"], 5)
    def test_subscores_split(self):
        r = quantum_evm.scan_quantum_evm(
            "contract V { address public owner; }", "xlayer")
        self.assertIn("account", r["subscores"])
        self.assertIn("consensus", r["subscores"])
        self.assertNotEqual(r["subscores"]["consensus_status"],
                            "live")
    def test_registry_dates(self):
        self.assertEqual(
            quantum_pq.REGISTRY["sui"]["schemes"][0][1], "live")
        self.assertEqual(
            quantum_pq.REGISTRY["tron"]["schemes"][0][1],
            "testnet")
    def test_hyphenated_spelling(self):
        src = ("contract V { address public owner; "
               "function verify() external { ML-DSA-65(); } "
               "function withdraw() external onlyOwner {} }")
        r = quantum_evm.scan_quantum_evm(src, "xlayer")
        self.assertIn("quantum-old-key-still-live",
                      [f["id"] for f in r["findings"]])
    def test_comment_retirement_no_suppress(self):
        src = ("contract V { address public owner; "
               "/* revoke old key later */ "
               "function verifyMlDsa65() external {} "
               "function withdraw() external onlyOwner {} }")
        r = quantum_evm.scan_quantum_evm(src, "xlayer")
        self.assertIn("quantum-old-key-still-live",
                      [f["id"] for f in r["findings"]])
    def test_idempotent(self):
        src = "contract V { address public owner; }"
        r = quantum_evm.scan_quantum_evm(src)
        s = r["q_score"]
        quantum_pq.enrich(r, src, "evm")
        self.assertEqual(r["q_score"], s)
if __name__ == "__main__":
    unittest.main()
