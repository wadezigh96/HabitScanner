import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, cli, mcp_server, quantum_evm, quantum_zcash
from benchmark.evm_zcash_benchmark import run

HDR = ('pragma solidity 0.8.24;\ncontract Vault {\n'
       ' address public owner;\n'
       ' modifier onlyOwner() { require(msg.sender == owner); _; }\n')

class Phase15EvmZcash(unittest.TestCase):
    def test_benchmark(self):
        r = run()
        self.assertEqual((r["TP"], r["FN"], r["FP"]), (22, 0, 0))

    def test_xlayer_dialect_and_chain_note(self):
        src = HDR + ' function upgradeTo(address i) public onlyOwner {} }\n'
        r = quantum_evm.scan_quantum_evm(src, "xlayer")
        self.assertEqual(r["dialect"], "xlayer")
        self.assertIn("chain 196", r["findings"][0]["why"])
        self.assertLess(r["q_score"], 75)
        with self.assertRaises(ValueError):
            quantum_evm.scan_quantum_evm(src, "bsc")

    def test_multisig_timelock_credits_beat_single_key(self):
        single = quantum_evm.scan_quantum_evm(
            HDR + ' function upgradeTo(address i) public onlyOwner {} }\n')
        multi = quantum_evm.scan_quantum_evm(
            HDR + ' address public multisig; address public timelock;'
                  ' function upgradeTo(address i) public onlyOwner {} }\n')
        self.assertGreater(multi["q_score"], single["q_score"])

    def test_active_cap_unguarded_and_zero_signer(self):
        for src in ('contract T { function mint(address t, uint a) '
                    'public {} }',
                    'contract T { function claim(bytes32 h, uint8 v, '
                    'bytes32 r, bytes32 s, address signer) public { '
                    'require(ecrecover(h, v, r, s) == signer); } }'):
            r = quantum_evm.scan_quantum_evm(src)
            self.assertLessEqual(r["q_score"], 49)
            self.assertTrue(r["active_high_cap_applied"] or
                            r["q_score"] <= 49)

    def test_zcash_address_forms(self):
        t1 = quantum_zcash.scan_quantum_zcash("t1" + "a" * 33)
        zs = quantum_zcash.scan_quantum_zcash("zs1" + "q" * 75)
        u1 = quantum_zcash.scan_quantum_zcash("u1" + "q" * 80)
        self.assertIn("quantum-zec-transparent-curve",
                      {f["id"] for f in t1["findings"]})
        self.assertIn("quantum-zec-sapling-only",
                      {f["id"] for f in zs["findings"]})
        self.assertGreater(u1["q_score"], zs["q_score"])
        self.assertGreater(u1["q_score"], t1["q_score"])

    def test_zcash_viewing_key_redacted_and_capped(self):
        src = ('use zcash_primitives::transaction::components::Amount;\n'
               'fn f(fvk: FullViewingKey) { log::info!("{:?}", fvk); }\n')
        r = quantum_zcash.scan_quantum_zcash(src)
        self.assertLessEqual(r["q_score"], 49)
        f = [x for x in r["findings"]
             if x["id"] == "quantum-zec-viewing-key-exposed"][0]
        self.assertEqual(f["evidence"], "[redacted: key material]")

    def test_deep_zcash_via_app(self):
        src = ('use zcash_primitives::transaction::components::Amount;\n'
               'fn f(memo: MemoBytes) { log::info!("{:?}", memo); }\n')
        ids = {f["id"] for f in app.scan_zcash_source(src)["findings"]}
        self.assertIn("deep-zec-memo-logged", ids)

    def test_cli_and_mcp_dialects(self):
        parser = cli.build_parser()
        args = parser.parse_args(
            ["quantum", "--dialect", "xlayer", "--source", "-"])
        self.assertEqual(args.dialect, "xlayer")
        r = mcp_server.call_tool("quantum_scan", {
            "source": HDR + ' function mint(address t, uint a) '
                            'public onlyOwner {} }\n',
            "dialect": "evm"})
        self.assertEqual(r["kind"], "quantum-evm")
        r = mcp_server.call_tool("quantum_scan", {
            "source": "t1" + "a" * 33, "dialect": "zcash"})
        self.assertEqual(r["kind"], "quantum-zcash")
        with self.assertRaises(ValueError):
            mcp_server.call_tool("quantum_scan", {
                "source": "contract T {}", "dialect": "bsc"})
        # default stays solana for backward compatibility
        r = mcp_server.call_tool("quantum_scan", {
            "source": "use anchor_lang::prelude::*;\n"})
        self.assertIn("q_score", r)

if __name__ == "__main__":
    unittest.main()
