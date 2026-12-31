"""Phase C: multi-file bundle input, import resolution, and
cross-contract call/guard/taint basics. Positive + negative cases;
single-file behavior must not change."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app
import bundle
import cli
import mcp_server

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
contract Vault {
    address public pool;
    mapping(address => uint256) public bal;
    function mint(address to, uint256 amt) external {
        require(msg.sender == pool, "only pool");
        bal[to] += amt;
    }
}
"""
POOL = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import {Vault} from "./Vault.sol";
contract Pool {
    Vault public vault;
    function deposit(uint256 amt) external {
        vault.mint(msg.sender, amt);
    }
}
"""
POOL_GUARDED = POOL.replace(
    "contract Pool {",
    "contract Pool {\n    address public owner;").replace(
    "function deposit(uint256 amt) external {",
    "function deposit(uint256 amt) external {\n"
    "        require(msg.sender == owner, \"only owner\");")


def ids(result):
    return [f["id"] for f in result["findings"]]


def scan(files, entry=None, **kw):
    return app.scan_bundle(files, entry=entry, **kw)


class NormalizeTests(unittest.TestCase):
    def test_dict_form_and_entry_default(self):
        files, entry = bundle.normalize_bundle({"A.sol": "contract A{}"})
        self.assertEqual(entry, "A.sol")
        self.assertEqual(files[0]["path"], "A.sol")

    def test_path_normalization(self):
        files, _ = bundle.normalize_bundle(
            [{"path": "./src/../A.sol", "source": "contract A{}"}])
        self.assertEqual(files[0]["path"], "A.sol")

    def test_rejects_escape_absolute_and_non_sol(self):
        for path in ("../A.sol", "/etc/A.sol", "C:/A.sol", "A.txt",
                     "a/../../A.sol"):
            with self.assertRaises(ValueError, msg=path):
                bundle.normalize_bundle(
                    [{"path": path, "source": "contract A{}"}])

    def test_rejects_duplicate_empty_and_too_many(self):
        with self.assertRaises(ValueError):
            bundle.normalize_bundle(
                [{"path": "A.sol", "source": "contract A{}"},
                 {"path": "./A.sol", "source": "contract A{}"}])
        with self.assertRaises(ValueError):
            bundle.normalize_bundle(
                [{"path": "A.sol", "source": "  "}])
        with self.assertRaises(ValueError):
            bundle.normalize_bundle(
                [{"path": f"F{i}.sol", "source": "contract A{}"}
                 for i in range(bundle.MAX_BUNDLE_FILES + 1)])
        with self.assertRaises(ValueError):
            bundle.normalize_bundle([])
        with self.assertRaises(ValueError):
            bundle.normalize_bundle(
                [{"path": "A.sol", "source": "contract A{}"}],
                entry="B.sol")

    def test_total_cap(self):
        with self.assertRaises(ValueError):
            bundle.normalize_bundle(
                [{"path": "A.sol", "source": "x" * 100}],
                max_total_chars=50)


class ImportResolutionTests(unittest.TestCase):
    def resolve(self, files, entry, remap=None):
        files, entry = bundle.normalize_bundle(files, entry)
        return bundle.resolve_bundle(
            files, entry, bundle.normalize_remappings(remap))

    def test_relative_and_alias_imports(self):
        res = self.resolve(
            [{"path": "src/Pool.sol", "source": POOL},
             {"path": "src/Vault.sol", "source": VAULT}],
            "src/Pool.sol")
        self.assertEqual(res["order"], ["src/Vault.sol",
                                        "src/Pool.sol"])
        self.assertEqual(res["unresolved_local"], [])
        self.assertEqual(res["aliases"]["src/Pool.sol"],
                         {"Vault": "Vault"})

    def test_suffix_and_basename_match(self):
        res = self.resolve(
            [{"path": "Pool.sol", "source": POOL},
             {"path": "contracts/Vault.sol", "source": VAULT}],
            "Pool.sol")
        self.assertEqual(res["imports"][0]["resolved"],
                         "contracts/Vault.sol")

    def test_ambiguous_basename_not_guessed(self):
        src = ('pragma solidity 0.8.24;\nimport "./Vault.sol";\n'
               'contract Pool {}')
        res = self.resolve(
            [{"path": "Pool.sol", "source": src},
             {"path": "a/Vault.sol", "source": VAULT},
             {"path": "b/Vault.sol", "source": VAULT}],
            "Pool.sol")
        self.assertEqual(res["imports"][0]["kind"], "ambiguous")
        self.assertEqual(len(res["unresolved_local"]), 1)

    def test_unique_suffix_disambiguates(self):
        src = ('pragma solidity 0.8.24;\nimport "./b/Vault.sol";\n'
               'contract Pool {}')
        res = self.resolve(
            [{"path": "Pool.sol", "source": src},
             {"path": "a/Vault.sol", "source": VAULT},
             {"path": "b/Vault.sol", "source": VAULT}],
            "Pool.sol")
        self.assertEqual(res["imports"][0]["resolved"], "b/Vault.sol")

    def test_external_vs_unresolved_local(self):
        src = ('pragma solidity 0.8.24;\n'
               'import "@openzeppelin/contracts/access/Ownable.sol";\n'
               'import "./Missing.sol";\ncontract Pool {}')
        res = self.resolve([{"path": "Pool.sol", "source": src}],
                           "Pool.sol")
        self.assertEqual([i["spec"] for i in res["external"]],
                         ["@openzeppelin/contracts/access/Ownable.sol"])
        self.assertEqual([i["spec"] for i in res["unresolved_local"]],
                         ["./Missing.sol"])

    def test_remapping_resolves_package_import(self):
        src = ('pragma solidity 0.8.24;\n'
               'import "@openzeppelin/contracts/access/Ownable.sol";\n'
               'contract Pool {}')
        own = "pragma solidity 0.8.24;\ncontract Ownable {}"
        res = self.resolve(
            [{"path": "Pool.sol", "source": src},
             {"path": "lib/oz/access/Ownable.sol", "source": own}],
            "Pool.sol",
            remap={"@openzeppelin/contracts/": "lib/oz/"})
        self.assertEqual(res["imports"][0]["resolved"],
                         "lib/oz/access/Ownable.sol")
        self.assertEqual(res["external"], [])

    def test_cycle_reported_not_hung(self):
        a = ('pragma solidity 0.8.24;\nimport "./B.sol";\n'
             'contract A {}')
        b = ('pragma solidity 0.8.24;\nimport "./A.sol";\n'
             'contract B {}')
        res = self.resolve(
            [{"path": "A.sol", "source": a},
             {"path": "B.sol", "source": b}], "A.sol")
        self.assertTrue(res["cycles"])
        self.assertEqual(sorted(res["order"]), ["A.sol", "B.sol"])

    def test_import_forms(self):
        src = ('import "./A.sol";\nimport * as B from "./B.sol";\n'
               'import {C as D, E} from "./C.sol";\n'
               'import "./D.sol" as F;\n'
               '// import "./Nope.sol";\n')
        imps = bundle.parse_imports(src)
        self.assertEqual([i["spec"] for i in imps],
                         ["./A.sol", "./B.sol", "./C.sol", "./D.sol"])
        self.assertEqual(imps[2]["symbols"],
                         [("C", "D"), ("E", "E")])


class CrossContractTests(unittest.TestCase):
    def test_confused_deputy_positive(self):
        r = scan([{"path": "Pool.sol", "source": POOL},
                  {"path": "Vault.sol", "source": VAULT}],
                 entry="Pool.sol")
        self.assertIn("cross-contract-guard-bypass", ids(r))
        f = [x for x in r["findings"]
             if x["id"] == "cross-contract-guard-bypass"][0]
        self.assertEqual((f["severity"], f["file"], f["line"]),
                         ("high", "Pool.sol", 7))
        edges = r["meta"]["bundle"]["cross_contract"]["call_graph"]
        self.assertEqual(len(edges), 1)
        self.assertFalse(edges[0]["caller_guarded"])
        self.assertTrue(edges[0]["callee_guarded"])

    def test_guarded_caller_negative(self):
        r = scan([{"path": "Pool.sol", "source": POOL_GUARDED},
                  {"path": "Vault.sol", "source": VAULT}],
                 entry="Pool.sol")
        self.assertNotIn("cross-contract-guard-bypass", ids(r))

    def test_owner_identity_mismatch_negative(self):
        # Callee trusts an EOA owner, not the caller contract:
        # edge only, no bypass claim.
        vault = VAULT.replace("address public pool;",
                              "address public owner;").replace(
            "msg.sender == pool", "msg.sender == owner")
        r = scan([{"path": "Pool.sol", "source": POOL},
                  {"path": "Vault.sol", "source": vault}],
                 entry="Pool.sol")
        self.assertNotIn("cross-contract-guard-bypass", ids(r))
        self.assertEqual(
            r["meta"]["bundle"]["cross_contract"]["edges_total"], 1)

    def test_fixed_args_medium_low_confidence(self):
        pool = POOL.replace("vault.mint(msg.sender, amt);",
                            "vault.mint(address(this), 100);")
        r = scan([{"path": "Pool.sol", "source": pool},
                  {"path": "Vault.sol", "source": VAULT}],
                 entry="Pool.sol")
        f = [x for x in r["findings"]
             if x["id"] == "cross-contract-guard-bypass"]
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["severity"], f[0]["confidence"]),
                         ("medium", "low"))

    def test_role_guarded_callee_negative(self):
        vault = """pragma solidity 0.8.24;
contract Vault {
    mapping(address => bool) public minters;
    mapping(address => uint256) public bal;
    function mint(address to, uint256 amt) external {
        require(minters[msg.sender], "no role");
        bal[to] += amt;
    }
}
"""
        r = scan([{"path": "Pool.sol", "source": POOL},
                  {"path": "Vault.sol", "source": vault}],
                 entry="Pool.sol")
        self.assertNotIn("cross-contract-guard-bypass", ids(r))

    def test_unguarded_callee_reach_low(self):
        vault = VAULT.replace(
            '        require(msg.sender == pool, "only pool");\n',
            "")
        r = scan([{"path": "Pool.sol", "source": POOL},
                  {"path": "Vault.sol", "source": vault}],
                 entry="Pool.sol")
        f = [x for x in r["findings"]
             if x["id"] == "cross-contract-unguarded-reach"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "low")

    def test_cast_and_alias_receiver(self):
        pool = """pragma solidity 0.8.24;
import {Vault as V} from "./Vault.sol";
contract Pool {
    V public vault;
    function deposit(uint256 amt) external {
        vault.mint(msg.sender, amt);
    }
    function deposit2(address v, uint256 amt) external {
        V(v).mint(msg.sender, amt);
    }
}
"""
        r = scan([{"path": "Pool.sol", "source": pool},
                  {"path": "Vault.sol", "source": VAULT}],
                 entry="Pool.sol")
        self.assertIn("cross-contract-guard-bypass", ids(r))
        self.assertGreaterEqual(
            r["meta"]["bundle"]["cross_contract"]["edges_total"], 2)

    def test_interface_typed_receiver(self):
        pool = POOL.replace("Vault public vault;",
                            "IVault public vault;")
        r = scan([{"path": "Pool.sol", "source": pool},
                  {"path": "Vault.sol", "source": VAULT}],
                 entry="Pool.sol")
        self.assertIn("cross-contract-guard-bypass", ids(r))

    def test_duplicate_contract_name_not_guessed(self):
        other = VAULT.replace("contract Vault", "contract Vault")
        r = scan([{"path": "Pool.sol", "source": POOL},
                  {"path": "a/Vault.sol", "source": VAULT},
                  {"path": "b/Vault.sol", "source": other}],
                 entry="Pool.sol")
        self.assertNotIn("cross-contract-guard-bypass", ids(r))
        self.assertIn("Vault", r["meta"]["bundle"]
                      ["cross_contract"]["duplicate_contracts"])

    def test_view_callee_no_finding(self):
        pool = POOL.replace("vault.mint(msg.sender, amt);",
                            "vault.bal(msg.sender);")
        r = scan([{"path": "Pool.sol", "source": pool},
                  {"path": "Vault.sol", "source": VAULT}],
                 entry="Pool.sol")
        self.assertNotIn("cross-contract-guard-bypass", ids(r))
        self.assertNotIn("cross-contract-unguarded-reach", ids(r))

    def test_taint_arbitrary_call_positive(self):
        src = """pragma solidity 0.8.24;
contract Exec {
    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
    function execDelegate(address target, bytes calldata data)
        external {
        (bool ok, ) = target.delegatecall(data);
        require(ok);
    }
}
"""
        r = scan([{"path": "Exec.sol", "source": src}])
        cross = [f for f in r["findings"]
                 if f["id"] == "cross-contract-taint-arbitrary-call"]
        # The single-file layer may already flag a line; the cross
        # pass must not double-count it, but the class must surface.
        any_arb = [f for f in r["findings"]
                   if "arbitrary" in f["id"]]
        self.assertTrue(any_arb)
        lines = [f["line"] for f in any_arb]
        self.assertEqual(len(lines), len(set(lines)))

    def test_taint_fixed_target_negative(self):
        src = """pragma solidity 0.8.24;
contract Exec {
    address public impl;
    address public owner;
    function exec(bytes calldata data) external {
        require(msg.sender == owner);
        (bool ok, ) = impl.delegatecall(data);
        require(ok);
    }
}
"""
        r = scan([{"path": "Exec.sol", "source": src}])
        self.assertNotIn("cross-contract-taint-arbitrary-call",
                         ids(r))

    def test_backed_deposit_negative(self):
        pool = POOL.replace(
            "vault.mint(msg.sender, amt);",
            "token.transferFrom(msg.sender, address(this), amt);\n"
            "        vault.mint(msg.sender, amt);").replace(
            "Vault public vault;",
            "Vault public vault;\n    IERC20 public token;")
        r = scan([{"path": "Pool.sol", "source": pool},
                  {"path": "Vault.sol", "source": VAULT}],
                 entry="Pool.sol")
        self.assertNotIn("cross-contract-guard-bypass", ids(r))

    def test_allowlisted_target_negative(self):
        src = """pragma solidity 0.8.24;
contract Exec {
    mapping(address => bool) public allowed;
    function exec(address target, bytes calldata data) external {
        require(allowed[target], "not allowed");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
"""
        r = scan([{"path": "Exec.sol", "source": src}])
        self.assertNotIn("cross-contract-taint-arbitrary-call",
                         ids(r))

    def test_inherited_callee_method_across_files(self):
        base = """pragma solidity 0.8.24;
contract VaultBase {
    address public pool;
    mapping(address => uint256) public bal;
    function mint(address to, uint256 amt) external {
        require(msg.sender == pool, "only pool");
        bal[to] += amt;
    }
}
"""
        vault = ('pragma solidity 0.8.24;\n'
                 'import {VaultBase} from "./VaultBase.sol";\n'
                 'contract Vault is VaultBase {}\n')
        r = scan([{"path": "Pool.sol", "source": POOL},
                  {"path": "Vault.sol", "source": vault},
                  {"path": "VaultBase.sol", "source": base}],
                 entry="Pool.sol")
        self.assertIn("cross-contract-guard-bypass", ids(r))

    def test_unresolved_import_partial_coverage(self):
        r = scan([{"path": "Pool.sol", "source": POOL}],
                 entry="Pool.sol")
        self.assertIn("bundle-unresolved-import", ids(r))
        self.assertTrue(
            r["meta"]["coverage"].startswith("partial"))
        self.assertLessEqual(r["score"], 74)

    def test_external_import_meta_only(self):
        src = ('pragma solidity 0.8.24;\n'
               'import "@openzeppelin/contracts/access/Ownable.sol";\n'
               'contract Pool { function f() external {} }\n')
        r = scan([{"path": "Pool.sol", "source": src}])
        self.assertNotIn("bundle-unresolved-import", ids(r))
        self.assertEqual(
            len(r["meta"]["bundle"]["external_imports"]), 1)

    def test_cycle_info_finding(self):
        a = ('pragma solidity 0.8.24;\nimport "./B.sol";\n'
             'contract A { function f() external {} }')
        b = ('pragma solidity 0.8.24;\nimport "./A.sol";\n'
             'contract B { function g() external {} }')
        r = scan([{"path": "A.sol", "source": a},
                  {"path": "B.sol", "source": b}], entry="A.sol")
        self.assertIn("bundle-import-cycle", ids(r))
        self.assertIsNotNone(r["score"])

    def test_findings_carry_file_and_per_file_line(self):
        r = scan([{"path": "Pool.sol", "source": POOL},
                  {"path": "Vault.sol", "source": VAULT}],
                 entry="Pool.sol")
        for f in r["findings"]:
            if f.get("line"):
                self.assertIn(f.get("file"),
                              ("Pool.sol", "Vault.sol"), f)


class ApiCliMcpTests(unittest.TestCase):
    def test_handle_scan_bundle(self):
        r = app.handle_scan(
            {"kind": "solidity", "entry": "Pool.sol",
             "files": [{"path": "Pool.sol", "source": POOL},
                       {"path": "Vault.sol", "source": VAULT}]})
        self.assertIn("cross-contract-guard-bypass", ids(r))

    def test_handle_scan_validation(self):
        with self.assertRaises(ValueError):  # source XOR files
            app.handle_scan(
                {"kind": "solidity", "source": POOL,
                 "files": [{"path": "Pool.sol", "source": POOL}]})
        with self.assertRaises(ValueError):  # wrong kind
            app.handle_scan(
                {"kind": "rust",
                 "files": [{"path": "Pool.sol", "source": POOL}]})
        with self.assertRaises(ValueError):  # address kind
            app.handle_scan(
                {"kind": "evm", "address": "0x" + "ab" * 20,
                 "files": [{"path": "Pool.sol", "source": POOL}]})
        with self.assertRaises(ValueError):  # entry without files
            app.handle_scan({"kind": "solidity", "source": POOL,
                             "entry": "Pool.sol"})

    def test_single_file_unchanged(self):
        r = app.handle_scan({"kind": "solidity", "source": VAULT})
        self.assertNotIn("bundle", r["meta"])
        for f in r["findings"]:
            self.assertNotIn("file", f)
        r2 = app.scan_solidity(VAULT)
        self.assertEqual(
            [(f["id"], f["line"]) for f in r["findings"]],
            [(f["id"], f["line"]) for f in r2["findings"]])

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_multi_file_and_dir(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "contracts"))
            with open(os.path.join(td, "contracts", "Pool.sol"),
                      "w") as fh:
                fh.write(POOL)
            with open(os.path.join(td, "contracts", "Vault.sol"),
                      "w") as fh:
                fh.write(VAULT)
            code, out, _ = self.run_cli(
                ["scan", "--kind", "solidity",
                 "--file", os.path.join(td, "contracts", "Pool.sol"),
                 "--file", os.path.join(td, "contracts", "Vault.sol"),
                 "--json"])
            self.assertEqual(code, 0)
            r = json.loads(out)
            self.assertIn("cross-contract-guard-bypass", ids(r))
            code, out, _ = self.run_cli(
                ["scan", "--kind", "solidity",
                 "--dir", os.path.join(td, "contracts"),
                 "--entry", "Pool.sol"])
            self.assertEqual(code, 0)
            self.assertIn("Bundle: 2 file(s)", out)
            self.assertIn("Pool.sol:7", out)

    def test_cli_bundle_bad_kind_and_stdin(self):
        code, _, err = self.run_cli(
            ["scan", "--kind", "rust", "--file", "a.sol",
             "--file", "b.sol"])
        self.assertEqual(code, 2)
        self.assertIn("bundle", err)

    def test_mcp_bundle_tool(self):
        names = [t["name"] for t in mcp_server.TOOLS]
        self.assertIn("scan_solidity_bundle", names)
        r = mcp_server.call_tool(
            "scan_solidity_bundle",
            {"entry": "Pool.sol",
             "files": [{"path": "Pool.sol", "source": POOL},
                       {"path": "Vault.sol", "source": VAULT}]})
        self.assertIn("cross-contract-guard-bypass", ids(r))
        with self.assertRaises(ValueError):
            mcp_server.call_tool("scan_solidity_bundle",
                                 {"files": []})
        with self.assertRaises(ValueError):
            mcp_server.call_tool(
                "scan_solidity_bundle",
                {"files": [{"path": "../x.sol",
                            "source": "contract X{}"}]})


if __name__ == "__main__":
    unittest.main()
