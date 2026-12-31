"""Phase 5: optional solc/solar AST + taint layer.

Skips AST assertions when no compiler binary exists (hosted demo
shape); fallback behaviour is asserted unconditionally.
"""
import os
import unittest

import solc_ast

HAS_COMPILER = solc_ast.find_compiler() is not None
P = "pragma solidity ^0.8.20;\n"


@unittest.skipUnless(HAS_COMPILER, "no solc/solar binary")
class TestAstLayer(unittest.TestCase):
    def ids(self, src):
        f, m = solc_ast.analyze(P + src)
        self.assertTrue(m["status"].startswith("ok"), m)
        return [x["id"] for x in f]

    def test_rename_fake_guard_caught(self):
        # owner renamed to x1: name-based layers can miss, AST resolves
        # the state variable by declaration id.
        self.assertIn("ast-fake-guard", self.ids(
            "contract C{address x1;address impl;"
            "function setImpl(address i)public{"
            "bool ok=msg.sender==x1;impl=i;}}"))

    def test_guarded_rename_clean(self):
        self.assertEqual([], self.ids(
            "contract C{address x1;address impl;"
            "function setImpl(address i)public{"
            "require(msg.sender==x1);impl=i;}}"))

    def test_revert_guard_clean(self):
        self.assertEqual([], self.ids(
            "contract C{address x1;address impl;"
            "function setImpl(address i)public{"
            "if(msg.sender!=x1)revert();impl=i;}}"))

    def test_bool_enforced_clean(self):
        self.assertEqual([], self.ids(
            "contract C{address x1;address impl;"
            "function setImpl(address i)public{"
            "bool ok=msg.sender==x1;require(ok);impl=i;}}"))

    def test_param_guard_not_a_guard(self):
        self.assertIn("ast-taint-config-write", self.ids(
            "contract C{address impl;"
            "function setImpl(address who,address i)public{"
            "require(msg.sender==who);impl=i;}}"))

    def test_taint_arbitrary_call(self):
        self.assertIn("ast-taint-arbitrary-call", self.ids(
            "contract C{function exec(address t,bytes calldata d)"
            "public{t.call(d);}}"))

    def test_taint_through_alias(self):
        self.assertIn("ast-taint-arbitrary-call", self.ids(
            "contract C{function exec(address t,bytes calldata d)"
            "public{address u=t;u.call(d);}}"))

    def test_taint_transferfrom_param(self):
        self.assertIn("ast-taint-transferfrom", self.ids(
            "interface T{function transferFrom(address,address,uint)"
            "external;} contract C{function pull(T t,address v,uint a)"
            "public{t.transferFrom(v,address(this),a);}}"))

    def test_own_funds_transferfrom_clean(self):
        self.assertEqual([], self.ids(
            "interface T{function transferFrom(address,address,uint)"
            "external;} contract C{function pull(T t,uint a)"
            "public{t.transferFrom(msg.sender,address(this),a);}}"))

    def test_role_mapping_guard_clean(self):
        self.assertEqual([], self.ids(
            "contract C{mapping(address=>bool) r;address impl;"
            "function setImpl(address i)public{"
            "require(r[msg.sender]);impl=i;}}"))

    def test_else_branch_write_not_gated(self):
        self.assertIn("ast-taint-config-write", self.ids(
            "contract C{address o;address impl;"
            "function f(address i)public{"
            "if(msg.sender==o){}else{impl=i;}}}"))

    def test_or_true_require_not_guard(self):
        self.assertIn("ast-taint-config-write", self.ids(
            "contract C{address o;address impl;"
            "function f(address i)public{"
            "require(msg.sender==o||true);impl=i;}}"))

    def test_noop_modifier_name_not_guard(self):
        self.assertIn("ast-taint-config-write", self.ids(
            "contract C{address impl;modifier onlyDummy(){_;}"
            "function f(address i)public onlyDummy{impl=i;}}"))

    def test_blacklist_not_role_guard(self):
        self.assertIn("ast-taint-config-write", self.ids(
            "contract C{mapping(address=>bool)b;address impl;"
            "function f(address i)public{"
            "require(!b[msg.sender]);impl=i;}}"))

    def test_value_call_empty_data_flagged(self):
        self.assertIn("ast-taint-arbitrary-call", self.ids(
            'contract C{function f(address t)public{'
            't.call{value:1 ether}("");}}'))

    def test_delegatecall_empty_data_flagged(self):
        self.assertIn("ast-taint-arbitrary-call", self.ids(
            'contract C{function f(address t)public{'
            't.delegatecall("");}}'))

    def test_constructor_clean(self):
        self.assertEqual([], self.ids(
            "contract C{address o;constructor(address a){o=a;}}"))

    def test_once_initializer_info_only(self):
        f, _ = solc_ast.analyze(P +
            "contract C{bool init;address o;"
            "function initialize(address a)public{"
            "require(!init);init=true;o=a;}}")
        self.assertEqual([("ast-once-initializer", "info")],
                         [(x["id"], x["severity"]) for x in f])

    def test_internal_helper_guard_clean(self):
        self.assertEqual([], self.ids(
            "contract C{address o;address impl;"
            "function _c()internal{require(msg.sender==o);}"
            "function f(address i)public{_c();impl=i;}}"))

    def test_guard_after_write_not_guard(self):
        self.assertIn("ast-taint-config-write", self.ids(
            "contract C{address o;address impl;"
            "function f(address i)public{"
            "impl=i;require(msg.sender==o);}}"))

    def test_compile_error_no_findings(self):
        f, m = solc_ast.analyze(P + "contract C{function broken(}")
        self.assertEqual([], f)
        self.assertIn("compile-error", m["status"])


class TestFallback(unittest.TestCase):
    def test_disabled_env(self):
        os.environ["HABITSCANNER_NO_SOLC"] = "1"
        try:
            f, m = solc_ast.analyze(P + "contract C{}")
        finally:
            del os.environ["HABITSCANNER_NO_SOLC"]
        self.assertEqual([], f)
        self.assertIn("unavailable", m["status"])

    def test_scan_solidity_still_works(self):
        import app
        r = app.scan_solidity(
            P + "contract C{address x1;address impl;"
            "function setImpl(address i)public{"
            "bool ok=msg.sender==x1;impl=i;}}")
        self.assertIn("solc_ast", r["meta"])
        if HAS_COMPILER:
            self.assertIn("ast-fake-guard",
                          [x["id"] for x in r["findings"]])
            tiers = {x["id"]: x.get("evidence_tier")
                     for x in r["findings"]}
            self.assertEqual("L1", tiers["ast-fake-guard"])


if __name__ == "__main__":
    unittest.main()
