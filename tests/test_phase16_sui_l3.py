"""Phase 16: Sui cockroach L3 demo (executed sui move test).

Real execution verified 2026-12-31 on Colab with sui CLI
mainnet-v1.86.1: 4/4 tests pass (attacker mints vuln, admin
positive control, attacker blocked guarded, attacker no cap).
Suite mocks the CLI so it stays fast/offline; L3 is claimed only
when all four named tests PASS with rc 0.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cockroach_move  # noqa

PASS_OUT = "\n".join(
    f"[ PASS    ] demo::vault_tests::{t}"
    for t in cockroach_move._SUI_DEMO_TESTS
) + "\nTest result: OK. Total tests: 4; passed: 4; failed: 0\n"


class _R:
    def __init__(self, rc, out):
        self.returncode, self.stdout, self.stderr = rc, out, ""


class SuiDemo(unittest.TestCase):
    def test_demo_package_shipped(self):
        pkg = os.path.join(os.path.dirname(__file__), "..",
                           "examples", "sui-vault-demo")
        for rel in ("Move.toml", "sources/vault.move",
                    "tests/vault_tests.move", "README.md"):
            self.assertTrue(os.path.isfile(os.path.join(pkg, rel)),
                            rel)
        with open(os.path.join(pkg, "sources", "vault.move")) as fh:
            src = fh.read()
        self.assertIn("mint_vuln", src)
        self.assertIn("mint_guarded", src)
        self.assertIn("AdminCap", src)

    def test_l3_only_when_all_four_named_pass(self):
        with mock.patch.dict(os.environ,
                             {"HABITSCANNER_SUI_CLI": "/bin/sui"}), \
                mock.patch.object(cockroach_move.subprocess, "run",
                                  return_value=_R(0, PASS_OUT)) as run:
            out = cockroach_move.execute_sui_demo()
        self.assertEqual(out["tier"], "L3")
        self.assertEqual(out["verdict"], "sui-move-test-proven")
        cmd = run.call_args[0][0]
        self.assertEqual(cmd[1:], ["move", "test", "--path",
                                   cmd[4]])
        self.assertTrue(cmd[4].endswith("sui-vault-demo"))

    def test_partial_pass_is_not_l3(self):
        partial = "\n".join(PASS_OUT.splitlines()[:3]) + "\n"
        with mock.patch.dict(os.environ,
                             {"HABITSCANNER_SUI_CLI": "/bin/sui"}), \
                mock.patch.object(cockroach_move.subprocess, "run",
                                  return_value=_R(0, partial)):
            out = cockroach_move.execute_sui_demo()
        self.assertEqual((out["tier"], out["verdict"]),
                         ("L2", "not-proven"))

    def test_nonzero_rc_is_not_l3(self):
        with mock.patch.dict(os.environ,
                             {"HABITSCANNER_SUI_CLI": "/bin/sui"}), \
                mock.patch.object(cockroach_move.subprocess, "run",
                                  return_value=_R(1, PASS_OUT)):
            out = cockroach_move.execute_sui_demo()
        self.assertEqual(out["tier"], "L2")

    def test_honest_unavailable_without_cli(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(cockroach_move.shutil, "which",
                                  return_value=None):
            out = cockroach_move.execute_sui_demo()
        self.assertEqual((out["tier"], out["verdict"]),
                         ("L2", "unavailable"))
        self.assertIn("no L3 claimed", out["reason"])
        self.assertIn("test_scenario", out["scaffold"])


if __name__ == "__main__":
    unittest.main()
