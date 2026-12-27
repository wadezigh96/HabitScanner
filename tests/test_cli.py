import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import app
import cli

SCORED = {
    "kind": "tron", "score": 0, "grade": "F",
    "counts": {"high": 1, "info": 1},
    "findings": [
        {"id": "tron-owner-mint", "title": "Owner can mint",
         "severity": "high", "confidence": "high", "line": None,
         "evidence": "issue(uint256)", "why": "Supply can grow.",
         "fix": "Renounce ownership."},
        {"id": "trc20", "title": "TRC20 token", "severity": "info",
         "confidence": "high", "line": None, "evidence": "USDT",
         "why": "Standard interface.", "fix": "No action."},
    ],
    "meta": {"coverage": "address-only (source not available/verified)"},
    "disclaimer": app.DISCLAIMER,
}
UNSCORED = {
    "kind": "tron", "score": None, "grade": "—",
    "counts": {"info": 1},
    "findings": [{"id": "not-found", "title": "Not a contract",
                  "severity": "info", "confidence": "high", "line": None,
                  "evidence": "", "why": "No code.", "fix": "Check address."}],
    "meta": {"coverage": "none"}, "disclaimer": app.DISCLAIMER,
}


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_kinds_lists_all_kinds_and_chains(self):
        code, out, _ = run(["kinds"])
        self.assertEqual(code, 0)
        for kind in list(cli.ADDRESS_KINDS) + list(cli.SOURCE_KINDS):
            self.assertIn(kind, out)
        for chain in app.CHAINS:
            self.assertIn(chain, out)

    def test_version(self):
        code, out, _ = run(["version"])
        self.assertEqual(code, 0)
        self.assertIn(app.VERSION, out)

    def test_scan_human_output_and_exit_0(self):
        with mock.patch.object(app, "handle_scan",
                               return_value=SCORED) as scan:
            code, out, _ = run(["scan", "--kind", "tron",
                                "--address", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"])
        self.assertEqual(code, 0)
        scan.assert_called_once_with(
            {"kind": "tron",
             "address": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"})
        self.assertIn("Score: 0/100  Grade: F", out)
        self.assertIn("Coverage:", out)
        self.assertIn("[1] HIGH", out)
        self.assertIn("Fix: Renounce ownership.", out)
        self.assertIn("not an audit", out)
        self.assertNotIn("\033[", out)  # not a TTY -> no color

    def test_scan_json_output(self):
        with mock.patch.object(app, "handle_scan", return_value=SCORED):
            code, out, _ = run(["scan", "--kind", "evm", "--chain", "base",
                                "--address", "0x" + "ab" * 20, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["score"], 0)

    def test_unscored_exit_3(self):
        with mock.patch.object(app, "handle_scan", return_value=UNSCORED):
            code, out, _ = run(["scan", "--kind", "tron",
                                "--address", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"])
        self.assertEqual(code, 3)
        self.assertIn("unscored", out)

    def test_bad_input_exit_2(self):
        # missing address / wrong flag combo / chain on non-evm
        self.assertEqual(run(["scan", "--kind", "tron"])[0], 2)
        self.assertEqual(run(["scan", "--kind", "tron",
                              "--file", "x.sol"])[0], 2)
        self.assertEqual(run(["scan", "--kind", "tron", "--chain", "base",
                              "--address", "T" + "x" * 33])[0], 2)
        self.assertEqual(run(["scan", "--kind", "solidity",
                              "--address", "0x" + "ab" * 20])[0], 2)
        self.assertEqual(run(["scan", "--kind", "solidity",
                              "--file", "/nonexistent/nope.sol"])[0], 2)

    def test_validation_error_exit_2_without_echoing_secret(self):
        secret = "ab" * 32
        with mock.patch.object(
                app, "handle_scan",
                side_effect=ValueError("That looks like a private key.")):
            code, _, err = run(["scan", "--kind", "tron",
                                "--address", secret])
        self.assertEqual(code, 2)
        self.assertNotIn(secret, err)

    def test_scan_source_file(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".sol", delete=False) as fh:
            fh.write("contract C { function f() public {} }")
            path = fh.name
        try:
            with mock.patch.object(app, "handle_scan",
                                   return_value=SCORED) as scan:
                code, _, _ = run(["scan", "--kind", "solidity",
                                  "--file", path])
            self.assertEqual(code, 0)
            payload = scan.call_args[0][0]
            self.assertEqual(payload["kind"], "solidity")
            self.assertIn("contract C", payload["source"])
        finally:
            os.unlink(path)

    def test_empty_source_file_exit_2(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".sol", delete=False) as fh:
            fh.write("   \n")
            path = fh.name
        try:
            self.assertEqual(
                run(["scan", "--kind", "solidity", "--file", path])[0], 2)
        finally:
            os.unlink(path)

    def test_real_solidity_scan_no_network(self):
        # End-to-end through handle_scan: source kinds never hit network.
        with tempfile.NamedTemporaryFile(
                "w", suffix=".sol", delete=False) as fh:
            fh.write("contract C {\n"
                     "  function f() public { msg.sender.call(\"\"); }\n"
                     "}\n")
            path = fh.name
        try:
            code, out, _ = run(["scan", "--kind", "solidity",
                                "--file", path, "--json"])
            self.assertEqual(code, 0)
            result = json.loads(out)
            self.assertEqual(result["kind"], "solidity")
            self.assertIsNotNone(result["score"])
        finally:
            os.unlink(path)

    def test_max_findings_truncates_human_output(self):
        with mock.patch.object(app, "handle_scan", return_value=SCORED):
            code, out, _ = run(["scan", "--kind", "tron", "--address",
                                "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
                                "--max-findings", "1"])
        self.assertEqual(code, 0)
        self.assertIn("1 more finding(s)", out)
        self.assertNotIn("TRC20 token", out)

    def test_no_color_flag_and_color_format(self):
        colored = cli.format_human(SCORED, color=True, width=80)
        self.assertIn("\033[", colored)
        plain = cli.format_human(SCORED, color=False, width=80)
        self.assertNotIn("\033[", plain)


if __name__ == "__main__":
    unittest.main()
