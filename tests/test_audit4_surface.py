"""Audit-4 surface regressions: frontend, CLI, MCP, docs wording.

Static checks on static/index.html (no browser in the suite) plus
behavioural checks for cli.py / mcp_server.py. The critical frontend
bug: render() moved #filters inside #out, so the next render's
innerHTML rewrite destroyed the filter bar and its handlers.
"""
import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import app
import cli
import mcp_server

ROOT = os.path.join(os.path.dirname(__file__), "..")


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


HTML = read(os.path.join("static", "index.html"))


class FrontendFilters(unittest.TestCase):
    def test_filters_live_outside_out_and_before_findings(self):
        out_at = HTML.index('<div id="out"')
        filters_at = HTML.index('<div id="filters"')
        findings_at = HTML.index('<div id="findings">')
        self.assertLess(out_at, filters_at)
        self.assertLess(filters_at, findings_at)
        # #out is a closed sibling, not the filters' parent.
        self.assertIn('<div id="out" aria-live="polite"></div>', HTML)

    def test_render_never_moves_filters_into_out(self):
        self.assertNotIn("after($('filters'))", HTML)
        self.assertNotIn("appendChild($('filters'))", HTML)
        self.assertIn("$('findings').innerHTML=fh", HTML)

    def test_severity_filter_resets_on_new_scan(self):
        self.assertIn("resetFilter();  // a new scan", HTML)
        self.assertIn("sevFilter='all'", HTML)

    def test_payload_only_sends_fields_for_active_mode(self):
        self.assertIn("const payload=paste?{kind,source:$('source').value}",
                      HTML)
        self.assertIn(":kind==='evm'?{kind,chain:$('chain').value,"
                      "address:$('address').value.trim()}", HTML)
        self.assertIn(":{kind,address:$('address').value.trim()};", HTML)
        # The old all-fields payload (stale source/address) is gone.
        self.assertNotIn("address:$('address').value.trim(),"
                         "source:$('source').value}", HTML)

    def test_near_and_zcash_source_tabs_exist(self):
        self.assertIn('data-k="near_source"', HTML)
        self.assertIn('data-k="zcash_source"', HTML)
        self.assertIn("'near_source','zcash_source'", HTML)

    def test_deep_link_rejects_unknown_kind_and_chain(self):
        self.assertIn("unknown scan kind, so no scan was run", HTML)
        self.assertIn("unsupported chain for this scan", HTML)
        self.assertIn("chains.includes(ch)", HTML)
        # A source-kind link carrying an address is explained, not
        # silently dropped.
        self.assertIn("cannot carry source code in a link", HTML)

    def test_aria_states_timer_and_input_attrs(self):
        self.assertIn('role="group" aria-label="Filter findings '
                      'by severity"', HTML)
        self.assertIn('data-sev="all" class="on" type="button" '
                      'aria-pressed="true"', HTML)
        self.assertNotIn('role="tablist"', HTML)
        self.assertIn('id="elapsed" aria-hidden="true"', HTML)
        self.assertIn('autocapitalize="off" autocorrect="off"', HTML)
        # Inputs at >=16px so mobile browsers do not auto-zoom.
        self.assertIn("input,textarea{font-family:var(--mono);"
                      "font-size:16px}", HTML)
        self.assertNotIn("textarea{min-height:190px;font-size:", HTML)

    def test_copy_fallback_selects_text(self):
        self.assertIn("async function copyText(", HTML)
        self.assertIn("selectText(selectEl)", HTML)
        self.assertIn("Selected — copy manually", HTML)
        self.assertIn("document.execCommand('copy')", HTML)

    def test_cockroach_scope_note_and_per_finding_verdict(self):
        self.assertIn("cr.scope_note", HTML)
        self.assertIn("cockById[f.id]", HTML)
        self.assertIn("Cockroach verdict (local simulation)", HTML)

    def test_version_and_networks_wording(self):
        self.assertIn("v1.7.0", HTML)
        self.assertNotIn("v1.6.3", HTML)
        self.assertIn("10 address kinds · 9 EVM chains", HTML)
        self.assertNotIn("10 networks", HTML)


class CliValidation(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli.main(argv)
            except SystemExit as exc:  # argparse errors exit 2
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_max_findings_zero_and_negative_exit_2(self):
        for value in ("0", "-1", "-200"):
            code, _, err = self.run_cli(
                ["scan", "--kind", "tron", "--address", "T" + "x" * 33,
                 "--max-findings", value])
            self.assertEqual(code, 2, value)
            self.assertIn("--max-findings", err)

    def test_format_human_rejects_non_positive_max_findings(self):
        result = {"kind": "tron", "score": 0, "grade": "F",
                  "counts": {}, "findings": [], "meta": {}}
        for value in (0, -3):
            with self.assertRaises(ValueError):
                cli.format_human(result, max_findings=value)

    def test_empty_whitespace_address_exit_2(self):
        for value in ("", "   ", "\t\n"):
            code, _, _ = self.run_cli(
                ["scan", "--kind", "tron", "--address", value])
            self.assertEqual(code, 2, repr(value))

    def test_whitespace_address_ignored_for_source_kind(self):
        # Empty-input parity: a whitespace-only wrong-side field counts
        # as not provided, so the source scan proceeds.
        scored = {"kind": "solidity", "score": 90, "grade": "A",
                  "counts": {}, "findings": [], "meta": {},
                  "disclaimer": app.DISCLAIMER}
        import tempfile
        with tempfile.NamedTemporaryFile(
                "w", suffix=".sol", delete=False) as fh:
            fh.write("contract C {}")
            path = fh.name
        try:
            with mock.patch.object(app, "handle_scan",
                                   return_value=scored) as scan:
                code, _, _ = self.run_cli(
                    ["scan", "--kind", "solidity", "--address", "  ",
                     "--file", path])
            self.assertEqual(code, 0)
            self.assertEqual(set(scan.call_args[0][0]),
                             {"kind", "source"})
        finally:
            os.unlink(path)


class McpNotifications(unittest.TestCase):
    def test_notification_tools_call_not_executed_not_answered(self):
        with mock.patch.object(app, "handle_scan") as scan:
            reply = mcp_server.handle_mcp({
                "jsonrpc": "2.0", "method": "tools/call",
                "params": {"name": "scan_solidity_source",
                           "arguments": {"source": "contract C {}"}}})
        self.assertIsNone(reply)
        scan.assert_not_called()

    def test_any_notification_gets_no_reply(self):
        for method in ("initialize", "ping", "tools/list",
                       "notifications/initialized", "unknown/method"):
            self.assertIsNone(mcp_server.handle_mcp(
                {"jsonrpc": "2.0", "method": method, "params": {}}),
                method)

    def test_echoed_names_capped_at_64(self):
        long_name = "x" * 500
        reply = mcp_server.handle_mcp(
            {"jsonrpc": "2.0", "id": 1, "method": long_name})
        self.assertIn("x" * 64, reply["error"]["message"])
        self.assertNotIn("x" * 65, reply["error"]["message"])
        reply = mcp_server.handle_mcp({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": long_name, "arguments": {}}})
        self.assertNotIn("x" * 65, reply["error"]["message"])
        with self.assertRaises(ValueError) as ctx:
            mcp_server.call_tool("scan_evm_contract",
                                 {"address": "0x" + "ab" * 20,
                                  "chain": long_name})
        self.assertNotIn("x" * 65, str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            mcp_server.call_tool("scan_solana_program",
                                 {"address": "a", long_name: 1})
        self.assertNotIn("x" * 65, str(ctx.exception))

    def test_stdio_overlong_line_rejected_then_next_served(self):
        ping = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"})
        stdin = io.StringIO(
            "z" * (mcp_server.MAX_STDIO_LINE_CHARS + 10) + "\n"
            + ping + "\n")
        stdout = io.StringIO()
        mcp_server.serve_stdio(stdin, stdout)
        lines = [json.loads(line)
                 for line in stdout.getvalue().splitlines() if line]
        self.assertEqual([line.get("id") for line in lines], [None, 7])
        self.assertIn("too large", lines[0]["error"]["message"])


class DocsWording(unittest.TestCase):
    def test_partial_cache_60s_consistent(self):
        for rel in ("README.md", os.path.join("docs", "SCORING.md"),
                    os.path.join("docs", "ARCHITECTURE.md")):
            text = read(rel)
            self.assertIn("60", text, rel)
            self.assertNotIn("partial/unscored results are never cached",
                             text, rel)
            self.assertNotIn("Partial results are **never cached**",
                             text, rel)

    def test_scoring_discount_and_version(self):
        scoring = read(os.path.join("docs", "SCORING.md"))
        self.assertIn("0.34", scoring)
        self.assertIn("v1.7.0", scoring)

    def test_architecture_no_stale_test_count(self):
        arch = read(os.path.join("docs", "ARCHITECTURE.md"))
        self.assertNotIn("236 tests", arch)
        self.assertIn("cockroach_agent.py", arch)
        self.assertIn("stages 1–2", arch)


if __name__ == "__main__":
    unittest.main()
