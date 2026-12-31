"""Phase 8: deep Anchor/Solana detectors + cockroach LiteSVM."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402
import cockroach_solana  # noqa: E402
import importlib.util  # noqa: E402
_spec = importlib.util.spec_from_file_location(
    "rust_benchmark",
    os.path.join(os.path.dirname(__file__), "..",
                 "benchmark", "rust_benchmark.py"))
_rb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_rb)
PAIRS, rust_bench = _rb.PAIRS, _rb.run


def ids(src):
    return {f["id"]: f for f in app.scan_rust(src)["findings"]}


class DeepRustDetectors(unittest.TestCase):
    def test_benchmark_pairs_all_hit_safe_clean(self):
        result = rust_bench()
        self.assertEqual(result["FN"], 0, result["rows"])
        self.assertEqual(result["FP"], 0, result["rows"])
        self.assertEqual(result["TP"], len(PAIRS))

    def test_authority_not_signer_is_critical_l1(self):
        _cls, fid, vuln, _safe = PAIRS[0]
        f = ids(vuln)[fid]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["evidence_tier"], "L1")

    def test_is_signer_check_suppresses_authority_finding(self):
        _cls, fid, vuln, _safe = PAIRS[0]
        guarded = vuln.replace(
            "pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> "
            "{ Ok(()) }",
            "pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {"
            " require!(ctx.accounts.authority.is_signer); Ok(()) }")
        self.assertNotIn(fid, ids(guarded))

    def test_typed_program_cpi_not_flagged(self):
        src = PAIRS[1][3].replace(
            "require_keys_eq!(ctx.accounts.target_program.key(), "
            "token::ID);", "")
        # still hand-built invoke with variable program -> flagged;
        # typed CpiContext path must stay clean:
        typed = """
use anchor_lang::prelude::*;
declare_id!("11111111111111111111111111111111");
pub fn pay(ctx: Context<Pay>, amount: u64) -> Result<()> {
    token::transfer(CpiContext::new(
        ctx.accounts.token_program.to_account_info(),
        Transfer { from: ctx.accounts.from.to_account_info(),
                   to: ctx.accounts.to.to_account_info(),
                   authority: ctx.accounts.authority.to_account_info() }),
        amount)?;
    Ok(())
}
"""
        self.assertIn("deep-rust-cpi-arbitrary-program", ids(src))
        self.assertNotIn("deep-rust-cpi-arbitrary-program",
                         ids(typed))


class CockroachSolana(unittest.TestCase):
    def test_demo_plan_validates_and_scaffold_has_control(self):
        ok, errs = cockroach_solana.validate_plan(
            cockroach_solana.DEMO_PLAN)
        self.assertTrue(ok, errs)
        scaffold = cockroach_solana.generate_litesvm_test(
            cockroach_solana.DEMO_PLAN)
        self.assertIn("exploit_passes_on_vulnerable", scaffold)
        self.assertIn("exploit_fails_on_guarded", scaffold)
        self.assertIn("LiteSVM", scaffold)
        self.assertIn("todo!", scaffold)  # never passes untouched

    def test_hermes_plan_parsing_rejects_prose_and_bad_kinds(self):
        plan, errs = cockroach_solana.parse_hermes_plan(
            "trust me it drains")
        self.assertIsNone(plan)
        bad = dict(cockroach_solana.DEMO_PLAN)
        bad["accounts"] = {"vault": "WHATEVER"}
        plan, errs = cockroach_solana.parse_hermes_plan(
            __import__("json").dumps(bad))
        self.assertIsNone(plan)
        self.assertTrue(errs)

    def test_execute_without_toolchain_is_honest_unavailable(self):
        out = cockroach_solana.execute_plan(
            cockroach_solana.DEMO_PLAN)
        # This environment may or may not have cargo; without built
        # .so files it can never claim L3.
        self.assertNotEqual(out["tier"], "L3")
        self.assertEqual(out["tier"], "unavailable")
        self.assertIn("scaffold", out)

    def test_invalid_plan_inconclusive_not_crash(self):
        out = cockroach_solana.execute_plan({"instruction": "x"})
        self.assertEqual(out["tier"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
