"""Phase 9: Quantum Exposure Graph + Q-Score (Solana)."""
import importlib.util
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import quantum_solana  # noqa: E402
import mcp_server  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "quantum_benchmark",
    os.path.join(os.path.dirname(__file__), "..",
                 "benchmark", "quantum_benchmark.py"))
_qb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_qb)
PAIRS, quantum_bench = _qb.PAIRS, _qb.run

HEAD = _qb.HEAD


def scan(src):
    return quantum_solana.scan_quantum(src)


def ids(src):
    return {f["id"]: f for f in scan(src)["findings"]}


UPGRADE = HEAD + """
pub fn upgrade(ctx: Context<U>) -> Result<()> {
    set_upgrade_authority(program, authority.key())?;
    Ok(())
}
"""
VAULT = HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority, seeds = [b"vault"], bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    require_keys_eq!(ctx.accounts.authority.key(),
                     ctx.accounts.vault.authority);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"""


class Detectors(unittest.TestCase):
    def test_benchmark_pairs_all_hit_safe_clean(self):
        result = quantum_bench()
        self.assertEqual(result["FN"], 0, result["rows"])
        self.assertEqual(result["FP"], 0, result["rows"])
        self.assertEqual(result["TP"], len(PAIRS))
        self.assertEqual(len(PAIRS), 12)

    def test_all_twelve_detector_ids_exist(self):
        self.assertEqual({p[1] for p in PAIRS}, {
            "quantum-upgrade-authority-keypair",
            "quantum-mint-freeze-authority-keypair",
            "quantum-single-key-vault-drain",
            "quantum-ed25519-value-authorization",
            "quantum-secp256k1-authorization",
            "quantum-bls-trusted",
            "quantum-wots-reuse",
            "quantum-hash-truncation",
            "quantum-hndl-encrypted-onchain",
            "quantum-no-migration-path",
            "quantum-pda-safe",
            "quantum-pq-registry-ready"})

    def test_findings_l1_category_evidence_path_fix(self):
        for f in scan(UPGRADE + VAULT)["findings"]:
            self.assertEqual(f["evidence_tier"], "L1")
            self.assertEqual(f["category"], "quantum-readiness")
            self.assertTrue(f["evidence"])
            self.assertTrue(f["exposure_path"])
            self.assertTrue(f["fix"])
            self.assertNotEqual(f["severity"], "critical")

    def test_signature_presence_without_value_gate_clean(self):
        src = HEAD + """
pub fn check(ctx: Context<C>, sig: [u8; 64]) -> Result<()> {
    ed25519_verify(&key, &sig, msg)?;
    let s = secp256k1_recover(&hash, 0, &sig2)?;
    require!(bls_aggregate_verify(&pks, &agg, msg));
    Ok(())
}
"""
        got = ids(src)
        for fid in ("quantum-ed25519-value-authorization",
                    "quantum-secp256k1-authorization",
                    "quantum-bls-trusted"):
            self.assertNotIn(fid, got)

    def test_alt_bn128_pairing_value_gate_flagged(self):
        src = HEAD + """
pub fn release(ctx: Context<R>) -> Result<()> {
    require!(alt_bn128_pairing(&proof));
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"""
        self.assertIn("quantum-bls-trusted", ids(src))

    def test_token2022_permanent_delegate_flagged(self):
        src = HEAD + """
pub fn init(ctx: Context<I>) -> Result<()> {
    let cfg = Token2022 { permanent_delegate: Some(authority.key()),
                          transfer_hook_authority: authority.key() };
    Ok(())
}
"""
        f = ids(src)["quantum-mint-freeze-authority-keypair"]
        self.assertIn("permanent-delegate", f["title"])

    def test_truncation_context_aware(self):
        # Discriminator / PDA seed arrays are not PQ parameters.
        src = HEAD + """
pub struct Acct { pub discriminator: [u8; 8] }
pub fn f(ctx: Context<F>) -> Result<()> {
    let (pda, bump) = Pubkey::find_program_address(&[b"vault"], id);
    Ok(())
}
"""
        self.assertNotIn("quantum-hash-truncation", ids(src))
        # 160-bit in PQ context: medium readiness, not present-day.
        src2 = HEAD + """
pub struct WotsVault { pub root: [u8; 20] } // hash commitment
pub fn spend(ctx: Context<S>) -> Result<()> {
    winternitz_verify(&root, sig, msg)?;
    close_account(vault)?;
    Ok(())
}
"""
        f = ids(src2)["quantum-hash-truncation"]
        self.assertEqual(f["severity"], "medium")
        self.assertFalse(f["present_day"])

    def test_pq_registry_credit_conditions(self):
        # Commitment stored but never verified: no credit.
        stored_only = HEAD + 'pub fn f() { msg!("pq_registry"); }'
        self.assertNotIn("quantum-pq-registry-ready",
                         ids(stored_only))
        # Verified, but update path is a plain Ed25519 signer.
        plain = HEAD + """
pub fn pq_registry_update(ctx: Context<U>) -> Result<()> {
    pub struct U<'info> { pub authority: Signer<'info> }
    verify_ml_dsa(&commitment, &sig, msg)?;
    Ok(())
}
"""
        self.assertNotIn("quantum-pq-registry-ready", ids(plain))


class Suppressors(unittest.TestCase):
    def test_burned_authority_suppresses_and_credits(self):
        src = HEAD + """
pub fn freeze(ctx: Context<F>) -> Result<()> {
    set_upgrade_authority(program, None)?;
    Ok(())
}
"""
        r = scan(src)
        self.assertNotIn("quantum-upgrade-authority-keypair",
                         {f["id"] for f in r["findings"]})
        self.assertIn("burned",
                      {c["label"] for c in r["credits"]})

    def test_pda_mint_authority_suppressed(self):
        _cls, fid, _vuln, safe, _c = PAIRS[1]
        self.assertNotIn(fid, ids(safe))

    def test_multisig_ge3_downgrades_and_credits(self):
        src = UPGRADE + """
pub struct Cfg { pub multisig: Pubkey, pub threshold: u8 }
pub fn cfg() { let c = Cfg { multisig: ms, threshold: 3 }; }
"""
        r = scan(src)
        f = {x["id"]: x for x in r["findings"]}[
            "quantum-upgrade-authority-keypair"]
        self.assertEqual(f["severity"], "medium")  # downgraded
        self.assertIn("does not fix", f["why"])
        self.assertIn("multisig_ge3",
                      {c["label"] for c in r["credits"]})
        # -40 deduction, +10 credit (delays, does not fix)
        self.assertEqual(r["q_score"], 70)

    def test_test_code_ignored(self):
        src = HEAD + """
pub fn ok(ctx: Context<O>) -> Result<()> { Ok(()) }
#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        set_upgrade_authority(program, authority.key());
        winternitz_verify(&root, sig, msg);
    }
}
"""
        got = ids(src)
        self.assertNotIn("quantum-upgrade-authority-keypair", got)
        self.assertNotIn("quantum-wots-reuse", got)

    def test_wots_correct_credits_not_flags(self):
        _cls, fid, _vuln, safe, _c = PAIRS[6]
        r = scan(safe)
        self.assertNotIn(fid, {f["id"] for f in r["findings"]})
        self.assertIn("wots_correct",
                      {c["label"] for c in r["credits"]})


class QScore(unittest.TestCase):
    def test_upgrade_only_arithmetic(self):
        r = scan(UPGRADE)
        self.assertEqual(r["q_score"], 60)   # 100 - 40
        self.assertEqual(r["grade"], "C")

    def test_no_double_count_same_key(self):
        # Same `authority` key: upgrade (-40) + vault drain (-30)
        # counted once at max -> 60, not 30.
        r = scan(UPGRADE + VAULT)
        self.assertEqual(r["q_score"], 60)
        applied = [d for d in r["deductions"] if d["applied"]]
        self.assertEqual(sum(d["applied"] for d in applied), 40)

    def test_distinct_keys_do_stack(self):
        other = VAULT.replace("authority", "treasurer")
        r = scan(UPGRADE + other)
        self.assertEqual(r["q_score"], 30)   # 100 - 40 - 30
        self.assertEqual(r["grade"], "D")

    def test_mint_freeze_same_key_max_only(self):
        _cls, _fid, vuln, _safe, _c = PAIRS[1]
        r = scan(vuln)
        # mint uncapped 25 vs freeze 10, same key -> 25 once
        self.assertEqual(r["q_score"], 75)
        self.assertEqual(r["grade"], "B")

    def test_cap49_active_high_credits_never_mask(self):
        src = HEAD + """
#[derive(Accounts)]
pub struct Spend<'info> {
    #[account(seeds = [b"pq_registry"], bump)]
    pub pq_registry: Account<'info, PqRegistry>,
    #[account(mut, seeds = [b"vault"], bump)]
    pub vault: Account<'info, Vault>,
}
pub fn spend(ctx: Context<Spend>, sig: WotsSignature)
        -> Result<()> {
    winternitz_verify(&root, &sig, msg)?;
    verify_ml_dsa(&commitment, &sig2, msg)?;
    set_upgrade_authority(program, None)?;
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"""
        r = scan(src)
        self.assertIn("quantum-wots-reuse",
                      {f["id"] for f in r["findings"]})
        self.assertLessEqual(r["q_score"], 49)
        self.assertTrue(r["active_high_cap_applied"]
                        or r["q_score"] <= 49)

    def test_truncation_lt128_high_present_day(self):
        _cls, fid, vuln, _safe, _c = PAIRS[7]
        f = ids(vuln)[fid]
        self.assertEqual(f["severity"], "high")
        self.assertTrue(f["present_day"])
        self.assertEqual(scan(vuln)["q_score"], 49)  # cap

    def test_clean_pda_program_grade_a(self):
        _cls, _fid, _vuln, safe, _c = PAIRS[10]
        r = scan(safe)
        self.assertEqual(r["q_score"], 100)
        self.assertEqual(r["grade"], "A")

    def test_grade_boundaries(self):
        for score, grade in [(85, "A"), (84, "B"), (70, "B"),
                             (69, "C"), (50, "C"), (49, "D")]:
            self.assertEqual(
                quantum_solana.grade_for(score)[0], grade)

    def test_transitive_pda_inherits_upgrade_exposure(self):
        r = scan(UPGRADE + VAULT)
        edges = {(e["from"], e["relation"], e["to"])
                 for e in r["exposure_graph"]["edges"]}
        self.assertIn(
            ("upgrade-authority",
             "inherits-exposure-via-program-replacement",
             "vault-pda"), edges)
        pda = {f["id"]: f for f in r["findings"]}["quantum-pda-safe"]
        self.assertIn("Transitive exposure", pda["why"])


class Honesty(unittest.TestCase):
    def test_status_line_always_present(self):
        for src in (UPGRADE, VAULT, HEAD + "pub fn f() {}"):
            r = scan(src)
            self.assertIn("no CRQC exists today", r["status_line"])
            self.assertIn("not an active vulnerability",
                          r["status_line"])
            for f in r["findings"]:
                self.assertEqual(f["status_line"], r["status_line"])

    def test_never_claims_quantum_proof(self):
        for _cls, _fid, vuln, safe, _c in PAIRS:
            for src in (vuln, safe):
                blob = json.dumps(scan(src)).lower()
                self.assertNotIn("quantum-proof", blob)
                self.assertNotIn("quantum proof", blob)
                self.assertNotIn("quantum-safe", blob.replace(
                    "quantum-pda-safe", ""))

    def test_qscore_separate_from_security_score(self):
        r = scan(UPGRADE)
        self.assertFalse(r["security_score_included"])
        self.assertNotIn("score", {k for k in r
                                   if k != "q_score"})

    def test_empty_source_rejected(self):
        with self.assertRaises(ValueError):
            scan("   ")


class BenchFixes(unittest.TestCase):
    """Hermes/DeepSeek kill-test holes H1/H3/H4/H5."""

    def test_h1_helper_verify_called_by_value_fn(self):
        src = HEAD + """
pub fn check_sig(sig: [u8; 64]) -> Result<()> {
    ed25519_verify(&key, &sig, msg)?;
    Ok(())
}
pub fn claim(ctx: Context<C>, sig: [u8; 64]) -> Result<()> {
    check_sig(sig)?;
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"""
        self.assertIn("quantum-ed25519-value-authorization",
                      ids(src))

    def test_h1_sysvar_relayed_verify_plus_value_fn(self):
        src = HEAD + """
pub fn verify_relayed(ctx: Context<V>) -> Result<()> {
    let ix = instructions::load_instruction_at_checked(0, sysvar)?;
    require_keys_eq!(ix.program_id, ed25519_program::ID);
    ed25519_verify(&key, &sig, msg)?;
    Ok(())
}
pub fn payout(ctx: Context<P>) -> Result<()> {
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"""
        self.assertIn("quantum-ed25519-value-authorization",
                      ids(src))

    def test_h3_uncalled_pq_verify_stub_no_credit(self):
        src = HEAD + """
#[derive(Accounts)]
pub struct Claim<'info> {
    #[account(seeds = [b"pq_registry"], bump)]
    pub pq_registry: Account<'info, PqRegistry>,
}
pub fn verify_pq_stub(sig: MlDsaSig) -> Result<()> {
    verify_ml_dsa(&commitment, &sig, msg)?;
    Ok(())
}
pub fn claim(ctx: Context<Claim>) -> Result<()> {
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"""
        self.assertNotIn("quantum-pq-registry-ready", ids(src))

    def test_h4_renamed_settle_drain_flagged(self):
        src = HEAD + """
#[derive(Accounts)]
pub struct Settle<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
pub fn settle(ctx: Context<Settle>, amount: u64) -> Result<()> {
    require_keys_eq!(ctx.accounts.authority.key(),
                     ctx.accounts.vault.authority);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
"""
        self.assertIn("quantum-single-key-vault-drain", ids(src))

    def test_h5_credits_cannot_lift_live_mint_to_a(self):
        src = HEAD + """
pub fn freeze(ctx: Context<F>) -> Result<()> {
    set_upgrade_authority(program, None)?;
    Ok(())
}
#[derive(Accounts)]
pub struct Init<'info> {
    #[account(init, mint::authority = authority,
              mint::freeze_authority = other)]
    pub mint: Account<'info, Mint>,
    pub authority: Signer<'info>,
    pub other: Signer<'info>,
}
"""
        r = scan(src)
        # 100 -25 -10 +20 = 85 raw; capped below A.
        self.assertEqual(r["q_score"], 84)
        self.assertEqual(r["grade"], "B")
        self.assertTrue(r["credit_cap_applied"])


class CliAndMcp(unittest.TestCase):
    def test_cli_quantum_json_and_human(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        src = os.path.join(root, "benchmark", "_q_tmp.rs")
        try:
            with open(src, "w") as fh:
                fh.write(UPGRADE)
            out = subprocess.run(
                [sys.executable, "cli.py", "quantum",
                 "--source", src, "--json"],
                cwd=root, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(json.loads(out.stdout)["q_score"], 60)
            out = subprocess.run(
                [sys.executable, "cli.py", "quantum",
                 "--source", src, "--no-color"],
                cwd=root, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("Q-Score: 60/100", out.stdout)
            self.assertIn("no CRQC exists today", out.stdout)
        finally:
            if os.path.exists(src):
                os.remove(src)

    def test_cli_quantum_empty_exit2(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        out = subprocess.run(
            [sys.executable, "cli.py", "quantum", "--source", "-"],
            cwd=root, input="  \n", capture_output=True, text=True)
        self.assertEqual(out.returncode, 2)

    def test_mcp_quantum_scan_tool(self):
        r = mcp_server.handle_mcp({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "quantum_scan",
                       "arguments": {"source": UPGRADE}}})
        result = r["result"]["structuredContent"]
        self.assertEqual(result["q_score"], 60)
        self.assertIn("no CRQC exists today",
                      result["status_line"])


if __name__ == "__main__":
    unittest.main()
