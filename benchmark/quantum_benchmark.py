#!/usr/bin/env python3
"""Seeded vulnerable/safe pairs for the quantum scanner (phase 9).

Each pair: one exposed sample that must produce the named finding
id, one safe sample that must not. For the two credit detectors
the pair is inverted in spirit: the "safe" sample must earn the
credit and the exposed sample must not. Regression seed set,
labeled seeded — NOT a holdout accuracy claim.

Usage: python3 benchmark/quantum_benchmark.py [--json]
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import quantum_solana  # noqa: E402

HEAD = "use anchor_lang::prelude::*;\ndeclare_id!(\"11111111111111111111111111111111\");\n"

# (class, finding_id, exposed_src, safe_src, credit?)
PAIRS = [
    ("upgrade-authority-keypair",
     "quantum-upgrade-authority-keypair",
     HEAD + """
pub struct Upgrade<'info> { pub upgrade_authority: Signer<'info> }
pub fn upgrade(ctx: Context<Upgrade>) -> Result<()> {
    set_upgrade_authority(program, authority.key())?;
    Ok(())
}
""",
     HEAD + """
pub fn freeze(ctx: Context<Freeze>) -> Result<()> {
    let upgrade_authority = None;
    set_upgrade_authority(program, None)?;
    Ok(())
}
""", False),
    ("mint-freeze-authority-keypair",
     "quantum-mint-freeze-authority-keypair",
     HEAD + """
#[derive(Accounts)]
pub struct Init<'info> {
    #[account(init, mint::decimals = 6, mint::authority = authority,
              mint::freeze_authority = authority)]
    pub mint: Account<'info, Mint>,
    pub authority: Signer<'info>,
}
""",
     HEAD + """
#[derive(Accounts)]
pub struct Init<'info> {
    #[account(init, mint::decimals = 6, mint::authority = vault_pda,
              seeds = [b"vault"], bump)]
    pub mint: Account<'info, Mint>,
    pub vault_pda: Account<'info, Vault>,
}
""", False),
    ("single-key-vault-drain",
     "quantum-single-key-vault-drain",
     HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    require_keys_eq!(ctx.accounts.authority.key(), ctx.accounts.vault.authority);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
""",
     HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, seeds = [b"vault"], bump)]
    pub vault: Account<'info, Vault>,
    pub multisig: Account<'info, Multisig>,
}
pub struct Cfg { pub threshold: u8 }
pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    require!(ctx.accounts.multisig.approved);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
""", False),
    ("ed25519-value-authorization",
     "quantum-ed25519-value-authorization",
     HEAD + """
pub fn claim(ctx: Context<Claim>, sig: [u8; 64]) -> Result<()> {
    ed25519_verify(&ctx.accounts.signer.key(), &sig, msg)?;
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
""",
     HEAD + """
pub fn check(ctx: Context<Check>, sig: [u8; 64]) -> Result<()> {
    ed25519_verify(&ctx.accounts.signer.key(), &sig, msg)?;
    msg!("signature ok, no value moves");
    Ok(())
}
""", False),
    ("secp256k1-authorization",
     "quantum-secp256k1-authorization",
     HEAD + """
pub fn bridge_release(ctx: Context<Release>, sig: [u8; 65]) -> Result<()> {
    let signer = secp256k1_recover(&hash, 0, &sig)?;
    require_keys_eq!(signer, expected);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
""",
     HEAD + """
pub fn identify(ctx: Context<Id>, sig: [u8; 65]) -> Result<()> {
    let signer = secp256k1_recover(&hash, 0, &sig)?;
    msg!("recovered signer for display only");
    Ok(())
}
""", False),
    ("bls-trusted",
     "quantum-bls-trusted",
     HEAD + """
pub fn finalize(ctx: Context<Finalize>) -> Result<()> {
    require!(bls_aggregate_verify(&pubkeys, &agg_sig, msg));
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
""",
     HEAD + """
pub fn finalize(ctx: Context<Finalize>) -> Result<()> {
    require!(ctx.accounts.multisig.approved);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
""", False),
    ("wots-reuse",
     "quantum-wots-reuse",
     HEAD + """
pub fn spend(ctx: Context<Spend>, sig: WotsSignature) -> Result<()> {
    winternitz_verify(&ctx.accounts.vault.root, &sig, msg)?;
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
""",
     HEAD + """
pub fn spend(ctx: Context<Spend>, sig: WotsSignature) -> Result<()> {
    winternitz_verify(&ctx.accounts.vault.root, &sig, msg)?;
    token::transfer(cpi_ctx, amount)?;
    close_account(ctx.accounts.vault.to_account_info())?;
    Ok(())
}
""", False),
    ("hash-truncation",
     "quantum-hash-truncation",
     HEAD + """
pub struct WotsVault { pub root: [u8; 12] } // 96-bit truncated hash commitment
pub fn spend(ctx: Context<Spend>) -> Result<()> {
    winternitz_verify(&ctx.accounts.vault.root, sig, msg)?;
    close_account(ctx.accounts.vault.to_account_info())?;
    Ok(())
}
""",
     HEAD + """
pub struct WotsVault { pub root: [u8; 28] } // 224-bit hash commitment
pub fn spend(ctx: Context<Spend>) -> Result<()> {
    winternitz_verify(&ctx.accounts.vault.root, sig, msg)?;
    close_account(ctx.accounts.vault.to_account_info())?;
    Ok(())
}
""", False),
    ("hndl-encrypted-onchain",
     "quantum-hndl-encrypted-onchain",
     HEAD + """
#[account]
pub struct SecretState {
    pub encrypted_seed: [u8; 64],
    pub ecdh_shared_secret: [u8; 32],
}
""",
     HEAD + """
#[account]
pub struct SecretState {
    pub seed_commitment: [u8; 32],
}
""", False),
    ("no-migration-path",
     "quantum-no-migration-path",
     HEAD + """
pub struct Upgrade<'info> { pub upgrade_authority: Signer<'info> }
pub fn upgrade(ctx: Context<Upgrade>) -> Result<()> {
    set_upgrade_authority(program, authority.key())?;
    Ok(())
}
""",
     HEAD + """
pub struct Upgrade<'info> { pub upgrade_authority: Signer<'info> }
pub fn upgrade(ctx: Context<Upgrade>) -> Result<()> {
    set_upgrade_authority(program, authority.key())?;
    Ok(())
}
pub fn rotate_authority(ctx: Context<Rotate>) -> Result<()> { Ok(()) }
""", False),
    ("pda-safe-credit",
     "quantum-pda-safe",
     HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    require_keys_eq!(ctx.accounts.authority.key(), ctx.accounts.vault.authority);
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
""",
     HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, seeds = [b"vault"], bump)]
    pub vault: Account<'info, Vault>,
}
pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    invoke_signed(&ix, &accounts, &[&[b"vault", &[bump]]])?;
    Ok(())
}
""", True),
    ("pq-registry-ready-credit",
     "quantum-pq-registry-ready",
     HEAD + """
pub fn claim(ctx: Context<Claim>) -> Result<()> {
    msg!("pq_registry commitment stored, never verified");
    Ok(())
}
""",
     HEAD + """
#[derive(Accounts)]
pub struct Claim<'info> {
    #[account(seeds = [b"pq_registry"], bump)]
    pub pq_registry: Account<'info, PqRegistry>,
}
pub fn claim(ctx: Context<Claim>, sig: MlDsaSig) -> Result<()> {
    verify_ml_dsa(&ctx.accounts.pq_registry.commitment, &sig, msg)?;
    token::transfer(cpi_ctx, amount)?;
    Ok(())
}
""", True),
]


def run():
    rows = []
    tp = fn = fp = tn = 0
    for cls, fid, exposed, safe, credit in PAIRS:
        e_ids = {f["id"] for f in
                 quantum_solana.scan_quantum(exposed)["findings"]}
        s_ids = {f["id"] for f in
                 quantum_solana.scan_quantum(safe)["findings"]}
        if credit:
            hit, clean = fid in s_ids, fid not in e_ids
        else:
            hit, clean = fid in e_ids, fid not in s_ids
        tp += hit
        fn += not hit
        fp += not clean
        tn += clean
        rows.append({"class": cls, "finding_id": fid,
                     "credit": credit,
                     "exposed_detected": hit if not credit else clean,
                     "safe_clean": clean if not credit else hit})
    return {"pairs": len(PAIRS), "TP": tp, "FN": fn, "FP": fp,
            "TN": tn, "rows": rows,
            "note": "seeded regression pairs, not holdout accuracy"}


if __name__ == "__main__":
    result = run()
    if "--json" in sys.argv:
        print(json.dumps(result, indent=2))
    else:
        for r in result["rows"]:
            print(f"{r['class']:<36} exposed="
                  f"{'HIT' if r['exposed_detected'] else 'MISS'} "
                  f"safe={'clean' if r['safe_clean'] else 'FP'}")
        print(f"TP{result['TP']}/FN{result['FN']}/"
              f"FP{result['FP']}/TN{result['TN']} "
              f"({result['pairs']} pairs, seeded — not holdout)")
    sys.exit(0 if result["FN"] == 0 and result["FP"] == 0 else 1)
