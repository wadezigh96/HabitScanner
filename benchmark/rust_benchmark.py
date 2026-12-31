#!/usr/bin/env python3
"""Seeded vulnerable/safe pairs for Rust/Anchor scanning (phase 8).

Each pair: one vulnerable sample that must produce the named
finding id, one safe sample that must not. Regression seed set,
NOT a holdout accuracy claim.

Usage: python3 benchmark/rust_benchmark.py [--json]
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402

HEAD = "use anchor_lang::prelude::*;\ndeclare_id!(\"11111111111111111111111111111111\");\n"

# (class, finding_id, vulnerable_src, safe_src)
PAIRS = [
    ("authority-not-signer", "deep-rust-authority-not-signer",
     HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    /// CHECK: has_one only
    pub authority: UncheckedAccount<'info>,
}
pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> { Ok(()) }
""",
     HEAD + """
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> { Ok(()) }
"""),
    ("cpi-arbitrary-program", "deep-rust-cpi-arbitrary-program",
     HEAD + """
pub fn proxy(ctx: Context<Proxy>) -> Result<()> {
    let ix = Instruction {
        program_id: ctx.accounts.target_program.key(),
        accounts: vec![],
        data: vec![],
    };
    invoke(&ix, &[])?;
    Ok(())
}
""",
     HEAD + """
pub fn proxy(ctx: Context<Proxy>) -> Result<()> {
    require_keys_eq!(ctx.accounts.target_program.key(), token::ID);
    let ix = Instruction {
        program_id: ctx.accounts.target_program.key(),
        accounts: vec![],
        data: vec![],
    };
    invoke(&ix, &[])?;
    Ok(())
}
"""),
    ("account-confusion", "deep-rust-account-confusion",
     HEAD + """
#[derive(Accounts)]
pub struct Swap<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub user_vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
pub fn swap(ctx: Context<Swap>) -> Result<()> { Ok(()) }
""",
     HEAD + """
#[derive(Accounts)]
pub struct Swap<'info> {
    #[account(mut, seeds = [b"vault"], bump, has_one = authority)]
    pub vault: Account<'info, Vault>,
    #[account(mut, seeds = [b"user", authority.key().as_ref()], bump)]
    pub user_vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
pub fn swap(ctx: Context<Swap>) -> Result<()> { Ok(()) }
"""),
    ("pda-seed-unchecked-user", "deep-rust-pda-seed-unchecked-user",
     HEAD + """
#[derive(Accounts)]
pub struct Claim<'info> {
    #[account(mut, seeds = [b"vault", user.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    /// CHECK: named by caller
    pub user: UncheckedAccount<'info>,
    pub payer: Signer<'info>,
}
pub fn claim(ctx: Context<Claim>) -> Result<()> { Ok(()) }
""",
     HEAD + """
#[derive(Accounts)]
pub struct Claim<'info> {
    #[account(mut, seeds = [b"vault", user.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    pub user: Signer<'info>,
}
pub fn claim(ctx: Context<Claim>) -> Result<()> { Ok(()) }
"""),
    ("pda-bump-from-arg", "deep-rust-pda-bump-from-arg",
     HEAD + """
#[derive(Accounts)]
#[instruction(bump: u8)]
pub struct Claim<'info> {
    #[account(mut, seeds = [b"vault", user.key().as_ref()], bump = bump)]
    pub vault: Account<'info, Vault>,
    pub user: Signer<'info>,
}
pub fn claim(ctx: Context<Claim>, bump: u8) -> Result<()> { Ok(()) }
""",
     HEAD + """
#[derive(Accounts)]
pub struct Claim<'info> {
    #[account(mut, seeds = [b"vault", user.key().as_ref()], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    pub user: Signer<'info>,
}
pub fn claim(ctx: Context<Claim>) -> Result<()> { Ok(()) }
"""),
    ("close-revive", "deep-rust-close-revive",
     HEAD + """
#[derive(Accounts)]
pub struct Reset<'info> {
    #[account(init_if_needed, payer = payer, space = 8 + 32,
              close = payer)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}
pub fn reset(ctx: Context<Reset>) -> Result<()> { Ok(()) }
""",
     HEAD + """
#[derive(Accounts)]
pub struct Reset<'info> {
    #[account(mut, close = authority, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
pub fn reset(ctx: Context<Reset>) -> Result<()> { Ok(()) }
"""),
    ("close-no-zero", "deep-rust-close-no-zero",
     HEAD + """
pub fn close_it(account: &AccountInfo) -> Result<()> {
    **account.lamports.borrow_mut() = 0;
    Ok(())
}
""",
     HEAD + """
pub fn close_it(account: &AccountInfo) -> Result<()> {
    **account.lamports.borrow_mut() = 0;
    account.data.borrow_mut().fill(0);
    account.assign(&system_program::ID);
    Ok(())
}
"""),
    ("missing-owner-check", "deep-rust-missing-owner-check",
     HEAD + """
pub fn read_state(program_id: &Pubkey, accounts: &[AccountInfo])
        -> Result<()> {
    let state_account = &accounts[0];
    let state = State::try_from_slice(&state_account.data.borrow())?;
    Ok(())
}
""",
     HEAD + """
pub fn read_state(program_id: &Pubkey, accounts: &[AccountInfo])
        -> Result<()> {
    let state_account = &accounts[0];
    if state_account.owner != program_id {
        return Err(ProgramError::IncorrectProgramId.into());
    }
    let state = State::try_from_slice(&state_account.data.borrow())?;
    Ok(())
}
"""),
    ("division-before-multiplication",
     "deep-rust-division-before-multiplication",
     HEAD + """
pub fn payout(amount: u64, total: u64, rate: u64) -> u64 {
    let shares = amount / total * rate;
    shares
}
""",
     HEAD + """
pub fn payout(amount: u64, total: u64, rate: u64) -> Result<u64> {
    let shares = amount.checked_mul(rate).ok_or(ErrorCode::Overflow)?
        .checked_div(total).ok_or(ErrorCode::Overflow)?;
    Ok(shares)
}
"""),
]


def run():
    rows = []
    tp = fn = fp = tn = 0
    for cls, fid, vuln, safe in PAIRS:
        v_ids = {f["id"] for f in app.scan_rust(vuln)["findings"]}
        s_ids = {f["id"] for f in app.scan_rust(safe)["findings"]}
        hit, clean = fid in v_ids, fid not in s_ids
        tp += hit
        fn += not hit
        fp += not clean
        tn += clean
        rows.append({"class": cls, "finding_id": fid,
                     "vulnerable_detected": hit,
                     "safe_clean": clean})
    return {"pairs": len(PAIRS), "TP": tp, "FN": fn, "FP": fp,
            "TN": tn, "rows": rows,
            "note": "seeded regression pairs, not holdout accuracy"}


if __name__ == "__main__":
    result = run()
    if "--json" in sys.argv:
        print(json.dumps(result, indent=2))
    else:
        for r in result["rows"]:
            print(f"{r['class']:<36} vuln="
                  f"{'HIT' if r['vulnerable_detected'] else 'MISS'} "
                  f"safe={'clean' if r['safe_clean'] else 'FP'}")
        print(f"TP{result['TP']}/FN{result['FN']}/"
              f"FP{result['FP']}/TN{result['TN']} "
              f"({result['pairs']} pairs, seeded — not holdout)")
    sys.exit(0 if result["FN"] == 0 and result["FP"] == 0 else 1)
