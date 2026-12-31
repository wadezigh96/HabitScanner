#!/usr/bin/env python3
"""Cockroach Solana execution (phase 8): Rust/Anchor parity with
the EVM cockroach fork pipeline.

Pipeline: cockroach/Hermes attack plan (structured JSON) ->
generated LiteSVM Rust test -> executed LOCALLY (LiteSVM in-process
SVM; never a mainnet transaction, never keys) -> verdict.

L3 is earned ONLY when the exploit test passes against the
vulnerable program AND fails against the guarded variant (negative
control), both executed. Without a Rust toolchain / built program
`.so`, the verdict is honest "unavailable" with the scaffold
emitted for a human to run — never a claimed proof. A model may
PROPOSE the plan; deterministic LiteSVM execution decides.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ACCOUNT_KINDS = ("ATTACKER", "VICTIM", "PDA", "PROGRAM", "SYSTEM",
                  "TOKEN_PROGRAM")


def validate_plan(plan):
    """Plan: {finding_id, instruction, attacker:"ATTACKER",
    accounts:{role: ATTACKER|VICTIM|PDA:seed|PROGRAM|...},
    assert:{account, lamports_delta_at_least},
    negative_control: str}"""
    errs = []
    if not isinstance(plan, dict):
        return False, ["plan is not an object"]
    for k in ("instruction", "accounts", "assert"):
        if k not in plan:
            errs.append(f"missing {k}")
    if errs:
        return False, errs
    if not _IDENT.match(str(plan["instruction"])):
        errs.append("instruction name invalid")
    accts = plan["accounts"]
    if not isinstance(accts, dict) or not accts:
        errs.append("accounts must be a non-empty object")
    else:
        for role, kind in accts.items():
            if not _IDENT.match(str(role)):
                errs.append(f"account role invalid: {role!r}")
            base = str(kind).split(":", 1)[0]
            if base not in _ACCOUNT_KINDS:
                errs.append(f"account kind invalid: {kind!r}")
    asrt = plan["assert"] or {}
    if not _IDENT.match(str(asrt.get("account", ""))):
        errs.append("assert.account invalid")
    try:
        int(asrt.get("lamports_delta_at_least"))
    except (TypeError, ValueError):
        errs.append("assert.lamports_delta_at_least must be an int")
    return (not errs), errs


def parse_hermes_plan(text):
    """Extract+validate a JSON plan from Hermes/model output.
    Model text is untrusted: only validated structure is used."""
    if not text:
        return None, ["empty model output"]
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None, ["no JSON object in model output"]
    try:
        plan = json.loads(m.group(0))
    except ValueError as e:
        return None, [f"JSON parse failed: {e}"]
    ok, errs = validate_plan(plan)
    return (plan if ok else None), errs


def hermes_prompt(finding, source_excerpt):
    return (
        "You are the attack planner for a local security scanner. "
        "Propose ONE structured Solana exploit plan as JSON only, "
        "no prose. It will be executed deterministically in LiteSVM "
        "locally; your output is a proposal, not proof. Schema: "
        "{\"finding_id\": str, \"instruction\": str, \"attacker\": "
        "\"ATTACKER\", \"accounts\": {role: \"ATTACKER\"|\"VICTIM\"|"
        "\"PDA:seed\"|\"PROGRAM\"}, \"assert\": {\"account\": role, "
        "\"lamports_delta_at_least\": number}, \"negative_control\": "
        "str}. Finding: "
        + json.dumps({k: finding.get(k) for k in
                      ("id", "title", "evidence")})[:800]
        + "\nSource excerpt:\n" + (source_excerpt or "")[:3000])


def generate_litesvm_test(plan):
    """Rust LiteSVM test scaffold for the plan. Assertions are
    wired to lamport deltas; instruction data encoding is the
    human TODO (Anchor discriminator + args from the IDL), and the
    test panics until wired — a scaffold that passes untouched
    would be a fake proof."""
    ok, errs = validate_plan(plan)
    if not ok:
        raise ValueError("; ".join(errs))
    ix = plan["instruction"]
    roles = list(plan["accounts"].items())
    metas = "\n".join(
        f"        // {role}: {kind}\n"
        f"        AccountMeta::new({role}_pk, "
        f"{'true' if kind == 'ATTACKER' else 'false'}),"
        for role, kind in roles)
    decls = "\n".join(
        f"    let {role}_pk = Keypair::new().pubkey();"
        f"  // TODO: real {kind} account"
        for role, kind in roles)
    target = plan["assert"]["account"]
    delta = int(plan["assert"]["lamports_delta_at_least"])
    return f'''// HabitScanner cockroach LiteSVM scaffold — LOCAL ONLY.
// Finding: {plan.get("finding_id", "unknown")} instruction: {ix}
// Earns L3 only when exploit_passes_on_vulnerable AND
// exploit_fails_on_guarded both execute green. Never mainnet.
use litesvm::LiteSVM;
use solana_address::Address as Pubkey;
use solana_instruction::{{AccountMeta, Instruction}};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;

fn run_exploit(program_so: &[u8]) -> (bool, i64) {{
    let mut svm = LiteSVM::new();
    let program_id = Pubkey::new_unique();
    svm.add_program(program_id, program_so);
    let attacker = Keypair::new();
    svm.airdrop(&attacker.pubkey(), 10_000_000_000).unwrap();
{decls}
    // TODO: fund/create victim + PDA accounts to the pre-attack
    // state, snapshot lamports of `{target}`.
    let before = svm.get_balance(&{target}_pk).unwrap_or(0) as i64;
    // TODO: Anchor instruction data = sha256("global:{ix}")[..8]
    // ++ borsh args, from the program IDL.
    let data: Vec<u8> = todo!("wire instruction data from IDL");
    let ix = Instruction {{
        program_id,
        accounts: vec![
{metas}
        ],
        data,
    }};
    let tx = Transaction::new_signed_with_payer(
        &[ix], Some(&attacker.pubkey()), &[&attacker],
        svm.latest_blockhash());
    let ok = svm.send_transaction(tx).is_ok();
    let after = svm.get_balance(&{target}_pk).unwrap_or(0) as i64;
    (ok, after - before)
}}

#[test]
fn exploit_passes_on_vulnerable() {{
    let so = include_bytes!("../target/deploy/vulnerable.so");
    let (ok, delta) = run_exploit(so);
    assert!(ok, "exploit instruction failed on vulnerable program");
    assert!(delta >= {delta}, "lamport delta {{delta}} < {delta}");
}}

#[test]
fn exploit_fails_on_guarded() {{
    // Negative control: {plan.get("negative_control", "guarded variant must reject the same call")}
    let so = include_bytes!("../target/deploy/guarded.so");
    let (ok, delta) = run_exploit(so);
    assert!(!ok || delta < {delta},
            "guarded variant still exploitable: delta {{delta}}");
}}
'''


DEMO_PLAN = {
    "finding_id": "deep-rust-authority-not-signer",
    "instruction": "withdraw",
    "attacker": "ATTACKER",
    "accounts": {"vault": "PDA:vault", "authority": "VICTIM",
                 "destination": "ATTACKER",
                 "system_program": "SYSTEM"},
    "assert": {"account": "destination",
               "lamports_delta_at_least": 1_000_000},
    "negative_control": "authority: Signer<'info> — attacker cannot "
                        "sign for the victim authority, tx must fail",
}

DEMO_SOURCE = """\
use anchor_lang::prelude::*;
// VULNERABLE: has_one binds the key, nobody authenticates it.
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    /// CHECK: compared via has_one only — not a signer!
    pub authority: UncheckedAccount<'info>,
    #[account(mut)]
    pub destination: SystemAccount<'info>,
    pub system_program: Program<'info, System>,
}
// GUARDED: pub authority: Signer<'info>,
"""


def toolchain_status():
    cargo = shutil.which("cargo")
    return {"cargo": cargo,
            "rustc": shutil.which("rustc"),
            "anchor": shutil.which("anchor")}


def execute_plan(plan, vulnerable_so=None, guarded_so=None,
                 timeout=300):
    """Execute the LiteSVM scaffold if a Rust toolchain and built
    program .so files are available. Otherwise honest unavailable
    + scaffold. L3 only on executed pass + control fail."""
    ok, errs = validate_plan(plan)
    if not ok:
        return {"tier": "inconclusive", "errors": errs}
    scaffold = generate_litesvm_test(plan)
    tc = toolchain_status()
    if not tc["cargo"] or not vulnerable_so or not guarded_so:
        missing = [k for k in ("cargo",) if not tc[k]]
        if not vulnerable_so or not guarded_so:
            missing.append("built vulnerable/guarded .so")
        return {
            "tier": "unavailable",
            "verdict": "scaffold-only",
            "missing": missing,
            "toolchain": tc,
            "scaffold": scaffold,
            "note": "LiteSVM proof not executed: " +
                    ", ".join(missing) +
                    " unavailable. Scaffold emitted; L3 requires "
                    "executed exploit pass + negative-control fail "
                    "locally. Never mainnet.",
        }
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "src"))
        os.makedirs(os.path.join(td, "tests"))
        os.makedirs(os.path.join(td, "target", "deploy"))
        shutil.copy(vulnerable_so, os.path.join(
            td, "target", "deploy", "vulnerable.so"))
        shutil.copy(guarded_so, os.path.join(
            td, "target", "deploy", "guarded.so"))
        with open(os.path.join(td, "Cargo.toml"), "w") as fh:
            fh.write('[package]\nname = "cockroach-solana"\n'
                     'version = "0.1.0"\nedition = "2021"\n'
                     '[dev-dependencies]\nlitesvm = "0.18"\n'
                     'solana-address = "1"\n'
                     'solana-instruction = "3"\n'
                     'solana-keypair = "3"\n'
                     'solana-signer = "3"\n'
                     'solana-transaction = "4"\n')
        with open(os.path.join(td, "src", "lib.rs"), "w") as fh:
            fh.write("")
        with open(os.path.join(td, "tests", "cockroach.rs"),
                  "w") as fh:
            fh.write(scaffold)
        try:
            proc = subprocess.run(
                [tc["cargo"], "test", "--offline"],
                cwd=td, capture_output=True, text=True,
                timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"tier": "unavailable", "verdict": "exec-failed",
                    "error": str(e), "scaffold": scaffold}
        passed = proc.returncode == 0
        return {
            "tier": "L3" if passed else "inconclusive",
            "verdict": "fork-proven" if passed else "not-proven",
            "stdout_tail": proc.stdout[-2000:],
            "stderr_tail": proc.stderr[-2000:],
            "note": "LiteSVM local execution only; no mainnet "
                    "transaction was sent.",
        }


DEMO_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "examples", "solana-vault-demo")


def execute_demo(timeout=600):
    """Run the shipped LiteSVM demo for real: vault program built
    vulnerable + guarded (examples/solana-vault-demo), exploit
    executed locally in LiteSVM. L3 only if both tests pass:
    drain succeeds on vulnerable, rejected on guarded. Honest
    unavailable when cargo or the built .so files are missing."""
    test_dir = os.path.join(DEMO_DIR, "litesvm-test")
    sos = [os.path.join(DEMO_DIR, "program", "target", "deploy", n)
           for n in ("vulnerable.so", "guarded.so")]
    cargo = shutil.which("cargo")
    if not cargo or not all(os.path.exists(s) for s in sos):
        return {"tier": "unavailable", "verdict": "scaffold-only",
                "missing": (["cargo"] if not cargo else []) +
                (["built vulnerable/guarded .so"]
                 if not all(os.path.exists(s) for s in sos) else []),
                "note": "Build first: see "
                        "examples/solana-vault-demo/README.md. "
                        "LiteSVM local only; never mainnet."}
    try:
        proc = subprocess.run(
            [cargo, "test", "--", "--nocapture"], cwd=test_dir,
            capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"tier": "unavailable", "verdict": "exec-failed",
                "error": str(e)}
    out = proc.stdout + proc.stderr
    passed = (proc.returncode == 0
              and "exploit_passes_on_vulnerable ... ok" in out
              and "exploit_fails_on_guarded ... ok" in out)
    deltas = re.findall(r"(vulnerable|guarded): ok=(\w+) "
                        r"attacker_delta=(-?\d+)", out)
    return {"tier": "L3" if passed else "inconclusive",
            "verdict": "litesvm-proven" if passed else "not-proven",
            "finding_id": DEMO_PLAN["finding_id"],
            "runs": [{"variant": v, "ok": ok == "true",
                      "attacker_delta_lamports": int(d)}
                     for v, ok, d in deltas],
            "note": "LiteSVM local execution only; no mainnet "
                    "transaction was sent."}
