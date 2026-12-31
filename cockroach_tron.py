#!/usr/bin/env python3
"""Cockroach Tron execution (phase 14): TVM parity.

Plan (structured JSON, Hermes may propose) -> seeded Tron/TVM
vault demo executed LOCALLY via forge (TVM is Solidity-like;
local EVM execution, not a Tron mainnet fork) -> L3 only if the
tx.origin relay drains the vulnerable variant AND the guarded
msg.sender variant rejects the relay AND owner positive control
succeeds. No forge = honest unavailable + scaffold. Never
mainnet, never keys, never broadcast.
"""
import json
import os
import re
import shutil
import subprocess

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def validate_plan(plan):
    errs = []
    if not isinstance(plan, dict):
        return False, ["plan is not an object"]
    for k in ("contract", "method", "assert"):
        if k not in plan:
            errs.append(f"missing {k}")
    if errs:
        return False, errs
    for k in ("contract", "method"):
        if not _IDENT.match(str(plan[k])):
            errs.append(f"{k} invalid")
    a = plan["assert"]
    if not isinstance(a, dict):
        return False, ["assert is not an object"]
    if a.get("kind") not in ("balance_delta_at_least", "reverts",
                             "vault_drained"):
        errs.append("assert.kind unsupported")
    return (not errs), errs


def parse_hermes_plan(raw):
    try:
        plan = json.loads(raw)
    except (ValueError, TypeError):
        m = re.search(r"\{.*\}", raw or "", re.S)
        if not m:
            return None, ["no JSON object in plan"]
        try:
            plan = json.loads(m.group(0))
        except ValueError:
            return None, ["plan JSON unparseable"]
    ok, errs = validate_plan(plan)
    return (plan, []) if ok else (None, errs)


def scaffold(plan):
    return f'''// Cockroach Tron PoC scaffold (forge test, local only)
// Contract: {plan["contract"]}  Method: {plan["method"]}
// 1. Deploy vulnerable (tx.origin auth) + Relay intermediary
// 2. EXPLOIT: owner calls Relay.attack -> {plan["method"]} passes
//    tx.origin check; assert vault drained to Relay
// 3. NEGATIVE CONTROL: guarded msg.sender variant must revert
// 4. POSITIVE CONTROL: owner withdraw on guarded must succeed
// L3 only if 2 drains AND 3 reverts AND 4 succeeds. Never mainnet.
'''


DEMO_PLAN = {"contract": "Vault", "method": "withdraw",
             "finding_id": "deep-tron-tx-origin-auth",
             "assert": {"kind": "vault_drained"},
             "negative_control": "guarded variant rejects relay",
             "positive_control": "owner withdraw succeeds"}


def execute_plan(plan, package_dir=None):
    ok, errs = validate_plan(plan)
    if not ok:
        return {"tier": "unavailable", "verdict": "invalid-plan",
                "errors": errs}
    if plan == DEMO_PLAN:
        return execute_demo()
    return {"tier": "L2", "verdict": "unavailable",
            "reason": ("arbitrary Tron package execution not "
                       "wired; scaffold emitted, not executed, "
                       "no L3 claimed"),
            "scaffold": scaffold(plan), "plan": plan}


def _forge():
    f = shutil.which("forge")
    if f:
        return f
    home = os.path.expanduser("~/.foundry/bin/forge")
    return home if os.path.isfile(home) else None


def execute_demo():
    forge = _forge()
    pkg = os.path.join(os.path.dirname(__file__), "examples",
                       "tron-vault-demo")
    if not forge or not os.path.isdir(pkg):
        return {"tier": "L2", "verdict": "unavailable",
                "reason": "forge or demo package missing; scaffold only",
                "scaffold": scaffold(DEMO_PLAN), "plan": DEMO_PLAN}
    try:
        r = subprocess.run([forge, "test", "-vv"], cwd=pkg,
                           capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"tier": "L2", "verdict": "unavailable",
                "reason": f"forge test failed to run: {e}",
                "scaffold": scaffold(DEMO_PLAN), "plan": DEMO_PLAN}
    out = (r.stdout or "") + (r.stderr or "")
    drained = "[PASS] test_attacker_drains" in out
    rejected = "[PASS] test_guarded_rejects_relay" in out and \
        "[PASS] test_nonowner_origin_rejected" in out
    owner_ok = "[PASS] test_owner_withdraws_guarded" in out
    if r.returncode == 0 and drained and rejected and owner_ok:
        return {"tier": "L3", "verdict": "tron-forge-proven",
                "detail": ("tx.origin relay drains vulnerable TVM "
                           "vault (4 ether to intermediary), guarded "
                           "msg.sender variant rejects relay, owner "
                           "positive control succeeds; local forge "
                           "execution only, not Tron mainnet fork, "
                           "never broadcast"),
                "plan": DEMO_PLAN}
    return {"tier": "L2", "verdict": "not-proven",
            "detail": {"drained": drained, "rejected": rejected,
                       "owner_ok": owner_ok},
            "output_tail": out[-1500:], "plan": DEMO_PLAN}
