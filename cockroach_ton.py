#!/usr/bin/env python3
"""Cockroach TON execution (phase 11): Tact/FunC parity.

Plan (structured JSON, Hermes may propose) -> generated Sandbox
(@ton/sandbox) test -> executed LOCALLY with node if the demo deps
are installed -> L3 only if exploit drains the vulnerable variant
AND the guarded variant keeps funds AND the owner positive control
succeeds. No node/deps = honest unavailable + scaffold.
Never mainnet, never keys, never broadcast.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def validate_plan(plan):
    errs = []
    if not isinstance(plan, dict):
        return False, ["plan is not an object"]
    for k in ("contract", "handler", "assert"):
        if k not in plan:
            errs.append(f"missing {k}")
    if errs:
        return False, errs
    for k in ("contract", "handler"):
        if not _IDENT.match(str(plan[k])):
            errs.append(f"{k} invalid")
    a = plan["assert"] or {}
    if a.get("kind") not in ("balance_delta_at_least", "aborts",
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
    return f'''// Cockroach TON PoC scaffold (Sandbox, local only)
// Contract: {plan["contract"]}  Handler: {plan["handler"]}
const {{ Blockchain }} = require('@ton/sandbox');
const {{ beginCell, toNano, contractAddress }} = require('@ton/core');
// 1. Compile vulnerable + guarded Tact variants (@tact-lang/compiler)
// 2. Deploy each in Blockchain.create() with 5 TON, bounce:false
// 3. EXPLOIT: attacker sends {plan["handler"]} message, no admin rights
//    assert vault drained per plan.assert ({plan["assert"]})
// 4. NEGATIVE CONTROL: same message on guarded variant must keep funds
// 5. POSITIVE CONTROL: owner message on guarded variant must succeed
// L3 only if 3 drains AND 4 keeps AND 5 succeeds. Never mainnet.
'''


DEMO_PLAN = {"contract": "Vault", "handler": "Withdraw",
             "finding_id": "deep-ton-unguarded-handler",
             "assert": {"kind": "vault_drained"},
             "negative_control": "guarded variant keeps funds",
             "positive_control": "owner withdraw succeeds"}


def execute_plan(plan, package_dir=None):
    ok, errs = validate_plan(plan)
    if not ok:
        return {"tier": "unavailable", "verdict": "invalid-plan",
                "errors": errs}
    if plan == DEMO_PLAN or not package_dir:
        return execute_demo()
    return {"tier": "L2", "verdict": "unavailable",
            "reason": ("arbitrary TON package execution not wired; "
                       "scaffold emitted, not executed, no L3 claimed"),
            "scaffold": scaffold(plan), "plan": plan}


def execute_demo():
    """Seeded Tact vault demo executed for real in @ton/sandbox
    when node + demo deps are available; else honest L2 scaffold.
    Deps install into a temp copy, never into the repo tree."""
    node = shutil.which("node")
    npm = shutil.which("npm")
    pkg = os.path.join(os.path.dirname(__file__), "examples",
                       "ton-vault-demo")
    if not node or not os.path.isdir(pkg):
        return {"tier": "L2", "verdict": "unavailable",
                "reason": "node or demo package missing; scaffold only",
                "scaffold": scaffold(DEMO_PLAN), "plan": DEMO_PLAN}
    with tempfile.TemporaryDirectory() as td:
        work = os.path.join(td, "demo")
        shutil.copytree(pkg, work)
        if not os.path.isdir(os.path.join(work, "node_modules")):
            if not npm:
                return {"tier": "L2", "verdict": "unavailable",
                        "reason": "npm missing; cannot install demo deps",
                        "scaffold": scaffold(DEMO_PLAN),
                        "plan": DEMO_PLAN}
            try:
                r = subprocess.run(
                    [npm, "install", "--no-audit", "--no-fund"],
                    cwd=work, capture_output=True, text=True,
                    timeout=600)
            except (OSError, subprocess.TimeoutExpired) as e:
                return {"tier": "L2", "verdict": "unavailable",
                        "reason": f"npm install failed to run: {e}",
                        "scaffold": scaffold(DEMO_PLAN),
                        "plan": DEMO_PLAN}
            if r.returncode != 0:
                return {"tier": "L2", "verdict": "unavailable",
                        "reason": "npm install failed",
                        "output_tail": ((r.stdout or "") +
                                        (r.stderr or ""))[-1500:],
                        "scaffold": scaffold(DEMO_PLAN),
                        "plan": DEMO_PLAN}
        try:
            r = subprocess.run([node, "demo.js"], cwd=work,
                               capture_output=True, text=True,
                               timeout=600)
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"tier": "L2", "verdict": "unavailable",
                    "reason": f"sandbox demo failed to run: {e}",
                    "scaffold": scaffold(DEMO_PLAN), "plan": DEMO_PLAN}
        out = (r.stdout or "") + (r.stderr or "")
        m = re.search(r"\{.*\"proven\":\s*(true|false).*\}", out)
        if r.returncode == 0 and m and m.group(1) == "true":
            return {"tier": "L3", "verdict": "ton-sandbox-proven",
                    "detail": ("attacker drains vulnerable Tact vault "
                               "(~5 TON), guarded keeps funds, owner "
                               "positive control succeeds; local "
                               "Sandbox only, never mainnet"),
                    "output_tail": out[-1500:], "plan": DEMO_PLAN}
        return {"tier": "L2", "verdict": "not-proven",
                "output_tail": out[-1500:], "plan": DEMO_PLAN}
