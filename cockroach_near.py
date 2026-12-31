#!/usr/bin/env python3
"""Cockroach NEAR execution (phase 12): near-sdk parity.

Plan (structured JSON, Hermes may propose) -> seeded near-sdk
vault demo executed LOCALLY via cargo test with near-sdk's mocked
VM context -> L3 only if attacker drains the vulnerable variant
AND the guarded variant rejects the attacker AND the owner
positive control succeeds. No cargo = honest unavailable +
scaffold. Mocked-context unit execution, not a mainnet fork and
not near-workspaces sandbox — labelled as such. Never mainnet,
never keys, never broadcast.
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
    a = plan["assert"] or {}
    if a.get("kind") not in ("balance_delta_at_least", "panics",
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
    return f'''// Cockroach NEAR PoC scaffold (near-sdk unit test, local only)
// Contract: {plan["contract"]}  Method: {plan["method"]}
use near_sdk::test_utils::{{accounts, get_created_receipts,
    VMContextBuilder}};
use near_sdk::testing_env;
// 1. VMContextBuilder: predecessor = attacker account
// 2. EXPLOIT: call {plan["method"]} on vulnerable variant;
//    assert per plan.assert ({plan["assert"]}) + transfer receipts
// 3. NEGATIVE CONTROL: same call on guarded variant must panic
// 4. POSITIVE CONTROL: owner call on guarded variant must succeed
// L3 only if 2 drains AND 3 panics AND 4 succeeds. Never mainnet.
'''


DEMO_PLAN = {"contract": "Vault", "method": "withdraw",
             "finding_id": "deep-near-fake-predecessor-guard",
             "assert": {"kind": "vault_drained"},
             "negative_control": "guarded variant rejects attacker",
             "positive_control": "owner withdraw succeeds"}


def execute_plan(plan, package_dir=None):
    ok, errs = validate_plan(plan)
    if not ok:
        return {"tier": "unavailable", "verdict": "invalid-plan",
                "errors": errs}
    if plan == DEMO_PLAN or not package_dir:
        return execute_demo()
    return {"tier": "L2", "verdict": "unavailable",
            "reason": ("arbitrary NEAR package execution not wired; "
                       "scaffold emitted, not executed, no L3 claimed"),
            "scaffold": scaffold(plan), "plan": plan}


def _cargo():
    c = shutil.which("cargo")
    if c:
        return c, dict(os.environ)
    home_cargo = os.path.expanduser(
        "~/workspace/tools/cargo/bin/cargo")
    if os.path.isfile(home_cargo):
        env = dict(os.environ)
        env.setdefault("RUSTUP_HOME", os.path.expanduser(
            "~/workspace/tools/rustup"))
        env.setdefault("CARGO_HOME", os.path.expanduser(
            "~/workspace/tools/cargo"))
        return home_cargo, env
    return None, dict(os.environ)


def _run(cargo, env, pkg, args):
    try:
        r = subprocess.run([cargo, "test"] + args +
                           ["--", "--nocapture"],
                           cwd=pkg, env=env, capture_output=True,
                           text=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"cargo test failed to run: {e}"
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def execute_demo():
    """Seeded near-sdk vault demo executed for real via cargo test
    (mocked VM context) when cargo is available; else honest L2."""
    cargo, env = _cargo()
    pkg = os.path.join(os.path.dirname(__file__), "examples",
                       "near-vault-demo")
    if not cargo or not os.path.isdir(pkg):
        return {"tier": "L2", "verdict": "unavailable",
                "reason": "cargo or demo package missing; scaffold only",
                "scaffold": scaffold(DEMO_PLAN), "plan": DEMO_PLAN}
    rc1, out1 = _run(cargo, env, pkg, ["attacker_withdraw"])
    if rc1 is None:
        return {"tier": "L2", "verdict": "unavailable",
                "reason": out1, "scaffold": scaffold(DEMO_PLAN),
                "plan": DEMO_PLAN}
    rc2, out2 = _run(cargo, env, pkg,
                     ["--features", "guarded", "attacker_withdraw"])
    rc3, out3 = _run(cargo, env, pkg,
                     ["--features", "guarded", "owner_withdraw"])
    drained = rc1 == 0 and '"attacker_drained":true' in out1
    rejected = rc2 not in (0, None)
    owner_ok = rc3 == 0 and '"owner_ok":true' in out3
    if drained and rejected and owner_ok:
        return {"tier": "L3", "verdict": "near-unit-proven",
                "detail": ("attacker drains vulnerable near-sdk "
                           "vault (mocked VM context), guarded "
                           "variant rejects attacker, owner "
                           "positive control succeeds; local unit "
                           "execution only, not mainnet fork, "
                           "never broadcast"),
                "plan": DEMO_PLAN}
    return {"tier": "L2", "verdict": "not-proven",
            "detail": {"drained": drained, "rejected": rejected,
                       "owner_ok": owner_ok},
            "output_tail": (out1 + out2 + out3)[-1500:],
            "plan": DEMO_PLAN}
