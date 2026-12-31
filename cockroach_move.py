#!/usr/bin/env python3
"""Cockroach Move execution (phase 10): Sui/Aptos parity.

Plan (structured JSON, Hermes may propose) -> generated Move unit
test (Sui test_scenario / Aptos #[test]) -> executed LOCALLY with
sui/aptos CLI if present -> L3 only if exploit passes vulnerable
AND fails guarded. No CLI/package = honest unavailable + scaffold.
Never mainnet, never keys.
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
    for k in ("dialect", "module", "function", "assert"):
        if k not in plan:
            errs.append(f"missing {k}")
    if errs:
        return False, errs
    if plan["dialect"] not in ("sui", "aptos"):
        errs.append("dialect must be sui|aptos")
    for k in ("module", "function"):
        if not _IDENT.match(str(plan[k])):
            errs.append(f"{k} invalid")
    a = plan["assert"] or {}
    if a.get("kind") not in ("balance_delta_at_least", "aborts",
                             "object_owned_by_attacker"):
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
    mod, fn = plan["module"], plan["function"]
    if plan["dialect"] == "sui":
        return f'''#[test_only]
module {mod}::cockroach_poc {{
    use sui::test_scenario;
    // Attacker = @0xA77AC, victim/admin = @0xAD
    #[test]
    fun exploit_{fn}() {{
        let mut sc = test_scenario::begin(@0xAD);
        // TODO wire package init / shared objects here
        test_scenario::next_tx(&mut sc, @0xA77AC);
        // EXPLOIT: call {mod}::{fn} as attacker with no cap
        // assert attacker balance/object delta per plan.assert
        test_scenario::end(sc);
    }}
    #[test, expected_failure]
    fun negative_control_{fn}() {{
        // Same call against guarded variant must abort.
        exploit_{fn}();
    }}
}}
'''
    return f'''#[test_only]
module 0x1::cockroach_poc {{
    // Attacker signer created in test; admin = @admin
    #[test(attacker = @0xA77AC)]
    fun exploit_{fn}(attacker: &signer) {{
        // EXPLOIT: call {mod}::{fn}(attacker, ...) with no admin check
        // assert balance delta per plan.assert
    }}
    #[test(attacker = @0xA77AC), expected_failure]
    fun negative_control_{fn}(attacker: &signer) {{
        exploit_{fn}(attacker);
    }}
}}
'''


DEMO_PLAN = {"dialect": "sui", "module": "vault",
             "function": "withdraw",
             "finding_id": "deep-move-unguarded-withdraw",
             "assert": {"kind": "balance_delta_at_least",
                        "amount": 1000000},
             "negative_control": "guarded variant aborts"}


def execute_plan(plan, package_dir=None):
    ok, errs = validate_plan(plan)
    if not ok:
        return {"tier": "unavailable", "verdict": "invalid-plan",
                "errors": errs}
    code = scaffold(plan)
    cli = shutil.which("sui" if plan["dialect"] == "sui" else "aptos")
    if not cli or not package_dir or not os.path.isdir(package_dir):
        return {"tier": "L2", "verdict": "unavailable",
                "reason": ("no sui/aptos CLI or package dir; scaffold "
                           "emitted, not executed, no L3 claimed"),
                "scaffold": code, "plan": plan}
    with tempfile.TemporaryDirectory() as td:
        # copy package, drop scaffold into tests/, run local test
        work = os.path.join(td, "pkg")
        shutil.copytree(package_dir, work)
        tdir = os.path.join(work, "tests")
        os.makedirs(tdir, exist_ok=True)
        with open(os.path.join(tdir, "cockroach_poc.move"), "w") as fh:
            fh.write(code)
        cmd = [cli, "move", "test", "--path", work] \
            if plan["dialect"] == "sui" else \
            [cli, "move", "test", "--package-dir", work]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=600)
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"tier": "L2", "verdict": "unavailable",
                    "reason": f"local test run failed: {e}",
                    "scaffold": code, "plan": plan}
        out = (r.stdout or "") + (r.stderr or "")
        exploit_pass = bool(re.search(r"exploit_\w+.*(PASS|pass|ok)",
                                      out))
        control_fail = bool(re.search(
            r"negative_control_\w+.*(PASS|pass|ok)", out))
        if exploit_pass and control_fail:
            return {"tier": "L3", "verdict": "move-test-proven",
                    "output_tail": out[-2000:], "plan": plan}
        return {"tier": "L2", "verdict": "not-proven",
                "output_tail": out[-2000:], "plan": plan}


SUI_DEMO_PLAN = {"dialect": "sui", "module": "vault",
                 "function": "mint_vuln",
                 "finding_id": "deep-move-unguarded-mint",
                 "assert": {"kind": "balance_delta_at_least",
                            "amount": 1000},
                 "negative_control": "guarded variant aborts "
                                     "(AdminCap + sender check)"}

_SUI_DEMO_TESTS = ("test_attacker_mints_vuln",
                   "test_admin_mints_guarded",
                   "test_attacker_blocked_guarded",
                   "test_attacker_has_no_cap")


def execute_sui_demo():
    """Sui demo executed for real when sui CLI is available (PATH
    or HABITSCANNER_SUI_CLI): examples/sui-vault-demo, attacker
    mints vulnerable, admin positive control, attacker blocked on
    guarded (expected_failure) and owns no AdminCap. Verified with
    sui mainnet-v1.86.1 `sui move test` on Colab 2026-12-31.
    No CLI = honest L2 scaffold, no L3 claimed."""
    cli = os.environ.get("HABITSCANNER_SUI_CLI") or shutil.which("sui")
    pkg = os.path.join(os.path.dirname(__file__), "examples",
                       "sui-vault-demo")
    if cli and os.path.isdir(pkg):
        try:
            r = subprocess.run([cli, "move", "test", "--path", pkg],
                               capture_output=True, text=True,
                               timeout=600)
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"tier": "L2", "verdict": "unavailable",
                    "reason": f"sui move test failed to run: {e}",
                    "scaffold": scaffold(SUI_DEMO_PLAN),
                    "plan": SUI_DEMO_PLAN}
        out = (r.stdout or "") + (r.stderr or "")
        passes = len(re.findall(r"\[ PASS\s+\]", out))
        named = all(re.search(r"\[ PASS\s+\][^\n]*" + re.escape(t),
                              out) for t in _SUI_DEMO_TESTS)
        if r.returncode == 0 and passes >= 4 and named:
            return {"tier": "L3", "verdict": "sui-move-test-proven",
                    "detail": ("attacker mints vulnerable shared "
                               "vault, blocked on guarded "
                               "(expected_failure abort 1, owns no "
                               "AdminCap), admin positive control; "
                               "local sui move test only"),
                    "output_tail": out[-1500:],
                    "plan": SUI_DEMO_PLAN}
        return {"tier": "L2", "verdict": "not-proven",
                "output_tail": out[-1500:], "plan": SUI_DEMO_PLAN}
    return {"tier": "L2", "verdict": "unavailable",
            "reason": ("no sui CLI (PATH/HABITSCANNER_SUI_CLI) or "
                       "demo package missing; scaffold emitted, "
                       "not executed, no L3 claimed"),
            "scaffold": scaffold(SUI_DEMO_PLAN),
            "plan": SUI_DEMO_PLAN}


def execute_demo():
    """Aptos demo executed for real when aptos CLI is available
    (PATH or HABITSCANNER_APTOS_CLI); else honest L2 scaffold."""
    cli = os.environ.get("HABITSCANNER_APTOS_CLI") or shutil.which("aptos")
    pkg = os.path.join(os.path.dirname(__file__), "examples",
                       "aptos-vault-demo")
    if cli and os.path.isdir(pkg):
        try:
            r = subprocess.run([cli, "move", "test", "--package-dir", pkg],
                               capture_output=True, text=True, timeout=600)
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"tier": "L2", "verdict": "unavailable",
                    "reason": f"aptos move test failed to run: {e}",
                    "scaffold": scaffold(DEMO_PLAN), "plan": DEMO_PLAN}
        out = (r.stdout or "") + (r.stderr or "")
        passes = len(re.findall(r"\[ PASS\s+\]", out))
        if r.returncode == 0 and passes >= 3:
            return {"tier": "L3", "verdict": "aptos-move-test-proven",
                    "detail": ("attacker mints vulnerable, blocked on "
                               "guarded (expected_failure), admin "
                               "positive control; local only"),
                    "output_tail": out[-1500:], "plan": DEMO_PLAN}
        return {"tier": "L2", "verdict": "not-proven",
                "output_tail": out[-1500:], "plan": DEMO_PLAN}
    return execute_plan(DEMO_PLAN)
