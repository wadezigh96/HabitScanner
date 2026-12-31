#!/usr/bin/env python3
"""Cockroach real fork execution (phase 6).

Pipeline: cockroach/Hermes attack plan (structured JSON) ->
generated Foundry test -> forge executed LOCALLY (local EVM or
fork; never a mainnet transaction) -> verdict.

L3 is earned ONLY when the exploit test passes against the
vulnerable variant AND the same exploit fails/reverts against the
guarded variant (negative control). Anything else stays L2
(simulation) or inconclusive. A model (Hermes/DeepSeek) may
PROPOSE the plan; deterministic forge execution decides the
verdict — model output is never proof.

Zero-dependency scan fallback: importing this module needs only
the stdlib; forge/Hermes absence yields an honest "unavailable"
verdict, never a crash and never a claimed proof.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

ATTACKER = "address(0xA77AC6)"
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SIG = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\((address|uint256|uint|bool|"
                  r"bytes32)?(,(address|uint256|uint|bool|bytes32))*\)$")
_ARG_TYPES = ("address", "uint256", "uint", "bool", "bytes32")


def validate_plan(plan):
    """Validate a structured attack plan. Returns (ok, errors).

    Plan: {finding_id, contract, safe_contract, call: {signature,
    args:[{type,value}]}, assert: {getter, args, equals|at_least}}
    Args values: "ATTACKER" placeholder or literal int/bool/0x..
    """
    errs = []
    if not isinstance(plan, dict):
        return False, ["plan is not an object"]
    for k in ("contract", "call", "assert"):
        if k not in plan:
            errs.append(f"missing {k}")
    if errs:
        return False, errs
    if not _IDENT.match(str(plan["contract"])):
        errs.append("contract name invalid")
    if plan.get("safe_contract") and not _IDENT.match(
            str(plan["safe_contract"])):
        errs.append("safe_contract name invalid")
    call = plan["call"] or {}
    if not _SIG.match(str(call.get("signature", ""))):
        errs.append("call.signature invalid or unsupported types")
    for a in call.get("args", []):
        if not isinstance(a, dict) or a.get("type") not in _ARG_TYPES:
            errs.append(f"call arg invalid: {a!r}")
    asrt = plan["assert"] or {}
    if not _SIG.match(str(asrt.get("getter", ""))):
        errs.append("assert.getter invalid")
    if "equals" not in asrt and "at_least" not in asrt:
        errs.append("assert needs equals or at_least")
    return (not errs), errs


def parse_hermes_plan(text):
    """Extract+validate a JSON plan from Hermes/model output.
    Returns (plan_or_None, errors). Model text is untrusted data:
    only the validated structure is used, never prose claims."""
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
    """Prompt asking Hermes to PROPOSE a structured plan only."""
    return (
        "You are the attack planner for a local security scanner. "
        "Propose ONE structured exploit plan as JSON only, no prose. "
        "It will be executed deterministically on a local fork; your "
        "output is a proposal, not proof. Schema: {\"finding_id\": str, "
        "\"contract\": str, \"safe_contract\": str|null, \"call\": "
        "{\"signature\": \"fn(address,uint256)\", \"args\": [{\"type\": "
        "\"address|uint256|bool\", \"value\": \"ATTACKER\"|number}]}, "
        "\"assert\": {\"getter\": \"shares(address)\", \"args\": [...], "
        "\"at_least\": number}}. Finding: "
        + json.dumps({k: finding.get(k) for k in
                      ("id", "title", "evidence")})[:800]
        + "\nSource excerpt:\n" + (source_excerpt or "")[:3000])


def _sol_arg(a):
    t, v = a["type"], a.get("value")
    if v == "ATTACKER":
        return "ATTACKER"
    if t == "address":
        if not re.match(r"^0x[0-9a-fA-F]{40}$", str(v)):
            raise ValueError(f"bad address arg {v!r}")
        return str(v)
    if t == "bool":
        return "true" if v else "false"
    if t == "bytes32":
        if not re.match(r"^0x[0-9a-fA-F]{64}$", str(v)):
            raise ValueError("bad bytes32 arg")
        return str(v)
    return str(int(v))


def _call_expr(target, spec):
    sig = spec["signature"]
    args = ", ".join(_sol_arg(a) for a in spec.get("args", []))
    return (f'abi.encodeWithSignature("{sig}"'
            + (f", {args}" if args else "") + ")")


def generate_fork_test(plan, source):
    """Solidity test embedding `source`, deploying vulnerable +
    safe variants, attacker executes plan.call, assert getter."""
    ok, errs = validate_plan(plan)
    if not ok:
        raise ValueError("; ".join(errs))
    # strip pragmas/licenses from embedded source, keep contracts
    body = re.sub(r"// SPDX[^\n]*\n|pragma solidity[^;]*;", "", source)
    call = _call_expr("t", plan["call"])
    asrt = plan["assert"]
    gargs = ", ".join(_sol_arg(a) for a in asrt.get("args", []))
    gsig = asrt["getter"]
    if "equals" in asrt:
        check = f"require(got == {int(asrt['equals'])}, \"assert\");"
    else:
        check = f"require(got >= {int(asrt['at_least'])}, \"assert\");"
    safe = plan.get("safe_contract")
    neg = ""
    if safe:
        neg = f"""
    function testNegativeControl() public {{
        {safe} t = new {safe}();
        vm.prank(ATTACKER);
        (bool ok2, ) = address(t).call({call});
        require(!ok2, "negative control: exploit succeeded on safe");
    }}"""
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// HabitScanner cockroach fork execution — LOCAL ONLY, never mainnet.
{body}
interface Vm {{ function prank(address) external; }}
contract CockroachForkTest {{
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address constant ATTACKER = {ATTACKER};
    function testExploit() public {{
        {plan["contract"]} t = new {plan["contract"]}();
        vm.prank(ATTACKER);
        (bool ok1, ) = address(t).call({call});
        require(ok1, "exploit call reverted");
        (bool okg, bytes memory ret) = address(t).staticcall(
            abi.encodeWithSignature("{gsig}"{", " + gargs if gargs else ""}));
        require(okg && ret.length >= 32, "getter failed");
        uint256 got = abi.decode(ret, (uint256));
        {check}
    }}{neg}
}}
"""


def _forge_bin():
    p = shutil.which("forge") or os.path.expanduser("~/.foundry/bin/forge")
    return p if os.path.exists(p) else None


def execute_plan(plan, source, timeout=180):
    """Execute plan locally with forge. Returns verdict dict.
    L3 only if exploit passes AND negative control passes
    (i.e. exploit reverts on safe variant). No safe variant ->
    capped at L2/inconclusive, honestly."""
    ok, errs = validate_plan(plan)
    if not ok:
        return {"verdict": "inconclusive", "tier": "L2",
                "reason": "invalid plan: " + "; ".join(errs)}
    forge = _forge_bin()
    if not forge:
        return {"verdict": "unavailable", "tier": "L2",
                "reason": "forge not installed; simulation only"}
    sol = generate_fork_test(plan, source)
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(f"{td}/test")
        with open(f"{td}/foundry.toml", "w") as fh:
            fh.write('[profile.default]\nsrc="src"\ntest="test"\n'
                     'out="out"\nsolc="0.8.24"\n')
        os.makedirs(f"{td}/src")
        with open(f"{td}/test/CockroachFork.t.sol", "w") as fh:
            fh.write(sol)
        try:
            p = subprocess.run(
                [forge, "test", "--match-contract", "CockroachForkTest",
                 "-vv"], cwd=td, capture_output=True, text=True,
                timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"verdict": "inconclusive", "tier": "L2",
                    "reason": "forge timeout"}
        out = p.stdout + p.stderr
    exploit = "[PASS] testExploit" in out
    neg = "[PASS] testNegativeControl" in out
    has_safe = bool(plan.get("safe_contract"))
    if exploit and has_safe and neg:
        return {"verdict": "fork-proven", "tier": "L3",
                "exploit_pass": True, "negative_control_pass": True,
                "reason": "exploit passed locally; reverted on safe"}
    if exploit and not has_safe:
        return {"verdict": "exploit-executed-no-control", "tier": "L2",
                "exploit_pass": True, "negative_control_pass": False,
                "reason": "no safe variant; L3 requires negative control"}
    return {"verdict": "not-proven", "tier": "L2",
            "exploit_pass": exploit, "negative_control_pass": neg,
            "reason": "exploit did not pass locally",
            "forge_tail": out[-800:]}


DEMO_SOURCE = """
contract VulnerableVault {
    mapping(address => uint256) public shares;
    function mint(address to, uint256 amt) external { shares[to] += amt; }
}
contract SafeVault {
    address public owner = msg.sender;
    mapping(address => uint256) public shares;
    function mint(address to, uint256 amt) external {
        require(msg.sender == owner, "not owner");
        shares[to] += amt;
    }
}
"""

DEMO_PLAN = {
    "finding_id": "deep-unguarded-mint",
    "contract": "VulnerableVault", "safe_contract": "SafeVault",
    "call": {"signature": "mint(address,uint256)", "args": [
        {"type": "address", "value": "ATTACKER"},
        {"type": "uint256", "value": 1000000}]},
    "assert": {"getter": "shares(address)", "args": [
        {"type": "address", "value": "ATTACKER"}], "at_least": 1000000},
}
