#!/usr/bin/env python3
"""Optional solc/solar AST + taint layer (phase 5).

When a Solidity compiler binary is available (env HABITSCANNER_SOLC,
`solc`/`solar` on PATH, ~/.svm/*/solc-*, ~/.foundry/bin/solar, or a
bundled `.solc/solc` fetched at build time), the source is compiled
to a compiler AST and analysed with resolved identifiers: renaming
`owner` to `x1` does not evade guard analysis, because state
variables are tracked by declaration id, not name. Taint flows from
function parameters through assignments to sinks (low-level call
target/data, transferFrom source, address state writes,
selfdestruct beneficiary).

Hosted demo (Render): the existing service has no build step in the
repo, so provisioning is belt-and-braces. `render.yaml` fetches the
pinned solc at build time into `.solc/solc` for blueprint deploys,
and at runtime -- only when Render's own `RENDER=true` platform
variable is present, or `HABITSCANNER_FETCH_SOLC=1` is set -- the
same pinned, SHA-256-verified binary is downloaded once into
`.solc/solc` (temp-dir cache fallback; warmed in a background
thread at server start).
Local/CI runs never download anything implicitly.

Zero-dependency fallback: no compiler, download failure, checksum
mismatch, compile error, timeout, or HABITSCANNER_NO_SOLC=1 -> no
findings, honest status recorded in meta, the regex + structural
layers run unchanged. The hosted demo therefore never breaks; AST
findings are evidence tier L1 (structural).

Build-time fetch (also used by render.yaml):
    python3 solc_ast.py --fetch .solc/solc
"""
import glob
import hashlib
import json
import os
import re
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import threading
import urllib.request

MAX_AST_SOURCE = 400_000
TIMEOUT = 20

# Pinned compiler for hosted provisioning. Latest 0.8.x on purpose:
# 0.9.0 would reject the ubiquitous `pragma solidity ^0.8.x`.
# Filename + SHA-256 from binaries.soliditylang.org/linux-amd64/list.json.
PINNED_SOLC_VERSION = "0.8.39"
PINNED_SOLC_FILE = "solc-linux-amd64-v0.8.39+commit.ce47f2c8"
PINNED_SOLC_URL = ("https://binaries.soliditylang.org/linux-amd64/"
                   + PINNED_SOLC_FILE)
PINNED_SOLC_SHA256 = ("b8b0642d46838575d3177628b685564b52f51f2aee546cb4"
                      "dce781951d23c666")
FETCH_TIMEOUT = 30
FETCH_MAX_BYTES = 32 * 1024 * 1024
FETCH_RETRY_AFTER = 300  # s; a dead network must not tax every scan

_fetch_lock = threading.Lock()
_provisioning = False
_last_fetch_error = None
_last_fetch_failed_at = 0.0


def _is_exec(path):
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _cache_path():
    base = os.environ.get("HABITSCANNER_SOLC_CACHE_DIR") or os.path.join(
        tempfile.gettempdir(), f"habitscanner-solc-{PINNED_SOLC_VERSION}")
    return os.path.join(base, "solc")


def _fetch_dests():
    """Where a runtime download may land, best first: explicit cache
    dir, else the project `.solc/solc` (exec-allowed, same place the
    build fetch puts it; may survive a spin-down), else temp cache
    (always writable, but /tmp can be noexec on some hosts)."""
    if os.environ.get("HABITSCANNER_SOLC_CACHE_DIR"):
        return [_cache_path()]
    return [_bundled_paths()[0], _cache_path()]


def _bundled_paths():
    here = os.path.dirname(os.path.abspath(__file__))
    return [os.path.join(here, ".solc", "solc"),
            os.path.join(here, "vendor", "solc")]


def _local_compiler():
    """Compiler already on disk; never downloads."""
    if os.environ.get("HABITSCANNER_NO_SOLC"):
        return None
    env = os.environ.get("HABITSCANNER_SOLC")
    if _is_exec(env):
        return env
    for name in ("solc", "solar"):
        p = shutil.which(name)
        if p:
            return p
    for pat in (os.path.expanduser("~/.svm/*/solc-*"),
                os.path.expanduser("~/.foundry/bin/solar")):
        for p in sorted(glob.glob(pat)):
            if _is_exec(p):
                return p
    bundled, vendor = _bundled_paths()
    # Only trust our own provisioned locations (.solc/, cache) when
    # they still match the pin; a tampered/truncated file is ignored
    # (and re-fetched when fetching is allowed), never executed.
    for p in (bundled, _cache_path()):
        if _is_exec(p):
            try:
                if _sha256_file(p) == PINNED_SOLC_SHA256:
                    return p
            except OSError:
                pass
    if _is_exec(vendor):  # operator-supplied, like PATH/env
        return vendor
    return None


def _fetch_allowed():
    if os.environ.get("HABITSCANNER_NO_SOLC"):
        return False
    flag = os.environ.get("HABITSCANNER_FETCH_SOLC", "").strip().lower()
    if flag in ("1", "true", "yes"):
        return True
    if flag in ("0", "false", "no"):
        return False
    # Render sets RENDER=true on every service (build + runtime), so
    # the existing dashboard-created service provisions solc with no
    # dashboard change; everywhere else stays download-free.
    return os.environ.get("RENDER", "").strip().lower() == "true"


def _platform_supported():
    return (sys.platform.startswith("linux")
            and platform.machine().lower() in ("x86_64", "amd64"))


def fetch_pinned_solc(dest=None):
    """Download the pinned solc to dest (default: temp cache).

    SHA-256 verified before an atomic rename into place; returns the
    path, or None with the reason kept for honest status reporting.
    An existing dest that already matches the pin is reused.
    """
    global _last_fetch_error, _last_fetch_failed_at
    if dest is None:
        for candidate in _fetch_dests():
            got = fetch_pinned_solc(candidate)
            if got:
                return got
            # Only a local write problem (read-only project dir,
            # noexec mount) is worth trying the next dest for; a
            # network/checksum failure would just repeat.
            if not (_last_fetch_error or "").split(":")[0] in (
                    "PermissionError", "OSError", "NotADirectoryError",
                    "IsADirectoryError", "FileNotFoundError"):
                break
        return None
    if _is_exec(dest):
        try:
            if _sha256_file(dest) == PINNED_SOLC_SHA256:
                return dest
        except OSError:
            pass
    if not _platform_supported():
        _last_fetch_error = (f"unsupported platform "
                             f"{sys.platform}/{platform.machine()}")
        return None
    tmp = None
    try:
        os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
        fd, tmp = tempfile.mkstemp(
            dir=os.path.dirname(os.path.abspath(dest)),
            prefix=".solc-download-")
        h, total = hashlib.sha256(), 0
        req = urllib.request.Request(
            PINNED_SOLC_URL,
            headers={"User-Agent": "HabitScanner solc provisioning"})
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp, \
                os.fdopen(fd, "wb") as fh:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > FETCH_MAX_BYTES:
                    raise ValueError("download exceeds size cap")
                h.update(chunk)
                fh.write(chunk)
        if h.hexdigest() != PINNED_SOLC_SHA256:
            raise ValueError("SHA-256 mismatch for pinned solc")
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
        tmp = None
        _last_fetch_error = None
        return dest
    except Exception as e:  # network, HTTP, checksum, disk: all fallback
        _last_fetch_error = f"{type(e).__name__}: {e}"[:160]
        _last_fetch_failed_at = time.monotonic()
        return None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def find_compiler():
    """Local compiler if present; on Render (or explicit opt-in)
    fetch the pinned solc once, under a lock, then reuse the cache."""
    global _provisioning
    local = _local_compiler()
    if local or not _fetch_allowed():
        return local
    if (time.monotonic() - _last_fetch_failed_at) < FETCH_RETRY_AFTER \
            and _last_fetch_error:
        return None  # recent failure: honest fallback, retry later
    with _fetch_lock:
        local = _local_compiler()  # another thread may have fetched
        if local:
            return local
        _provisioning = True
        try:
            return fetch_pinned_solc()
        finally:
            _provisioning = False


def warm_compiler_async():
    """Start provisioning in a daemon thread (server startup), so
    the first Solidity scan does not pay the download. Returns the
    thread, or None when no fetch is needed/allowed."""
    if _local_compiler() or not _fetch_allowed():
        return None
    t = threading.Thread(target=find_compiler, name="solc-provision",
                         daemon=True)
    t.start()
    return t


def compiler_status():
    """Non-blocking status for /api/health; never downloads."""
    if os.environ.get("HABITSCANNER_NO_SOLC"):
        return {"available": False, "status": "unavailable (disabled via "
                "HABITSCANNER_NO_SOLC)", "pinned_solc": PINNED_SOLC_VERSION}
    local = _local_compiler()
    if local:
        return {"available": True,
                "status": f"ok ({os.path.basename(local)})",
                "pinned_solc": PINNED_SOLC_VERSION}
    if _provisioning:
        status = f"provisioning pinned solc {PINNED_SOLC_VERSION}"
    elif _last_fetch_error:
        status = f"unavailable (solc fetch failed: {_last_fetch_error})"
    elif _fetch_allowed():
        status = f"provisioning pending (pinned solc {PINNED_SOLC_VERSION})"
    else:
        status = "unavailable (no solc/solar binary)"
    return {"available": False, "status": status,
            "pinned_solc": PINNED_SOLC_VERSION}


def _unavailable_status():
    return compiler_status()["status"]


def compile_ast(src, compiler=None):
    """Returns (ast, status). ast None when unavailable/failed."""
    compiler = compiler or find_compiler()
    if not compiler:
        return None, _unavailable_status()
    if len(src) > MAX_AST_SOURCE:
        return None, f"skipped (source > {MAX_AST_SOURCE} chars)"
    inp = {"language": "Solidity",
           "sources": {"input.sol": {"content": src}},
           "settings": {"outputSelection": {"*": {"": ["ast"]}}}}
    try:
        p = subprocess.run([compiler, "--standard-json"],
                           input=json.dumps(inp), capture_output=True,
                           text=True, timeout=TIMEOUT)
        out = json.loads(p.stdout or "{}")
    except Exception as e:  # timeout, bad JSON, exec failure
        return None, f"failed ({type(e).__name__})"
    ast = ((out.get("sources") or {}).get("input.sol") or {}).get("ast")
    if not ast:
        errs = [e.get("message", "") for e in out.get("errors") or []
                if e.get("severity") == "error"]
        return None, "compile-error" + (f": {errs[0][:120]}" if errs else "")
    return ast, f"ok ({os.path.basename(compiler)})"


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def _line(src, node):
    try:
        off = int(str(node.get("src", "0")).split(":")[0])
    except ValueError:
        return None
    return src.count("\n", 0, off) + 1


def _evidence(src, node):
    try:
        off, ln = (int(x) for x in str(node.get("src", "0:0")).split(":")[:2])
    except ValueError:
        return ""
    return src[off:off + ln].strip()[:200]


def _is_msg_sender(n):
    return (n.get("nodeType") == "MemberAccess"
            and n.get("memberName") == "sender"
            and (n.get("expression") or {}).get("name") == "msg")


def _refs(n):
    return {x.get("referencedDeclaration") for x in _walk(n)
            if x.get("nodeType") == "Identifier"}


class _Fn:
    pass


def analyze(src, compiler=None):
    """Returns (findings, meta). Finding shape matches app.finding."""
    ast, status = compile_ast(src, compiler)
    meta = {"status": status, "parser": "solc AST + taint (optional)"}
    if not ast:
        return [], meta
    # Declaration tables by id (rename-proof).
    state_vars, contracts = {}, []
    for n in _walk(ast):
        if n.get("nodeType") == "ContractDefinition":
            contracts.append(n)
        if n.get("nodeType") == "VariableDeclaration" and n.get("stateVariable"):
            state_vars[n["id"]] = n
    findings = []

    def add(fid, title, sev, conf, node, why, fix):
        findings.append({"id": fid, "title": title, "severity": sev,
                         "confidence": conf, "line": _line(src, node),
                         "evidence": _evidence(src, node),
                         "why": why, "fix": fix,
                         "evidence_tier": "L1"})

    n_funcs = 0
    for contract in contracts:
        for fn in contract.get("nodes") or []:
            if fn.get("nodeType") != "FunctionDefinition" or not fn.get("body"):
                continue
            if fn.get("kind") == "constructor":
                continue
            if fn.get("visibility") not in ("public", "external"):
                continue
            if fn.get("stateMutability") in ("view", "pure"):
                continue
            n_funcs += 1
            params = {p["id"]: p for p in
                      (fn.get("parameters") or {}).get("parameters") or []}
            body = fn["body"]
            nodes = list(_walk(body))

            # --- guard analysis on resolved identifiers ---
            # Enforced: sender comparison vs a STATE variable (any
            # name) inside require/assert/if-revert, or a bool local
            # holding such a comparison later enforced, or a
            # role-mapping lookup keyed by msg.sender in require/if.
            # Param comparison never counts (caller supplies it).
            def sender_cmp(n):
                if n.get("nodeType") != "BinaryOperation" or \
                        n.get("operator") not in ("==", "!="):
                    return False
                sides = [n.get("leftExpression") or {},
                         n.get("rightExpression") or {}]
                if not any(_is_msg_sender(s) for s in sides):
                    return False
                other = sides[1] if _is_msg_sender(sides[0]) else sides[0]
                return bool(_refs(other) & set(state_vars))

            bool_locals = {}
            for n in nodes:
                if n.get("nodeType") == "VariableDeclarationStatement" \
                        and n.get("initialValue") \
                        and sender_cmp(n["initialValue"]):
                    for d in n.get("declarations") or []:
                        if d:
                            bool_locals[d["id"]] = n
            guard_offsets, fake_guard, once_init = [], None, False
            def _off(n):
                try:
                    return int(str(n.get('src','0')).split(':')[0])
                except ValueError:
                    return 0
            for n in nodes:
                if n.get("nodeType") == "FunctionCall":
                    callee = (n.get("expression") or {}).get("name")
                    if callee in ("require", "assert"):
                        for a in n.get("arguments") or []:
                            if any(x.get("nodeType") == "BinaryOperation"
                                   and x.get("operator") == "||"
                                   for x in _walk(a)):
                                continue
                            if any(sender_cmp(x) for x in _walk(a)):
                                guard_offsets.append(_off(n))
                            if _refs(a) & set(bool_locals):
                                guard_offsets.append(_off(n))
                            # role mapping: roles[msg.sender] in require
                            for x in _walk(a):
                                if x.get("nodeType") == "IndexAccess" and \
                                        not (a.get("nodeType") == "UnaryOperation"
                                             and a.get("operator") == "!") and \
                                        _is_msg_sender(x.get("indexExpression") or {}) and \
                                        _refs(x.get("baseExpression") or {}) & set(state_vars):
                                    guard_offsets.append(_off(n))
                if n.get("nodeType") == "IfStatement":
                    cond = n.get("condition") or {}
                    if any(sender_cmp(x) for x in _walk(cond)) or \
                            (_refs(cond) & set(bool_locals)):
                        # Only counts when a branch actually exits
                        # (revert/return); if(ok){}else{write} does
                        # not gate anything.
                        for branch in (n.get("trueBody"),
                                       n.get("falseBody")):
                            if branch and any(
                                    x.get("nodeType") in
                                    ("RevertStatement", "Return")
                                    or (x.get("nodeType") == "FunctionCall"
                                        and (x.get("expression") or {})
                                        .get("name") == "revert")
                                    for x in _walk(branch)):
                                guard_offsets.append(_off(n))
            if bool_locals and not guard_offsets:
                fake_guard = next(iter(bool_locals.values()))
            # Once-only initializer: require(!flag) with flag a state
            # bool set true in the same function gates re-entry.
            for n in nodes:
                if n.get("nodeType") == "FunctionCall" and \
                        (n.get("expression") or {}).get("name") == "require":
                    for a in n.get("arguments") or []:
                        if a.get("nodeType") == "UnaryOperation" and \
                                a.get("operator") == "!" and \
                                (_refs(a) & set(state_vars)):
                            flag = next(iter(_refs(a) & set(state_vars)))
                            for m in nodes:
                                if m.get("nodeType") == "Assignment" and \
                                        flag in _refs(m.get("leftHandSide") or {}) and \
                                        (m.get("rightHandSide") or {}).get("value") in (True, "true"):
                                    once_init = True
            # Modifier presence: resolved modifier definitions whose
            # body enforces a sender check, or conventional names.
            for m in fn.get("modifiers") or []:
                name = ((m.get("modifierName") or {}).get("name") or "")
                if name in ("onlyOwner", "onlyAdmin", "onlyRole",
                            "onlyGovernance", "onlyOperator",
                            "onlyMinter", "onlyPauser", "onlyGuardian",
                            "auth", "authorized", "restricted"):
                    guard_offsets.append(0)

            # Internal helper guard: _check() whose body enforces.
            _helpers = {f2.get("name"): f2 for f2 in
                        contract.get("nodes") or []
                        if f2.get("nodeType") == "FunctionDefinition"
                        and f2.get("body")}
            for n in nodes:
                if n.get("nodeType") == "FunctionCall":
                    h = _helpers.get((n.get("expression") or {}).get("name"))
                    if h is not None and h is not fn and any(
                            sender_cmp(x) for x in _walk(h["body"])):
                        guard_offsets.append(_off(n))
            # Bool local used in a conditional expression gates too.
            if bool_locals and any(
                    n.get("nodeType") == "Conditional" and
                    (_refs(n.get("condition") or {}) & set(bool_locals))
                    for n in nodes):
                guard_offsets.append(0)
            enforced = bool(guard_offsets)
            # --- taint: params -> assignments -> sinks ---
            tainted = set(params)
            for _ in range(4):  # fixpoint over assignments
                grew = False
                for n in nodes:
                    if n.get("nodeType") == "VariableDeclarationStatement" \
                            and n.get("initialValue") \
                            and (_refs(n["initialValue"]) & tainted):
                        for d in n.get("declarations") or []:
                            if d and d["id"] not in tainted:
                                tainted.add(d["id"]); grew = True
                    if n.get("nodeType") == "Assignment" and \
                            (_refs(n.get("rightHandSide") or {}) & tainted):
                        for r in _refs(n.get("leftHandSide") or {}):
                            if r not in tainted and r not in state_vars:
                                tainted.add(r); grew = True
                if not grew:
                    break

            def is_tainted(n):
                return bool(_refs(n or {}) & tainted)

            # Allowlist gate: require(allowedTargets[target]) with a
            # tainted index, before the call, pins the target even
            # though no sender guard exists (router/facet shape).
            allowlist_offsets = []
            for n in nodes:
                if n.get("nodeType") == "FunctionCall" and \
                        (n.get("expression") or {}).get("name") in \
                        ("require", "assert"):
                    for a in n.get("arguments") or []:
                        for x in _walk(a):
                            if x.get("nodeType") != "IndexAccess":
                                continue
                            _base = _refs(x.get("baseExpression")
                                          or {}) & set(state_vars)
                            _names = " ".join(
                                state_vars[i].get("name") or ""
                                for i in _base)
                            if _base and re.search(
                                    r"allowed|allowlist|whitelist|"
                                    r"approved|registered|facets|"
                                    r"targets|routers", _names, re.I) \
                                    and is_tainted(
                                        x.get("indexExpression")):
                                allowlist_offsets.append(_off(n))
            fname = fn.get("name") or fn.get("kind") or "function"
            for n in nodes:
                # State writes (resolved declaration).
                if n.get("nodeType") == "Assignment":
                    lhs_refs = _refs(n.get("leftHandSide") or {})
                    written = lhs_refs & set(state_vars)
                    if written and not any(g < _off(n) for g in guard_offsets):
                        var = state_vars[next(iter(written))]
                        vtype = (var.get("typeDescriptions") or {}).get(
                            "typeString", "")
                        if fake_guard is not None:
                            add("ast-fake-guard",
                                f"AST: fake guard in {fname}() — sender "
                                "comparison computed but never enforced",
                                "critical", "medium", fake_guard,
                                "Compiler AST: the msg.sender comparison "
                                "result is stored in a local that no "
                                "require/assert/if enforces, and the "
                                "function writes state. Renaming the "
                                "owner variable does not hide this: the "
                                "comparison is against a state variable "
                                "by declaration id.",
                                "require(msg.sender == <owner state var>, "
                                "\"not owner\"); before the write.")
                            fake_guard = None  # once per function
                        elif once_init and vtype == "address":
                            add("ast-once-initializer",
                                f"AST: {fname}() once-only initializer "
                                "is front-runnable until called",
                                "info", "medium", n,
                                "A state flag makes this callable once, "
                                "but anyone can be first; deploy and "
                                "initialize atomically.",
                                "Initialize in constructor or via "
                                "factory in the same transaction.")
                        elif vtype == "address" and is_tainted(
                                n.get("rightHandSide")):
                            add("ast-taint-config-write",
                                f"AST taint: {fname}() writes caller-"
                                "supplied address to state unguarded",
                                "high", "medium", n,
                                "Taint: a function parameter flows into "
                                "an address state variable with no "
                                "enforced sender guard (resolved by "
                                "declaration id, name-independent).",
                                "Add an enforced onlyOwner-style guard "
                                "or remove the public setter.")
                # Low-level call sinks.
                if n.get("nodeType") == "FunctionCall":
                    expr = n.get("expression") or {}
                    _has_options = expr.get("nodeType") == "FunctionCallOptions"
                    if _has_options:
                        expr = expr.get("expression") or {}
                    if expr.get("nodeType") == "MemberAccess" and \
                            expr.get("memberName") in (
                                "call", "delegatecall", "staticcall"):
                        target = expr.get("expression") or {}
                        args = n.get("arguments") or []
                        # Bare poke: tainted target but empty literal
                        # calldata and no value cannot spend approvals.
                        empty_data = (
                            expr.get("memberName") == "call" and
                            not _has_options and
                            bool(args) and all(
                                a.get("nodeType") == "Literal" and
                                not a.get("value") for a in args))
                        if not enforced and not empty_data and \
                                not any(o < _off(n)
                                        for o in allowlist_offsets) and \
                                (is_tainted(target) or
                                 any(is_tainted(a) for a in args)):
                            add("ast-taint-arbitrary-call",
                                f"AST taint: {fname}() low-level "
                                f"{expr['memberName']} with caller-"
                                "controlled target/data",
                                "critical", "high", n,
                                "Taint: parameter data reaches a "
                                "low-level call target/calldata with no "
                                "enforced sender guard; the contract "
                                "can be made to spend its approvals/"
                                "balance as the caller chooses.",
                                "Pin the target, allowlist selectors, "
                                "or gate with an enforced guard.")
                    if expr.get("nodeType") == "MemberAccess" and \
                            expr.get("memberName") == "transferFrom":
                        args = n.get("arguments") or []
                        if args and is_tainted(args[0]) and \
                                not _is_msg_sender(args[0]):
                            add("ast-taint-transferfrom",
                                f"AST taint: {fname}() transferFrom "
                                "from caller-supplied address",
                                "high", "medium", n,
                                "Taint: the transferFrom source is a "
                                "parameter, not msg.sender; anyone can "
                                "spend a victim's allowance to this "
                                "contract unless a signature binds it.",
                                "Require from == msg.sender or verify "
                                "a signature from the source account.")
                    if (expr.get("name") == "selfdestruct" and
                            n.get("arguments") and
                            is_tainted(n["arguments"][0]) and not enforced):
                        add("ast-taint-selfdestruct",
                            f"AST taint: {fname}() selfdestruct to "
                            "caller-supplied beneficiary",
                            "critical", "high", n,
                            "Taint: parameter reaches selfdestruct "
                            "beneficiary unguarded.",
                            "Remove selfdestruct or gate it.")
    meta["functions_analyzed"] = n_funcs
    meta["findings"] = len(findings)
    return findings, meta


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--fetch":
        _dest = sys.argv[2] if len(sys.argv) > 2 else None
        _path = fetch_pinned_solc(_dest)
        if _path:
            print(f"solc {PINNED_SOLC_VERSION} ready: {_path}")
            raise SystemExit(0)
        print(f"solc fetch failed: {_last_fetch_error}", file=sys.stderr)
        raise SystemExit(1)
    print(__doc__)
    raise SystemExit(2)
