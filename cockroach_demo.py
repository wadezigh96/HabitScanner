#!/usr/bin/env python3
"""Hosted cockroach fork demo (phase D) — prebuilt demos only.

The public demo endpoint must never become a code-execution service:
visitors choose one of the fixed demo ids below and nothing else.
Source, attack plan, RPC endpoint and compiler are all server-side
constants from this repo; any extra request field is rejected by the
HTTP layer before this module is called. No keys, no broadcast, no
network access from the executed test (forge runs --offline against
a local EVM only).

Two execution modes, labelled honestly in every response:

- ``live-forge``: a forge binary is present on the host (operator
  installed, ``HABITSCANNER_FORGE``, or the explicit opt-in fetch
  below). The fixed demo runs sandboxed: tempdir cwd, scrubbed
  environment (no RPC URL, keys or secrets), process-group timeout
  kill, rlimits via a tiny exec wrapper, truncated output,
  single-flight + result cache + global minimum interval. Tier L3
  is labelled "executed on this server".

- ``recorded``: no forge on the host. This is the hosted Render
  free-tier reality: the pinned Foundry release tarball is 131 MB
  (forge alone 115 MB), so runtime provisioning per cold start is
  not feasible there and is NOT attempted by default. Instead the
  endpoint serves the recorded transcript in
  ``cockroach_demo_recorded.json`` (captured where forge ran, with
  forge version + date) AND re-derives everything checkable live on
  this server: plan validation, deterministic Foundry-test
  generation, SHA-256 over source+plan+generated test compared
  against the recorded hash, and the cockroach L2 simulation probe
  over the demo source. Tier is labelled "L3 (recorded)" with
  ``execution: "recorded"`` — never presented as live execution.
  If the recorded hash no longer matches the demo in this repo,
  the verdict degrades to inconclusive/L2 instead of serving a
  stale proof.

Opt-in forge provisioning (operator choice, default OFF everywhere,
including Render): ``HABITSCANNER_FETCH_FORGE=1`` downloads the
pinned Foundry release, verifies SHA-256, extracts only the
``forge`` member into ``.foundry/forge``. ``HABITSCANNER_NO_FORGE=1``
forces recorded mode even when forge is installed.
"""
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request

import cockroach_agent
import cockroach_fork

ROOT = os.path.dirname(os.path.abspath(__file__))
RECORDED_PATH = os.path.join(ROOT, "cockroach_demo_recorded.json")

# Pinned Foundry release for the opt-in fetch. SHA-256 computed from
# the official foundry-rs/foundry v1.10.1 linux-amd64 asset.
PINNED_FORGE_VERSION = "1.10.1"
PINNED_FORGE_URL = ("https://github.com/foundry-rs/foundry/releases/"
                    "download/v1.10.1/"
                    "foundry_v1.10.1_linux_amd64.tar.gz")
PINNED_FORGE_SHA256 = ("577ba5548f74748c7e75bd324a98084b8812b1a34001b"
                       "5c9527c832975ad06bc")
# SHA-256 of the extracted `forge` binary in that release, verified
# as a second check after extraction.
PINNED_FORGE_BIN_SHA256 = ("69cd4a23d3d04692d0b101df0b7a9a9d7bc29339b"
                           "df24f8fdcad9afd0e1656ac")
FETCH_MAX_BYTES = 160 * 1024 * 1024
FETCH_TIMEOUT = 120
FETCH_RETRY_AFTER = 3600

_INITIALIZE_SOURCE = """
contract VulnProxyLogic {
    address public owner;
    bool public initialized;
    function initialize(address o) external {
        owner = o; initialized = true;
    }
    function ownerScore(address a) external view returns (uint256) {
        return a == owner ? 1 : 0;
    }
}
contract SafeProxyLogic {
    address public owner;
    bool public initialized;
    constructor() { owner = msg.sender; initialized = true; }
    function initialize(address o) external {
        require(!initialized, "already initialized");
        owner = o; initialized = true;
    }
    function ownerScore(address a) external view returns (uint256) {
        return a == owner ? 1 : 0;
    }
}
"""

DEMOS = {
    "unguarded-mint": {
        "title": "Unguarded mint",
        "finding_id": cockroach_fork.DEMO_PLAN["finding_id"],
        "summary": "Anyone can mint shares: mint(address,uint256) has "
                   "no authority check. The guarded variant requires "
                   "the owner and the same exploit reverts there "
                   "(negative control).",
        "source": cockroach_fork.DEMO_SOURCE,
        "plan": cockroach_fork.DEMO_PLAN,
    },
    "unprotected-initialize": {
        "title": "Unprotected initialize",
        "finding_id": "deep-unprotected-initialize",
        "summary": "Anyone can call initialize(address) and become "
                   "owner. The guarded variant initializes in its "
                   "constructor, so the same call reverts there "
                   "(negative control).",
        "source": _INITIALIZE_SOURCE,
        "plan": {
            "finding_id": "deep-unprotected-initialize",
            "contract": "VulnProxyLogic",
            "safe_contract": "SafeProxyLogic",
            "call": {"signature": "initialize(address)", "args": [
                {"type": "address", "value": "ATTACKER"}]},
            "assert": {"getter": "ownerScore(address)", "args": [
                {"type": "address", "value": "ATTACKER"}],
                "equals": 1},
        },
    },
}


def _env_int(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(os.environ.get(name) or default)))
    except ValueError:
        return default


# Bounded-execution caps (operator-tunable within hard clamps).
TIMEOUT_SECONDS = _env_int("HABIT_DEMO_TIMEOUT_SECONDS", 30, 5, 60)
CACHE_TTL_SECONDS = _env_int("HABIT_DEMO_CACHE_TTL_SECONDS", 600, 0, 86400)
MIN_INTERVAL_SECONDS = _env_int("HABIT_DEMO_MIN_INTERVAL_SECONDS", 5, 0, 300)
OUTPUT_TAIL_CHARS = 2000


class DemoBusy(Exception):
    """A live execution is already in flight and no cache exists."""


def demo_hash(demo):
    """SHA-256 over everything that defines the executed proof:
    demo source, structured plan, and the generated Foundry test."""
    generated = cockroach_fork.generate_fork_test(
        demo["plan"], demo["source"])
    canonical = json.dumps(
        {"source": demo["source"], "plan": demo["plan"],
         "generated_test": generated},
        sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest(), generated


def _is_exec(path):
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def forge_bin():
    if os.environ.get("HABITSCANNER_NO_FORGE") == "1":
        return None
    for cand in (os.environ.get("HABITSCANNER_FORGE"),
                 os.path.join(ROOT, ".foundry", "forge"),
                 shutil.which("forge"),
                 os.path.expanduser("~/.foundry/bin/forge")):
        if _is_exec(cand):
            return cand
    return None


def _solc_bin():
    cands = [os.environ.get("HABITSCANNER_SOLC"),
             os.path.join(ROOT, ".solc", "solc"),
             shutil.which("solc")]
    # Foundry's svm cache (forge would use it via HOME, but the
    # sandbox scrubs HOME to the tempdir, so resolve explicitly).
    import glob as _glob
    svm = sorted(_glob.glob(os.path.expanduser(
        "~/.local/share/svm/*/solc-*")) + _glob.glob(
        os.path.expanduser("~/.svm/*/solc-*")))
    cands += [p for p in svm if p.endswith("solc-0.8.24")] + svm[::-1]
    for cand in cands:
        # Path goes into foundry.toml: refuse anything that could
        # break out of the quoted string.
        if _is_exec(cand) and '"' not in cand and "\n" not in cand:
            return cand
    return None


# ------------------------------------------------------------------
# Opt-in forge provisioning (default OFF; see module docstring).
# ------------------------------------------------------------------
_fetch_lock = threading.Lock()
_fetch_state = {"provisioning": False, "last_error": None,
                "last_failed_at": 0.0}


def _fetch_forge():
    dest_dir = os.path.join(ROOT, ".foundry")
    dest = os.path.join(dest_dir, "forge")
    req = urllib.request.Request(
        PINNED_FORGE_URL,
        headers={"User-Agent": "HabitScanner-cockroach-demo"})
    h = hashlib.sha256()
    buf = io.BytesIO()
    with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            if buf.tell() + len(chunk) > FETCH_MAX_BYTES:
                raise ValueError("forge tarball exceeds size cap")
            h.update(chunk)
            buf.write(chunk)
    if h.hexdigest() != PINNED_FORGE_SHA256:
        raise ValueError("forge tarball SHA-256 mismatch")
    buf.seek(0)
    with tarfile.open(fileobj=buf, mode="r:gz") as tar:
        member = tar.getmember("forge")  # exact name only, no paths
        if not member.isfile():
            raise ValueError("forge member is not a regular file")
        src = tar.extractfile(member)
        os.makedirs(dest_dir, exist_ok=True)
        tmp = dest + ".tmp"
        bh = hashlib.sha256()
        with open(tmp, "wb") as fh:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                bh.update(chunk)
                fh.write(chunk)
        if bh.hexdigest() != PINNED_FORGE_BIN_SHA256:
            os.unlink(tmp)
            raise ValueError("extracted forge SHA-256 mismatch")
    os.chmod(tmp, 0o755)
    os.replace(tmp, dest)
    return dest


def warm_forge_async():
    """Background opt-in provisioning; no-op unless explicitly
    enabled. Failure leaves recorded mode in place, honestly."""
    if os.environ.get("HABITSCANNER_FETCH_FORGE") != "1":
        return False
    if os.environ.get("RENDER"):
        # Refuse on Render even when opted in: the 131 MB tarball
        # per cold start is exactly what recorded mode exists to
        # avoid on the free hosted tier. Self-hosters who want
        # live-forge install forge or fetch it off-Render.
        return False
    if os.environ.get("HABITSCANNER_NO_FORGE") == "1" or forge_bin():
        return False
    with _fetch_lock:
        if _fetch_state["provisioning"]:
            return False
        if time.monotonic() - _fetch_state["last_failed_at"] \
                < FETCH_RETRY_AFTER and _fetch_state["last_error"]:
            return False
        _fetch_state["provisioning"] = True

    def _run():
        try:
            _fetch_forge()
            with _fetch_lock:
                _fetch_state["last_error"] = None
        except Exception as e:  # recorded mode stays; never crash host
            with _fetch_lock:
                _fetch_state["last_error"] = type(e).__name__
                _fetch_state["last_failed_at"] = time.monotonic()
        finally:
            with _fetch_lock:
                _fetch_state["provisioning"] = False

    threading.Thread(target=_run, daemon=True).start()
    return True


# ------------------------------------------------------------------
# Sandboxed live execution of a FIXED demo.
# ------------------------------------------------------------------
_RLIMIT_WRAPPER = (
    "import os,resource,sys;"
    "resource.setrlimit(resource.RLIMIT_CPU,(%d,%d));"
    "resource.setrlimit(resource.RLIMIT_FSIZE,(%d,%d));"
    "resource.setrlimit(resource.RLIMIT_NOFILE,(256,256));"
    "resource.setrlimit(resource.RLIMIT_CORE,(0,0));"
    "resource.setrlimit(resource.RLIMIT_AS,(4294967296,4294967296));"
    "os.execv(sys.argv[1],sys.argv[1:])")


def run_live(demo, forge=None, timeout=None):
    """Execute one prebuilt demo with forge, sandboxed and capped.
    Only server-side constants reach the subprocess: argv is built
    here, the environment is scrubbed, the test source is generated
    from the fixed plan/source, and forge runs --offline (local EVM,
    no RPC, no keys, nothing broadcast)."""
    forge = forge or forge_bin()
    timeout = timeout or TIMEOUT_SECONDS
    sol = cockroach_fork.generate_fork_test(demo["plan"], demo["source"])
    solc = _solc_bin()
    # Pin the compiler to the already-provisioned binary when there
    # is one so --offline never needs a download; otherwise let
    # forge resolve its pinned version from its local cache.
    solc_line = f'solc="{solc}"\n' if solc else 'solc="0.8.24"\n'
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="habit-demo-") as td:
        os.makedirs(f"{td}/test")
        os.makedirs(f"{td}/src")
        with open(f"{td}/foundry.toml", "w") as fh:
            fh.write('[profile.default]\nsrc="src"\ntest="test"\n'
                     'out="out"\n' + solc_line)
        with open(f"{td}/test/CockroachFork.t.sol", "w") as fh:
            fh.write(sol)
        env = {"PATH": "/usr/bin:/bin", "HOME": td,
               "FOUNDRY_OFFLINE": "true", "NO_COLOR": "1",
               "TERM": "dumb"}
        wrapper = _RLIMIT_WRAPPER % (timeout + 5, timeout + 5,
                                     64 * 1024 * 1024, 64 * 1024 * 1024)
        argv = [sys.executable, "-c", wrapper, forge, "test",
                "--offline", "--match-contract", "CockroachForkTest",
                "-vv"]
        proc = subprocess.Popen(
            argv, cwd=td, env=env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
            start_new_session=True)
        try:
            out, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            out, _ = proc.communicate()
            return {"verdict": "inconclusive", "tier": "L2",
                    "exploit_pass": False,
                    "negative_control_pass": False,
                    "reason": f"forge timeout after {timeout}s "
                              "(process group killed)",
                    "forge_tail": (out or "").replace(
                        ROOT, "<host>")[-OUTPUT_TAIL_CHARS:],
                    "duration_ms": int((time.monotonic() - t0) * 1000)}
    out = out or ""
    for _p in (ROOT, os.path.expanduser("~")):
        if _p and len(_p) > 1:
            out = out.replace(_p, "<host>")
    exploit = "[PASS] testExploit" in out
    neg = "[PASS] testNegativeControl" in out
    base = {"exploit_pass": exploit, "negative_control_pass": neg,
            "forge_tail": out[-OUTPUT_TAIL_CHARS:],
            "duration_ms": int((time.monotonic() - t0) * 1000)}
    if exploit and neg:
        return dict(base, verdict="fork-proven", tier="L3",
                    reason="exploit passed in local EVM; reverted on "
                           "the guarded variant (negative control)")
    return dict(base, verdict="not-proven", tier="L2",
                reason="exploit did not pass locally")


def _load_recorded():
    try:
        with open(RECORDED_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _simulation_summary(demo):
    """Live L2 cockroach simulation over the fixed demo source."""
    try:
        out = cockroach_agent.probe_source(
            demo["source"], [], language="solidity")
        return {"mode": "local-simulation", "tier": "L2",
                "summary": out.get("summary") or {},
                "live_attack": False}
    except Exception:
        return {"mode": "local-simulation", "tier": "L2",
                "summary": {}, "live_attack": False,
                "error": "simulation failed"}


_cache = {}
_cache_lock = threading.Lock()
_exec_lock = threading.Lock()
_last_exec_at = 0.0


def run_demo(demo_id):
    """Run (or serve cached/recorded) one allowlisted demo.

    Raises KeyError for an unknown id, DemoBusy when a live
    execution is in flight and no cached result exists yet."""
    demo = DEMOS[demo_id]
    digest, _ = demo_hash(demo)
    key = (demo_id, digest)
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_TTL_SECONDS:
            return dict(hit[1], cached=True)
    if not _exec_lock.acquire(blocking=False):
        with _cache_lock:
            hit = _cache.get(key)
        if hit:
            return dict(hit[1], cached=True, stale=True)
        raise DemoBusy("a demo execution is already in flight")
    try:
        global _last_exec_at
        wait = MIN_INTERVAL_SECONDS - (time.monotonic() - _last_exec_at)
        forge = forge_bin()
        if forge and wait > 0:
            with _cache_lock:
                hit = _cache.get(key)
            if hit:
                return dict(hit[1], cached=True, stale=True)
            time.sleep(min(wait, MIN_INTERVAL_SECONDS))
        result = _execute(demo_id, demo, forge)
        _last_exec_at = time.monotonic()
        with _cache_lock:
            _cache[key] = (time.monotonic(), result)
        return dict(result, cached=False)
    finally:
        _exec_lock.release()


def _execute(demo_id, demo, forge):
    digest, generated = demo_hash(demo)
    ok, errs = cockroach_fork.validate_plan(demo["plan"])
    base = {
        "demo": demo_id, "title": demo["title"],
        "finding_id": demo["finding_id"], "summary": demo["summary"],
        "plan": demo["plan"], "source": demo["source"],
        "generated_test": generated, "demo_sha256": digest,
        "plan_valid": ok, "plan_errors": errs,
        "simulation": _simulation_summary(demo),
        "caps": {"timeout_seconds": TIMEOUT_SECONDS,
                 "cache_ttl_seconds": CACHE_TTL_SECONDS,
                 "min_interval_seconds": MIN_INTERVAL_SECONDS,
                 "user_input": "demo id only (allowlist); source, "
                               "plan and RPC are server-side "
                               "constants, never accepted",
                 "keys": "none", "broadcast": "never",
                 "network": "forge --offline, local EVM only "
                            "(a foundry flag, not a network "
                            "namespace; the executed source/plan "
                            "are fixed repo constants)"},
    }
    if not ok:
        return dict(base, execution="none", verdict="inconclusive",
                    tier="L2", tier_label="L2 (invalid demo plan)",
                    exploit_pass=False, negative_control_pass=False,
                    reason="demo plan failed validation: "
                           + "; ".join(errs))
    if forge:
        live = run_live(demo, forge=forge)
        label = ("L3 (executed on this server)"
                 if live["tier"] == "L3" else "L2 (executed on "
                 "this server, not proven)")
        return dict(base, execution="live-forge", live_execution=True,
                    tier_label=label, **live)
    recorded = (_load_recorded().get("demos") or {}).get(demo_id) or {}
    if recorded.get("demo_sha256") != digest:
        return dict(
            base, execution="recorded", live_execution=False,
            verdict="inconclusive", tier="L2",
            tier_label="L2 (recorded transcript missing or stale)",
            exploit_pass=False, negative_control_pass=False,
            recorded_hash_match=False,
            reason="no forge on this host and the recorded "
                   "transcript does not match the demo in this "
                   "repo, so no proof is claimed; plan validation, "
                   "test generation and the L2 simulation above "
                   "were re-derived live on this server")
    # Hermes bench (phase D) honesty rule: recorded proof must be
    # structurally distinct from live proof — different tier
    # string, live_execution=false, and recorded vs live claims
    # separated so the negative control cannot read as live.
    return dict(
        base, execution="recorded", live_execution=False,
        verdict=recorded.get("verdict"), tier="L3-recorded",
        tier_label="L3 (recorded on maintainer machine — not "
                   "re-executed here)",
        exploit_pass=bool(recorded.get("exploit_pass")),
        negative_control_pass=bool(
            recorded.get("negative_control_pass")),
        reason="no forge on this host (hosted free tier); serving "
               "the recorded execution and re-deriving plan, "
               "generated test, hash and L2 simulation live on "
               "this server",
        recorded_hash_match=True,
        live_claims=["plan validated on this server just now",
                     "Foundry test regenerated deterministically "
                     "on this server just now",
                     "SHA-256 of source+plan+generated test "
                     "recomputed here and matches the recording",
                     "L2 cockroach simulation ran on this server "
                     "just now"],
        recorded_claims={
            "recorded": True,
            "exploit_pass": bool(recorded.get("exploit_pass")),
            "negative_control_pass": bool(
                recorded.get("negative_control_pass")),
            "note": "exploit and negative-control results are "
                    "historical (captured where forge ran), not "
                    "live results from this server"},
        recorded={"recorded_at": recorded.get("recorded_at"),
                  "forge_version": recorded.get("forge_version"),
                  "duration_ms": recorded.get("duration_ms"),
                  "forge_tail": (recorded.get("forge_tail") or "")
                  [-OUTPUT_TAIL_CHARS:]})


def status():
    """Cheap status for GET/health: executes nothing."""
    forge = forge_bin()
    recorded = _load_recorded().get("demos") or {}
    return {
        "mode": "live-forge" if forge else "recorded",
        "forge_present": bool(forge),
        "forge_fetch_opt_in": os.environ.get(
            "HABITSCANNER_FETCH_FORGE") == "1",
        "demos": [{"id": did, "title": d["title"],
                   "finding_id": d["finding_id"],
                   "summary": d["summary"],
                   "recorded_available": did in recorded}
                  for did, d in DEMOS.items()],
        "caps": {"timeout_seconds": TIMEOUT_SECONDS,
                 "cache_ttl_seconds": CACHE_TTL_SECONDS,
                 "min_interval_seconds": MIN_INTERVAL_SECONDS,
                 "user_input": "demo id only (allowlist)"},
        "honesty": "L3 means the exploit passed in a local EVM and "
                   "reverted on the guarded variant. 'recorded' "
                   "means that execution happened where the "
                   "transcript was captured, not on this server; "
                   "plan/test/hash/simulation are re-derived live "
                   "here. No user code is ever executed, no keys, "
                   "no broadcast, no RPC.",
    }
