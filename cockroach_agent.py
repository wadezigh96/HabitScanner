#!/usr/bin/env python3
"""Cockroach agent — local defense-testing simulation (stdlib only).

The cockroach does not attack anything live. It never sends a
transaction, never touches a mainnet contract and never exploits a
deployed system. Given source the user pasted (or verified source the
scanner already fetched) plus the scanner's findings, it builds a
precise attack plan per finding — actor, preconditions, steps,
expected impact — and then *replays that plan against a small
deterministic state model* whose defense gates are re-derived from the
source structure itself (guards, CEI order, allowance spend, pause /
blacklist / fee checks on the alternate path, initializer flag,
oracle staleness check, signer binding, ...).

Verdicts:
  confirmed    the modelled defense gate is absent/bypassable in the
               source and the simulated state transition succeeds;
  blocked      the source contains the defense and the simulated
               attack is stopped at that gate;
  inconclusive the target function or defense could not be located in
               the source, so nothing is claimed either way.

This is a simulation over a structural model, NOT EVM execution and
NOT an audit. A "confirmed" verdict means the code as written contains
no defense on the modelled path; a "blocked" verdict means the
modelled defense is present. Complex business logic, inherited code
outside the source and macro-generated code can hide or invent paths,
exactly as with the structural scanner.
"""
import re

import deep_audit as _da

MAX_PROBES = 50
MAX_SOURCE = 400_000

ACTOR = "attacker (unprivileged external account, no keys, no role)"


# --------------------------------------------------------------- scenarios
# family -> (title, preconditions, impact)
_SCENARIOS = {
    "mint": ("Mint without authority",
             ["attacker holds no minter role / admin cap"],
             "supply inflates; attacker balance grows from nothing"),
    "credit": ("Free credit claim",
               ["attacker has deposited nothing"],
               "attacker is credited balance they never paid for"),
    "withdraw": ("Withdraw/sweep other people's funds",
                 ["contract holds user funds"],
                 "vault balance moves to the attacker"),
    "burn": ("Burn someone else's balance",
             ["victim holds a balance"],
             "victim balance is destroyed by a third party"),
    "allowance": ("transferFrom allowance bypass",
                  ["victim balance > 0, attacker allowance is 0 or tiny"],
                  "victim tokens move to the attacker without approval"),
    "pause": ("Pause bypass via alternate path",
              ["owner has paused the protected path"],
              "funds move while the contract is supposed to be paused"),
    "blacklist": ("Blacklist bypass via alternate path",
                  ["attacker/victim is blacklisted on the main path"],
                  "blacklisted funds move through the unguarded path"),
    "fee": ("Fee bypass via alternate path",
            ["a fee is charged on the main transfer path"],
            "value moves fee-free through the alternate path"),
    "reentrancy": ("Reentrancy drain",
                   ["attacker balance > 0, attacker is a contract with a "
                    "receive/fallback hook"],
                   "one balance is withdrawn repeatedly before it is "
                   "zeroed"),
    "initialize": ("Re-run initialize and take ownership",
                   ["contract already initialized by the real owner"],
                   "owner becomes the attacker"),
    "oracle": ("Stale/fallback oracle price accepted",
               ["feed is stale or reverting; market price has moved"],
               "contract acts on a wrong price the attacker profits from"),
    "signature": ("Signature replay / unbound signer",
                  ["attacker has one valid signature, or none at all"],
                  "the same authorization is spent twice, or a forged "
                  "signer is accepted"),
    "auth": ("Privileged action without authority",
             ["attacker holds no owner/admin role"],
             "privileged state changes at the attacker's command"),
    "upgrade": ("Upgrade / delegatecall takeover",
                ["attacker controls the implementation/target argument"],
                "contract logic or storage is taken over"),
    "fee-bound": ("Set fee to confiscatory level",
                  ["attacker can reach the fee setter"],
                  "fee becomes ~100%, trapping user value"),
    "payable": ("Credit without payment",
                ["attacker sends 0 value"],
                "attacker is credited as if they had paid"),
}

_ID_FAMILY = [
    ("allowance", "allowance"), ("transferfrom", "allowance"),
    ("pause-bypass", "pause"), ("pause-var-mismatch", "pause"),
    ("blacklist", "blacklist"), ("vrf-callback", "auth"),
    ("close-recipient", "withdraw"),
    ("wrapping-arithmetic", "credit"),
    ("permit-no-deadline", "signature"),
    ("signature-nonce", "signature"),
    ("signature-amount", "signature"),
    ("fee-bypass", "fee"), ("unbounded-fee", "fee-bound"),
    ("reentrancy", "reentrancy"), ("initialize", "initialize"),
    ("reinitialize", "initialize"), ("public-init", "initialize"),
    ("oracle", "oracle"), ("signature", "signature"),
    ("permit-replay", "signature"), ("ecrecover", "signature"),
    ("delegatecall", "upgrade"), ("upgrade", "upgrade"),
    ("payable-ignores", "payable"), ("unguarded-mint", "mint"),
    ("uncapped-mint", "mint"), ("unguarded-credit", "credit"),
    ("unguarded-withdraw", "withdraw"), ("unguarded-burn", "burn"),
    ("auth-bypass", "auth"), ("role-bypass", "auth"),
    ("timelock-bypass", "auth"), ("paired", "auth"),
    ("sensitive-write", "auth"), ("unguarded-setter", "auth"),
    ("guard-after-call", "auth"), ("tx-origin", "auth"),
    ("unguarded-handler", "auth"), ("unguarded", "auth"),
]


def _family(finding_id):
    fid = (finding_id or "").lower()
    for needle, fam in _ID_FAMILY:
        if needle in fid:
            return fam
    return None


# ------------------------------------------------------------ source model
class _Model:
    """Structural view of Solidity source, reusing the deep-audit parser."""

    def __init__(self, src):
        self.src = src or ""
        self.functions = []          # (contract, Function)
        self.contracts = []
        self.partial = False
        if self.src.strip():
            stripped = _da.strip_comments_strings(self.src[:MAX_SOURCE])
            self.contracts, _lines = _da.parse(stripped)
            total = sum(len(c.functions) for c in self.contracts)
            if total > _da.MAX_FUNCTIONS_ANALYZED:
                self.partial = True
                budget = _da.MAX_FUNCTIONS_ANALYZED
                for c in self.contracts:
                    keep = max(0, min(len(c.functions), budget))
                    c.functions = c.functions[:keep]
                    budget -= keep
            _da._ALL_BY_NAME.clear()
            for c in self.contracts:
                for f in c.functions:
                    _da._ALL_BY_NAME.setdefault(f.name, []).append(f)
            # populate guarded / non_reentrant / writes / calls / body_all
            _da._analyse_functions(self.contracts)
            for c in self.contracts:
                for f in c.functions:
                    self.functions.append((c, f))

    def find(self, finding):
        """Locate the function a finding points at.

        Overrides share a name: the first same-named function is
        often the guarded base implementation while the finding is
        about the unguarded override (audit-4). Disambiguate by
        line range first among same-name candidates, then by exact
        header/params in the evidence, then contract name."""
        evidence = finding.get("evidence") or ""
        title = finding.get("title") or ""
        text = title + " " + evidence
        line = finding.get("line")
        m = re.search(r"function\s+([A-Za-z_]\w*)\s*\(", evidence)
        name = m.group(1) if m else None
        if name is None:
            for c, f in self.functions:
                if re.search(r"\b" + re.escape(f.name) + r"\b", text):
                    name = f.name
                    break
        if name is not None:
            cands = [(c, f) for c, f in self.functions
                     if f.name == name]
            if len(cands) == 1:
                return cands[0]
            if cands:
                if line:
                    in_line = [(c, f) for c, f in cands
                               if f.line and f.line <= line
                               <= (f.end_line or f.line)]
                    if len(in_line) == 1:
                        return in_line[0]
                    if in_line:
                        cands = in_line
                # exact header (params + modifiers) from evidence
                ev_norm = " ".join(evidence.split())
                exact = [(c, f) for c, f in cands
                         if f.header and f.header in ev_norm]
                if len(exact) == 1:
                    return exact[0]
                if exact:
                    cands = exact
                # contract named in the finding text
                named = [(c, f) for c, f in cands
                         if re.search(r"\b" + re.escape(c.name) +
                                      r"\b", text)]
                if len(named) == 1:
                    return named[0]
                if line and cands:
                    # nearest candidate at/before the finding line
                    before = [(c, f) for c, f in cands
                              if f.line and f.line <= line]
                    if before:
                        return max(before, key=lambda cf: cf[1].line)
                # genuinely ambiguous override: claim nothing
                return None, None
        if line:
            hits = [(c, f) for c, f in self.functions
                    if f.line and f.line <= line <= (f.end_line or f.line)]
            if len(hits) == 1:
                return hits[0]
            if hits:
                for c, f in hits:
                    if re.search(r"\b" + re.escape(f.name) + r"\b",
                                 text):
                        return c, f
                return None, None
        return None, None

    def by_name(self, pattern):
        return [(c, f) for c, f in self.functions
                if f.public and re.search(pattern, f.name, re.I)]


def _has(body, pattern):
    return bool(re.search(pattern, body or "", re.I))


# --------------------------------------------------------- defense gates
# Each gate returns (defense_present: bool|None, evidence: str).
# None = cannot decide from source -> inconclusive, never guessed.

def _gate_auth(c, f):
    if f.guarded:
        return True, "function is guarded (modifier/sender check bound " \
                     "to a privileged identity)"
    return False, "no guard bound to a privileged identity on this path"


def _gate_reentrancy(c, f):
    if f.non_reentrant:
        return True, "nonReentrant lock present (real lock body)"
    body = f.body_all or f.body
    if not f.calls:
        # maybe transfer via helper; fall back to textual order
        if not _has(body, r"\.(call|transfer|send)\s*(\{|\()"):
            return None, "no external call located in the function"
    # CEI: a state write before the first external call
    if f.calls and f.writes:
        first_call = min(p for _k, p, _t in f.calls)
        if any(p < first_call for _v, p, _cat in f.writes):
            return True, "state is written before the external call (CEI)"
        return False, "external call happens before any state write"
    if _has(body, r"nonReentrant|_status|locked"):
        return True, "reentrancy lock pattern present"
    return False, "no lock and no CEI write-before-call found"


def _gate_withdraw(c, f):
    """Own-balance withdraw is defended by accounting, not by a guard:
    amount derived from bal[msg.sender], paid to msg.sender, zeroed.
    Arbitrary recipient/amount or the whole vault balance is not."""
    body = f.body_all or f.body
    own = _has(body, r"(bal|balances?|shares?|deposits?)\s*\[\s*msg\.sender\s*\]")
    pays_self = _has(body, r"(payable\s*\(\s*msg\.sender\s*\)|msg\.sender)"
                           r"\s*\.\s*(call|transfer|send)")
    arbitrary = _has(body, r"address\s*\(\s*this\s*\)\s*\.\s*balance") or \
        _has(f.params, r"address\s+\w+") and _has(
            body, r"payable\s*\(\s*(?!msg\.sender)[A-Za-z_]\w*\s*\)")
    if own and pays_self and not arbitrary:
        return True, "own-balance withdraw: amount from caller's own " \
                     "balance, paid to caller (accounting defense)"
    return _gate_auth(c, f)


def _gate_allowance(c, f):
    """Allowance must be keyed allowance[from][msg.sender]: checking
    and spending allowance[from][from] (or any other spender key)
    is a bypass, not a defense (audit-4 wrong-spender)."""
    body = f.body_all or f.body
    params = _da._sol_param_names(f.params)
    frm = params[0] if params else "from"
    amt = params[2] if len(params) > 2 else "amount"
    if _has(body, r"_spendAllowance\s*\(\s*" + re.escape(frm) +
            r"\s*,\s*msg\.sender|super\.transferFrom"):
        return True, "allowance spent via _spendAllowance/super " \
                     "for msg.sender"
    keys = re.findall(
        r"allowances?\s*\[\s*([^\]]+?)\s*\]\s*\[\s*([^\]]+?)\s*\]",
        body)
    correct = [(a.strip(), b.strip()) for a, b in keys
               if a.strip() == frm and b.strip() == "msg.sender"]
    wrong = [(a.strip(), b.strip()) for a, b in keys
             if not (a.strip() == frm and b.strip() == "msg.sender")]
    key_rx = (r"allowances?\s*\[\s*" + re.escape(frm) +
              r"\s*\]\s*\[\s*msg\.sender\s*\]")
    spends = _has(body, key_rx + r"\s*(-=|=[^;]*-\s*" +
                  re.escape(amt) + r"\b)")
    checks = _has(body, key_rx + r"\s*>=") or _has(
        body, r"(\w+)\s*=\s*" + key_rx +
        r"\s*;[^}]*require\s*\(\s*\1\s*>=")
    # local-var spend: al = allowance[from][msg.sender]; ... = al - a
    if correct and _has(body, key_rx + r"\s*="):
        spends = spends or _has(body, r"\w+\s*-\s*" +
                                re.escape(amt) + r"\b")
    if spends and checks:
        return True, "allowance[from][msg.sender] is checked " \
                     "against amount and spent"
    if wrong and not correct:
        a, b = wrong[0]
        return False, (f"allowance checked/spent under wrong key "
                       f"allowance[{a}][{b}], not "
                       f"allowance[{frm}][msg.sender] — the real "
                       "spender's allowance is never enforced")
    if checks and not spends:
        return False, "allowance checked but never spent (reusable)"
    if _has(body, r"allowance\s*\[[^\]]+\]\s*\[[^\]]+\]\s*>\s*0"):
        return False, "allowance only checked > 0, amount never enforced"
    return False, "no allowance check/spend on this path"


def _gate_initialize(c, f):
    body = f.body_all or f.body
    if f.guarded:
        return True, "initialize is access-guarded (onlyOwner/role)"
    mods = " ".join(f.modifiers)
    # locally-defined empty initializer modifier proves nothing
    once_mod = False
    for mname in f.modifiers:
        if mname not in ("initializer", "reinitializer"):
            continue
        bodies = [cc.modifiers[mname] for cc in (c,) if mname
                  in cc.modifiers]
        if not bodies or any(re.search(
                r"initialized|version", b) and re.search(
                r"revert|require", b) for b in bodies):
            once_mod = True
    if once_mod:
        # reinitializer migration writing ownership still needs auth
        if _has(mods, r"reinitializer") and any(
                cat and cat[1] in ("ownership/admin",
                                   "proxy implementation/admin")
                for _v, _p, cat in getattr(f, "writes_all", [])):
            return False, "reinitializer migration writes ownership " \
                          "with no access guard: anyone can run it first"
        return True, "initializer/reinitializer modifier present"
    checked, consumed = _da._init_flag_state(body)
    if checked & consumed:
        return True, "initializer flag is checked and set"
    if checked:
        return False, ("initializer flag is checked but never set: "
                       "the check passes on every call, so initialize "
                       "can be re-run to seize ownership")
    return False, "no initializer flag: callable again after deployment"


def _gate_oracle(c, f):
    body = f.body_all or f.body
    if _has(body, r"catch\s*\{[^}]*return\s+\d"):
        return False, "feed failure falls back to a constant price"
    checked = _da._oracle_checked(c, f)
    if checked:
        return True, "staleness validated (directly or via helper) " \
                     "against block.timestamp"
    if checked is False:
        return False, "updated-at timestamp is never age-checked " \
                      "(stale price accepted)"
    # no latestRoundData reachable: fall back to textual evidence
    if _has(body, r"block\.timestamp\s*-\s*\w+\s*(<=|<)"):
        return True, "staleness is compared against block.timestamp"
    return False, "updatedAt is never compared (stale price accepted)"


def _gate_signature(c, f):
    body = f.body_all or f.body
    issues = _da._signature_issues(c, f, body)
    if issues:
        return False, issues[0][1].replace("Deep audit: ", "")
    bound = _has(body, r"(signer|recovered|ecrecover\([^)]*\))\s*"
                       r"(==|!=)\s*(owner|admin|address\(0\)|\w+)") and \
        _has(body, r"signer\s*(==|!=)|require\([^)]*signer")
    # signer bound only to address(0) is not identity binding
    if bound and not _has(
            body, r"signer\s*==\s*(?!address\s*\(\s*0\))\w+|"
                  r"\w+\s*==\s*signer\b|\w+\s*\[\s*signer\s*\]"):
        bound = False
    nonce = _has(body, r"nonce")
    if bound and nonce:
        return True, "signer is bound to an identity and a nonce is used"
    if bound:
        return False, "signer bound but no nonce/deadline (replayable)"
    return False, "recovered signer is never bound to an identity"


def _gate_alt_path(kind):
    """pause/blacklist/fee: defense must exist on THIS path too."""
    patterns = {
        "pause": r"whenNotPaused|require\s*\(\s*!\s*paused|if\s*\(\s*paused",
        "blacklist": r"blacklist|blocklist|frozen|require\s*\(\s*!\s*\w*"
                     r"(black|block|frozen)",
        "fee": r"\bfee\b|tax|commission",
    }
    def gate(c, f):
        body = f.body_all or f.body
        if kind == "pause" and c is not None:
            # checked variable must be the one pause() sets
            setter_vars = set()
            for g in c.functions:
                if re.match(r"pause|unpause|setPaused|togglePause",
                            g.name):
                    for var, _p, _cat in getattr(g, "writes_all", []):
                        if re.search(r"paus|frozen|halted|stopped",
                                     var, re.I):
                            setter_vars.add(var)
            texts = [body] + [c.modifiers[m] for m in f.modifiers
                              if m in c.modifiers]
            checked_vars = set()
            for text in texts:
                for m in re.finditer(
                        r"require\s*\(\s*!\s*([A-Za-z_]\w*)|"
                        r"if\s*\(\s*([A-Za-z_]\w*)\s*\)\s*"
                        r"(?:\{\s*)?(revert|throw)", text):
                    var = m.group(1) or m.group(2)
                    if var and re.search(r"paus|frozen|halted|stopped",
                                         var, re.I):
                        checked_vars.add(var)
            if setter_vars and checked_vars:
                if checked_vars & setter_vars:
                    return True, "pause check reads the variable " \
                                 "pause() sets"
                return False, (
                    f"pause check reads '{sorted(checked_vars)[0]}' "
                    f"but pause() sets '{sorted(setter_vars)[0]}': "
                    "pausing never stops this path")
        if _has(body, patterns[kind]) or any(
                re.search(patterns[kind], m, re.I) for m in f.modifiers):
            return True, f"{kind} check present on this path"
        return False, f"no {kind} check on this alternate path"
    return gate


def _gate_fee_bound(c, f):
    body = f.body_all or f.body
    if _has(body, r"require\s*\([^)]*(<=|<)\s*\d|MAX_FEE|_MAX|cap"):
        return True, "fee setter enforces an upper bound"
    return False, "fee setter has no upper bound"


def _gate_payable(c, f):
    body = f.body_all or f.body
    if _has(body, r"msg\.value"):
        return True, "msg.value is checked against the credit"
    return False, "credit granted without reading msg.value"


_GATES = {
    "mint": _gate_auth, "credit": _gate_auth, "withdraw": _gate_withdraw,
    "burn": _gate_auth, "auth": _gate_auth, "upgrade": _gate_auth,
    "allowance": _gate_allowance, "reentrancy": _gate_reentrancy,
    "initialize": _gate_initialize, "oracle": _gate_oracle,
    "signature": _gate_signature, "pause": _gate_alt_path("pause"),
    "blacklist": _gate_alt_path("blacklist"), "fee": _gate_alt_path("fee"),
    "fee-bound": _gate_fee_bound, "payable": _gate_payable,
}

# Abstract state the simulation moves, per family: (key, before, after)
_STATE = {
    "mint": ("attacker balance / total supply", "0 / 1,000", "1,000,000 / 1,001,000"),
    "credit": ("attacker credited balance", "0", "1,000,000 (paid 0)"),
    "withdraw": ("vault balance -> attacker", "100 / 0", "0 / 100"),
    "burn": ("victim balance", "100", "0"),
    "allowance": ("victim -> attacker (allowance 0)", "100 / 0", "0 / 100"),
    "pause": ("funds moved while paused", "0", "100"),
    "blacklist": ("blacklisted funds moved", "0", "100"),
    "fee": ("fee collected on 100 moved", "fee due", "0 (bypassed)"),
    "reentrancy": ("attacker withdrawn vs 10 deposited", "10", "30+ (recursive)"),
    "initialize": ("owner", "real owner", "attacker"),
    "oracle": ("price used by contract", "stale/fallback", "acted on wrong price"),
    "signature": ("times one authorization spent", "1", "2+ (or forged)"),
    "auth": ("privileged state", "owner-set", "attacker-set"),
    "upgrade": ("implementation / logic", "original", "attacker-controlled"),
    "fee-bound": ("fee", "small %", "~100%"),
    "payable": ("attacker credit vs paid", "0 / 0", "1,000 / 0"),
}


def _simulate(family, fname, defense, evidence):
    """Replay the plan on the abstract state model. Deterministic."""
    title, pre, impact = _SCENARIOS[family]
    key, before, after = _STATE[family]
    steps = [{"step": 1, "action": f"attacker calls {fname}() "
              f"as an unprivileged account",
              "state": f"{key}: {before}"}]
    if defense is None:
        steps.append({"step": 2, "action": "defense gate could not be "
                      "located in the source",
                      "state": f"{key}: unchanged (not claimed)"})
        return "inconclusive", steps
    steps.append({"step": 2, "action": f"defense gate checked: {evidence}",
                  "state": f"{key}: {before}"})
    if defense:
        steps.append({"step": 3, "action": "call reverts at the defense "
                      "gate", "state": f"{key}: {before} (unchanged)"})
        return "blocked", steps
    steps.append({"step": 3, "action": "no defense stops the call; "
                  "state transition executes",
                  "state": f"{key}: {before} -> {after}"})
    if family == "reentrancy":
        steps.append({"step": 4, "action": "receive() hook re-enters "
                      "before balance is zeroed; repeat",
                      "state": f"{key}: {after}"})
    if family == "signature":
        steps.append({"step": 4, "action": "same signature submitted "
                      "again", "state": f"{key}: {after}"})
    return "confirmed", steps


def _result(finding, family, fname, verdict, steps, evidence):
    title, pre, impact = _SCENARIOS[family]
    return {
        "finding_id": finding.get("id") if finding else None,
        "family": family,
        "scenario": title,
        "target_function": fname,
        "actor": ACTOR,
        "preconditions": list(pre),
        "plan": [s["action"] for s in steps],
        "steps": steps,
        "verdict": verdict,
        "expected_impact": impact,
        "evidence": evidence,
        "source_line": finding.get("line") if finding else None,
        "remediation": (finding.get("fix") if finding else "") or "",
        "mode": "local-simulation",
    }


# --------------------------------------------------------------- probing
# Sensitive entry points probed even without a finding, so safe code
# earns a "blocked" verdict instead of silence.
_PROBE_POINTS = [
    (r"^(mint|issue|createTokens?)$", "mint"),
    # claim/redeem are usually own-balance paths; probing them as
    # "withdraw other people's funds" would invent a verdict.
    (r"^(withdraw|sweep|drain|rescue)$", "withdraw"),
    (r"^(initialize|reinitialize|initializeV[2-9]|init|setup)$",
     "initialize"),
    (r"^(raw)?[Ff]ulfill(RandomWords|Randomness)?$", "auth"),
    (r"^(setFee|setTax|updateFee)$", "fee-bound"),
    (r"^transferFrom$", "allowance"),
    (r"^(pause|unpause|setPaused)$", "auth"),
    (r"^(upgradeTo|upgrade|setImplementation)$", "upgrade"),
]


def probe_source(source, findings=None, language="solidity",
                 deadline=None):
    """Run the cockroach over pasted/verified source + scanner findings.

    Returns a JSON-serialisable dict. Never touches a network, a chain
    or a wallet: simulation over the source structure only.
    """
    findings = findings or []
    results, seen = [], set()
    if language != "solidity" or not (source or "").strip():
        # Non-Solidity: only finding-shaped scenarios, honestly labelled
        # inconclusive unless the family is known — the structural
        # model here is Solidity-shaped, so do not invent a verdict.
        for fd in findings[:MAX_PROBES]:
            fam = _family(fd.get("id"))
            if not fam:
                continue
            title, pre, impact = _SCENARIOS[fam]
            results.append({
                "finding_id": fd.get("id"), "family": fam,
                "scenario": title, "target_function": None,
                "actor": ACTOR, "preconditions": list(pre),
                "plan": ["structural model is Solidity-shaped; "
                         f"{language} defense gate not simulated"],
                "steps": [], "verdict": "inconclusive",
                "expected_impact": impact,
                "evidence": fd.get("evidence") or "",
                "source_line": fd.get("line"),
                "remediation": fd.get("fix") or "",
                "mode": "local-simulation"})
        return _pack(results)

    prev = _da._set_deadline(deadline)
    try:
        return _probe_solidity(source, findings, results, seen)
    except _da._DeadlineExceeded:
        out = _pack(results, partial=True)
        out["note"] += " Cockroach deadline exceeded; probing partial."
        return out
    finally:
        _da._restore_deadline(prev)


def _probe_solidity(source, findings, results, seen):
    model = _Model(source)

    # 1) one simulated attack per relevant finding
    for fd in findings:
        if len(results) >= MAX_PROBES:
            break
        fam = _family(fd.get("id"))
        if not fam:
            continue
        c, f = model.find(fd)
        if f is None:
            verdict, steps = _simulate(fam, "the flagged function",
                                       None, "target not located")
            results.append(_result(fd, fam, None, verdict, steps,
                                   fd.get("evidence") or ""))
            continue
        key = (fam, c.name if c else None, f.name, f.line)
        if key in seen:
            continue
        seen.add(key)
        defense, evidence = _GATES[fam](c, f)
        verdict, steps = _simulate(fam, f.name, defense, evidence)
        results.append(_result(fd, fam, f.name, verdict, steps, evidence))

    # 2) defense probes on sensitive entry points (safe code -> blocked)
    for body_pattern, fam in ((r"latestRoundData|getPrice|oracle", "oracle"),
                              (r"ecrecover|ECDSA\.recover", "signature")):
        for c, f in model.functions:
            if len(results) >= MAX_PROBES or not f.public:
                continue
            if not _has(f.body_all or f.body, body_pattern):
                continue
            key = (fam, c.name if c else None, f.name, f.line)
            if key in seen:
                continue
            seen.add(key)
            defense, evidence = _GATES[fam](c, f)
            verdict, steps = _simulate(fam, f.name, defense, evidence)
            results.append(_result(None, fam, f.name, verdict, steps,
                                   evidence))
    for pattern, fam in _PROBE_POINTS:
        for c, f in model.by_name(pattern):
            if len(results) >= MAX_PROBES:
                break
            key = (fam, c.name if c else None, f.name, f.line)
            if key in seen:
                continue
            seen.add(key)
            defense, evidence = _GATES[fam](c, f)
            verdict, steps = _simulate(fam, f.name, defense, evidence)
            results.append(_result(None, fam, f.name, verdict, steps,
                                   evidence))
    return _pack(results, partial=model.partial)


def _pack(results, partial=False):
    summary = {"confirmed": 0, "blocked": 0, "inconclusive": 0}
    for r in results:
        summary[r["verdict"]] = summary.get(r["verdict"], 0) + 1
    return {
        "agent": "cockroach",
        "partial": bool(partial),
        "mode": "local-simulation",
        "live_attack": False,
        "note": "Simulated against a structural state model of the "
                "source. No transaction was sent and no deployed "
                "contract was touched. Not an audit.",
        "summary": summary,
        "results": results,
    }
