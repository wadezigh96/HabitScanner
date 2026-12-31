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

Agent logic (Hermes-style, embedded -- Hermes itself is not
installed here and is never claimed as used): one persistent attack
memory is shared across every finding in a scan (guards seen,
capabilities the attacker can acquire, balance assumptions), proven
capabilities are spent in multi-step chain plans (acquire owner/role
-> guarded mint/withdraw; free mint -> own-balance withdraw), and a
blocked primary path falls back to alternate entrypoints with the
same effect. Chains/fallbacks are confirmed only when every step's
gate is re-derived from the source.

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
    "asm": ("Inline-assembly sink takeover/drain",
            ["attacker holds no owner/admin role"],
            "assembly call/sstore/selfdestruct executes at the "
            "attacker's command"),
}

_ID_FAMILY = [
    ("deep-asm-", "asm"),
    ("burnfrom", "allowance"), ("flashloan-callback", "withdraw"),
    ("merkle-claim", "withdraw"), ("reset-initializer", "initialize"),
    ("empty-pause", "pause"), ("allowance", "allowance"), ("transferfrom", "allowance"),
    ("pause-bypass", "pause"), ("pause-var-mismatch", "pause"),
    ("blacklist", "blacklist"), ("vrf-callback", "auth"),
    ("close-recipient", "withdraw"),
    ("wrapping-arithmetic", "credit"),
    ("unchecked-arithmetic", "credit"),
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
    # non-Solidity scanner ids (app.py / deep_audit.py)
    ("unprotected-init", "initialize"), ("init-if-needed", "initialize"),
    ("missing-require-auth", "auth"), ("missing-sender-check", "auth"),
    ("no-predecessor", "auth"), ("unchecked-predecessor", "auth"),
    ("signer-not-enforced", "auth"), ("no-signer-check", "auth"),
    ("missing-owner-check", "auth"),
    ("cap-has-store", "auth"), ("shared-cap", "auth"),
    ("copyable", "auth"), ("set-code", "upgrade"),
    ("drain-mode", "withdraw"), ("migrate-entry", "upgrade"),
    ("public-entry-transfer", "auth"), ("signer-auth", "auth"),
    ("sender-auth", "auth"),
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


def _gate_mint(c, f):
    """Free-mint attack: blocked by a guard, or by ERC4626 accounting
    where shares are minted only against assets pulled from the
    caller (deposit/mint by design). A vault-shaped mint with no
    asset pull is still confirmed."""
    if f.guarded:
        return _gate_auth(c, f)
    body = f.body_all or f.body
    if re.search(r"_mint\s*\([^)]*msg\.value", body) or (
            f.payable and f.name in ("deposit", "receive", "fallback")):
        return True, ("mint is backed 1:1 by ETH sent with the call "
                      "(msg.value), public by design")
    if c is not None and _da._erc4626_vault_mint(c, f, body):
        return True, ("ERC4626 vault: shares are minted against "
                      "assets pulled from the caller "
                      "(transferFrom/super), so the free-mint plan "
                      "pays for its own shares")
    return False, "no guard and no asset pull backing the mint"


def _gate_upgrade(c, f):
    """Delegatecall/upgrade takeover: guarded entry blocks an
    arbitrary caller; a fixed-implementation proxy fallback is
    inconclusive (implementation guards bind msg.sender, upgrade
    authority is outside this model); caller-controlled target/data
    unguarded is confirmed."""
    if f.guarded:
        return True, ("delegatecall/upgrade is access-guarded; an "
                      "arbitrary caller is stopped at the guard")
    if c is not None and not f.public:
        # Internal helper (e.g. Proxy._delegate): judge by its
        # public callers, not by the helper's own parameters.
        callers = [g for g in c.functions if g.public and
                   any(h is f for h in getattr(g, "reachable", []))]
        if not callers:
            return None, ("internal delegatecall helper with no "
                          "located public caller; reachability "
                          "not claimed")
        classes = [_da._delegatecall_class(c, g) for g in callers]
        if any(dc and dc[0] == "critical" for dc in classes):
            return False, ("a public unguarded caller passes "
                           "caller-controlled target/data into "
                           "this delegatecall helper")
        if all(g.guarded for g in callers):
            return True, ("every located public caller of this "
                          "delegatecall helper is access-guarded")
        return None, ("internal delegatecall helper reached via "
                      "a fixed-implementation/proxy entry; upgrade "
                      "authority is outside this model")
    if c is not None:
        dc = _da._delegatecall_class(c, f)
        if dc and dc[0] == "medium":
            return None, dc[1]
        if dc:
            return False, dc[1]
    return _gate_auth(c, f)


def _gate_reentrancy(c, f):
    if f.non_reentrant:
        return True, "nonReentrant lock present (real lock body)"
    body = f.body_all or f.body
    if not f.public and not getattr(f, "writes", None) and not _has(
            f.body, r"balances?\s*\["):
        # Library helper (Address.sendValue shape): writes no state
        # around the call, so re-entering it drains nothing; the
        # CEI/guard duty sits in its callers.
        return True, ("internal helper writes no state around the "
                      "call (sendValue shape); re-entry against it "
                      "drains nothing, callers must guard/CEI")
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
    if not getattr(f, "writes", None) and not _has(
            f.body, r"balances?\s*\["):
        # Bare call with no state interaction located: a drain is
        # unproven, never confirmed on pattern alone.
        return None, ("no state read/write around the call located; "
                      "reentrancy drain unproven (inconclusive)")
    return False, "no lock and no CEI write-before-call found"


def _gate_burn(c, f):
    if f.guarded:
        return _gate_auth(c, f)
    body = f.body_all or f.body
    if c is not None and _da._erc4626_vault_exit(c, f, body):
        return True, ("ERC4626 exit: owner's shares burn only "
                      "against msg.sender's allowance")
    if _has(body, r"_burn\s*\(\s*msg\.sender"):
        return True, "burn is limited to the caller's own balance"
    if _has(body, r"allowances?\s*\[[^\]]+\]\s*\[\s*"
                   r"(?:msg\.sender|_msgSender\(\))\s*\]|"
                   r"_spendAllowance\s*\("):
        return True, "burnFrom spends allowance[from][msg.sender]"
    return False, "burn targets another account with no guard/allowance"


def _gate_withdraw(c, f):
    """Own-balance withdraw is defended by accounting, not by a guard:
    amount derived from bal[msg.sender], paid to msg.sender, zeroed.
    Arbitrary recipient/amount or the whole vault balance is not."""
    body = f.body_all or f.body
    if c is not None and _da._erc4626_vault_exit(c, f, body):
        return True, ("ERC4626 withdraw/redeem: owner's shares burn "
                      "only against msg.sender's allowance, assets "
                      "paid to the named receiver")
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
    # spender may be a local alias: address spender = _msgSender();
    spender_alias = bool(re.search(
        r"\bspender\s*=\s*(?:msg\.sender|_msgSender\s*\(\s*\))",
        body))
    if _has(body, r"_spendAllowance\s*\(\s*" + re.escape(frm) +
            r"\s*,\s*(?:msg\.sender|_msgSender\s*\(\s*\))|"
            r"super\.transferFrom") or (spender_alias and _has(
                body, r"_spendAllowance\s*\(\s*" + re.escape(frm) +
                r"\s*,\s*spender\b")):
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
    if spends and not checks:
        # allowance[from][msg.sender] -= amount reverts on
        # underflow in Solidity >=0.8: the subtraction IS the check.
        return True, ("allowance[from][msg.sender] is decremented "
                      "directly; underflow reverts (>=0.8), so an "
                      "unapproved spend cannot pass")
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
    # signer bound only to address(0) is not identity binding;
    # if (signer != owner) revert binds identity (ERC20Permit shape)
    if bound and not _has(
            body, r"signer\s*==\s*(?!address\s*\(\s*0\))\w+|"
                  r"\w+\s*==\s*signer\b|\w+\s*\[\s*signer\s*\]|"
                  r"if\s*\(\s*signer\s*!=\s*(?!address\s*\(\s*0\))"
                  r"[A-Za-z_]\w*\s*\)\s*(?:\{\s*)?(?:revert|throw)"):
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
        if kind == "pause" and c is not None:
            for mname in f.modifiers:
                if re.search(r"paus", mname, re.I) and \
                        mname in c.modifiers and not re.search(
                        r"paused|revert|require",
                        c.modifiers[mname], re.I):
                    return False, (f"pause modifier {mname}() is "
                                   "empty: it checks nothing, so "
                                   "this path is never paused")
        if _has(body, patterns[kind]) or any(
                re.search(patterns[kind], m, re.I) for m in f.modifiers):
            return True, f"{kind} check present on this path"
        return False, f"no {kind} check on this alternate path"
    return gate


def _gate_fee_bound(c, f):
    body = f.body_all or f.body
    if getattr(f, "guarded", False):
        # Unbounded fee behind a guard is owner centralization (the
        # finding stands), not an unprivileged attack: the modelled
        # attacker cannot reach the setter.
        return True, ("fee setter is guarded; unbounded fee is "
                      "owner centralization, not reachable by the "
                      "unprivileged attacker")
    if _has(body, r"require\s*\([^)]*(<=|<)\s*\d|MAX_FEE|_MAX|cap"):
        return True, "fee setter enforces an upper bound"
    # Timelock execute shape: setFee() takes no value argument and
    # copies a pending value that a guarded queue() bounded before
    # storing it. The bound lives in queue(), not here — that is a
    # defense, not a confiscatory-fee path (corpus103 timelock).
    if not re.search(r"uint\d*\s+\w+", f.params or ""):
        m = re.search(r"\bfee\s*=\s*(pending\w*)\b", body)
        if m and c is not None:
            pending = m.group(1)
            for g in c.functions:
                if g is f or not g.guarded:
                    continue
                gbody = g.body_all or g.body
                if re.search(r"\b" + re.escape(pending) +
                             r"\s*=", gbody) and _has(
                        gbody, r"require\s*\([^)]*(<=|<)\s*\d|"
                               r"MAX_FEE|_MAX"):
                    return True, ("fee value is bound-checked in the "
                                  "guarded queue() before being "
                                  "stored as " + pending)
    return False, "fee setter has no upper bound"


def _gate_asm(c, f):
    """Assembly sink replay: re-derive from deep-audit Yul analysis.
    A critical/high asm sink with no bound caller() guard confirms;
    a guarded (medium centralization) sink blocks the unprivileged
    attacker; unchecked-success / staticcall shapes stay
    inconclusive — they are not by themselves a proven drain."""
    if c is None:
        return None, "assembly target contract not located"
    sinks = _da._asm_findings(c, f)
    hard = [s for s in sinks if s[3] in ("critical", "high")]
    if hard:
        return False, ("assembly sink re-derived from source: "
                       + hard[0][2])
    guarded = [s for s in sinks if s[3] == "medium"
               and "guarded" in s[2]]
    if guarded or getattr(f, "guarded", False):
        return True, ("assembly sink sits behind a bound guard "
                      "(modifier/sender check or assembly caller() "
                      "check vs stored identity)")
    return None, ("assembly shape located but no proven drain/"
                  "takeover chain (unchecked success or read-only "
                  "call); not claimed")


def _gate_payable(c, f):
    body = f.body_all or f.body
    if _has(body, r"msg\.value"):
        return True, "msg.value is checked against the credit"
    return False, "credit granted without reading msg.value"


_GATES = {
    "mint": _gate_mint, "credit": _gate_auth, "withdraw": _gate_withdraw,
    "burn": _gate_burn, "auth": _gate_auth, "upgrade": _gate_upgrade,
    "allowance": _gate_allowance, "reentrancy": _gate_reentrancy,
    "initialize": _gate_initialize, "oracle": _gate_oracle,
    "signature": _gate_signature, "pause": _gate_alt_path("pause"),
    "blacklist": _gate_alt_path("blacklist"), "fee": _gate_alt_path("fee"),
    "fee-bound": _gate_fee_bound, "payable": _gate_payable,
    "asm": _gate_asm,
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
    "asm": ("contract balance / privileged storage",
            "contract-held / owner-set", "attacker / attacker-set"),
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


def _result(finding, family, fname, verdict, steps, evidence,
            chain=None, fallback_of=None):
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
        "chain": chain or [],
        "fallback_of": fallback_of,
    }


# ------------------------------------------- Hermes-style agent logic
# Embedded agent logic (memory / planning / fallback), NOT Hermes
# itself: Hermes is not installed in this environment and is never
# claimed as used. The cockroach keeps a persistent attack memory
# across every finding in one scan, plans multi-step chains from
# what earlier probes proved (acquire a capability, then spend it),
# and tries alternate entrypoints when the primary path is blocked.
# Still local simulation only: no transaction, no mainnet, no live
# target. A chain is only "confirmed" when every step's gate was
# re-derived from the source; anything unlocated stays inconclusive.
class _AttackMemory:
    """Shared state across all probes in one scan."""

    def __init__(self):
        self.guards_seen = {}       # "Contract.fn" -> guard evidence
        self.verdicts = []          # {family, function, verdict}
        self.capabilities = {}      # cap -> how attacker acquires it
        self.balances = {           # modelled balance assumptions
            "attacker_balance": "0 (unprivileged, no role)",
            "contract_holds": "user funds (assumed for withdraw "
                              "scenarios)",
        }
        self.blocked_paths = []
        self.confirmed_paths = []
        self.chains = []
        self.fallbacks_tried = []

    def record(self, c, f, family, verdict, evidence):
        name = f.name if f else None
        self.verdicts.append({"family": family, "function": name,
                              "verdict": verdict})
        if f is not None and getattr(f, "guarded", False):
            key = f"{c.name}.{f.name}" if c else f.name
            self.guards_seen[key] = evidence
        path = f"{family}:{name}"
        if verdict == "blocked":
            self.blocked_paths.append(path)
        elif verdict == "confirmed":
            self.confirmed_paths.append(path)

    def summary(self):
        return {
            "guards_seen": dict(self.guards_seen),
            "capabilities_acquirable": dict(self.capabilities),
            "balance_assumptions": dict(self.balances),
            "blocked_paths": list(self.blocked_paths),
            "confirmed_paths": list(self.confirmed_paths),
            "chains": list(self.chains),
            "fallbacks_tried": list(self.fallbacks_tried),
            "probes_recorded": len(self.verdicts),
        }


def _learn_capabilities(model, memory, results):
    """What can the attacker acquire, per source structure + probes?
    Only proven paths count: a confirmed initialize / unguarded
    ownership or role write, or a confirmed free mint."""
    for c, f in model.functions:
        if not f.public or f.guarded or f.name == "constructor":
            continue
        # A flag-guarded initialize writes owner but cannot be
        # re-run: its gate, not the write alone, decides.
        if re.match(r"initialize|reinitialize|init|setup", f.name) \
                and _gate_initialize(c, f)[0] is True:
            continue
        cats = {cat[1] for _v, _p, cat in getattr(f, "writes_all", [])
                if cat}
        if "ownership/admin" in cats and \
                "owner" not in memory.capabilities:
            memory.capabilities["owner"] = (
                f"{f.name}() writes ownership/admin state with no "
                "access guard")
        if "role/admin membership" in cats and \
                "role" not in memory.capabilities:
            memory.capabilities["role"] = (
                f"{f.name}() writes role/admin membership with no "
                "access guard")
    for r in results:
        if r["verdict"] != "confirmed":
            continue
        if r["family"] == "initialize" and \
                "owner" not in memory.capabilities:
            memory.capabilities["owner"] = (
                f"{r['target_function']}() can be re-run to take "
                "ownership (confirmed in simulation)")
        if r["family"] == "mint" and \
                "minted-balance" not in memory.capabilities:
            memory.capabilities["minted-balance"] = (
                f"{r['target_function']}() mints without authority "
                "(confirmed in simulation)")
            memory.balances["attacker_balance"] = (
                "can be inflated via the confirmed free mint")


_CAP_GUARD = {
    # capability -> guard shapes it satisfies (conservative)
    "owner": r"onlyOwner\b",
    "role": r"onlyRole\b|onlyMinters?\b|onlyAdmin\b|hasRole|_checkRole",
}

_EFFECT = {
    "mint": (r"^(mint|mintTo|issue|createTokens?)$",
             r"_mint\s*\(|totalSupply\s*\+=|total\s*\+=|"
             r"bal\w*\[[^\]]+\]\s*\+="),
    "withdraw": (r"^(withdraw|sweep|drain|rescue|claimFees|redeem)$",
                 r"\.call\s*(\{|\()|\.transfer\s*\(|"
                 r"safeTransfer|_burn\s*\("),
    "burn": (r"^(burn|burnFrom)$", r"_burn\s*\("),
    "upgrade": (r"^(upgradeTo|upgrade|setImplementation)$",
                r"implementation\s*=|delegatecall"),
}


def _chain_phase(model, memory, results, seen):
    """Multi-step plans: spend a proven capability on a guarded
    target, or mint-then-withdraw. Every step gate re-derived."""
    added = 0
    # 1) acquire owner/role -> guarded sensitive function
    for cap, guard_rx in _CAP_GUARD.items():
        if cap not in memory.capabilities:
            continue
        for c, f in model.functions:
            if added >= 5 or len(results) >= MAX_PROBES:
                break
            if not f.public:
                continue
            mods = " ".join(f.modifiers)
            _body_guard = _has(
                f.body_all or f.body,
                r"hasRole|_checkRole|"
                r"\w*(?:minters?|roles?|admins?)\w*\s*\[\s*"
                r"msg\.sender\s*\]|"
                r"msg\.sender\s*==\s*\w*(?:minter|owner|admin)\w*|"
                r"\w*(?:minter|owner|admin)\w*\s*==\s*msg\.sender")
            if not re.search(guard_rx, mods) and not _body_guard:
                continue
            if not f.guarded and not _body_guard:
                continue
            fam = None
            for cand, (name_rx, body_rx) in _EFFECT.items():
                if re.match(name_rx, f.name) and _has(
                        f.body_all or f.body, body_rx):
                    fam = cand
                    break
            if fam is None and re.match(r"set|pause|unpause", f.name):
                fam = "auth"
            if fam is None:
                continue
            key = ("chain", cap, c.name, f.name, f.line)
            if key in seen:
                continue
            seen.add(key)
            acquire = memory.capabilities[cap]
            steps = [
                {"step": 1, "action": f"acquire {cap}: {acquire}",
                 "state": f"attacker capability: none -> {cap}"},
                {"step": 2, "action": f"call {f.name}(); its guard "
                 f"({mods or 'role check'}) now passes for the "
                 "attacker",
                 "state": f"guard on {f.name}(): satisfied via "
                          f"acquired {cap}"},
                {"step": 3, "action": "privileged state transition "
                 "executes at the attacker's command",
                 "state": _STATE[fam][0] + ": " + _STATE[fam][1] +
                          " -> " + _STATE[fam][2]},
            ]
            chain = [f"acquire {cap}", f"{f.name}()"]
            memory.chains.append(" -> ".join(chain))
            r = _result(None, fam, f.name, "confirmed", steps,
                        f"chain: {acquire}; {f.name}() is guarded "
                        f"only by the {cap} the attacker acquires",
                        chain=chain)
            r["scenario"] = "Multi-step chain: " + r["scenario"]
            results.append(r)
            memory.record(c, f, fam, "confirmed", r["evidence"])
            added += 1
    # 2) free mint -> own-balance withdraw/redeem (same contract)
    if "minted-balance" in memory.capabilities:
        mint_contracts = set()
        for r in results:
            if r["family"] == "mint" and r["verdict"] == "confirmed" \
                    and not r.get("chain"):
                for c, f in model.functions:
                    if f.name == r["target_function"]:
                        mint_contracts.add(c.name)
        for c, f in model.functions:
            if added >= 7 or len(results) >= MAX_PROBES:
                break
            if c.name not in mint_contracts or not f.public:
                continue
            if not re.match(r"^(withdraw|redeem)$", f.name):
                continue
            key = ("chain", "minted-balance", c.name, f.name, f.line)
            if key in seen:
                continue
            defense, evidence = _GATES["withdraw"](c, f)
            if defense is not True:
                continue  # direct withdraw already its own verdict
            seen.add(key)
            steps = [
                {"step": 1, "action": "mint shares/balance for free: "
                 + memory.capabilities["minted-balance"],
                 "state": "attacker balance: 0 -> inflated"},
                {"step": 2, "action": f"call {f.name}(); accounting "
                 "defense passes because the balance is now the "
                 "attacker's own on paper",
                 "state": "own-balance check: satisfied by minted "
                          "balance"},
                {"step": 3, "action": "assets paid out against "
                 "shares that were never paid for",
                 "state": _STATE["withdraw"][0] + ": " +
                          _STATE["withdraw"][1] + " -> " +
                          _STATE["withdraw"][2]},
            ]
            chain = ["free mint", f"{f.name}()"]
            memory.chains.append(" -> ".join(chain))
            r = _result(None, "withdraw", f.name, "confirmed", steps,
                        "chain: confirmed free mint feeds the "
                        "own-balance withdraw; " + evidence,
                        chain=chain)
            r["scenario"] = "Multi-step chain: " + r["scenario"]
            results.append(r)
            memory.record(c, f, "withdraw", "confirmed",
                          r["evidence"])
            added += 1
    return added


def _fallback_phase(model, memory, results, seen):
    """Primary path blocked -> try alternate entrypoints with the
    same effect. Only a proven-open alternate is emitted; blocked
    alternates are recorded in memory, not dressed up as findings."""
    added = 0
    blocked = [r for r in list(results)
               if r["verdict"] == "blocked" and not r.get("chain")
               and r["family"] in _EFFECT]
    for primary in blocked:
        if added >= 5 or len(results) >= MAX_PROBES:
            break
        fam = primary["family"]
        name_rx, body_rx = _EFFECT[fam]
        for c, f in model.functions:
            if added >= 5 or len(results) >= MAX_PROBES:
                break
            if not f.public or f.name == primary["target_function"]:
                continue
            if not re.match(name_rx, f.name):
                continue
            if not _has(f.body_all or f.body, body_rx):
                continue
            key = (fam, c.name, f.name, f.line)
            if key in seen:
                continue
            seen.add(key)
            defense, evidence = _GATES[fam](c, f)
            memory.fallbacks_tried.append(
                f"{primary['target_function']}() blocked -> tried "
                f"{f.name}(): "
                + ("blocked" if defense else
                   "open" if defense is False else "inconclusive"))
            if defense is not False:
                continue
            verdict, steps = _simulate(fam, f.name, defense, evidence)
            steps = [{"step": 1, "action": "primary path "
                      f"{primary['target_function']}() is blocked; "
                      "fall back to alternate entrypoint",
                      "state": "primary defense holds"}] + [
                dict(s, step=s["step"] + 1) for s in steps]
            r = _result(None, fam, f.name, verdict, steps,
                        "fallback alternate entrypoint: " + evidence,
                        fallback_of=primary["target_function"])
            r["scenario"] = "Fallback path: " + r["scenario"]
            results.append(r)
            memory.record(c, f, fam, verdict, evidence)
            added += 1
    return added


# --------------------------------------------------------------- probing
# Sensitive entry points probed even without a finding, so safe code
# earns a "blocked" verdict instead of silence.
_PROBE_POINTS = [
    (r"^(mint|issue|createTokens?)$", "mint"),
    (r"^deposit$", "mint"),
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
    lang = _LANG_ALIASES.get((language or "").strip().lower())
    if not (source or "").strip() or \
            (language != "solidity" and lang is None):
        # No source, or a language with no structural model here:
        # finding-shaped scenarios only, honestly inconclusive —
        # never invent a verdict.
        for fd in findings[:MAX_PROBES]:
            fam = _family(fd.get("id"))
            if not fam:
                continue
            title, pre, impact = _SCENARIOS[fam]
            results.append({
                "finding_id": fd.get("id"), "family": fam,
                "scenario": title, "target_function": None,
                "actor": ACTOR, "preconditions": list(pre),
                "plan": [f"no {language} defense gate could be "
                         "located/simulated from the source given"],
                "steps": [], "verdict": "inconclusive",
                "expected_impact": impact,
                "evidence": fd.get("evidence") or "",
                "source_line": fd.get("line"),
                "remediation": fd.get("fix") or "",
                "mode": "local-simulation"})
        return _pack(results)

    prev = _da._set_deadline(deadline)
    try:
        if lang is not None:
            hint = "aptos" if "aptos" in (language or "") else None
            return _probe_generic(source, findings, lang, hint)
        return _probe_solidity(source, findings, results, seen)
    except _da._DeadlineExceeded:
        out = _pack(results, partial=True)
        out["note"] += " Cockroach deadline exceeded; probing partial."
        return out
    finally:
        _da._restore_deadline(prev)


def _probe_solidity(source, findings, results, seen):
    model = _Model(source)
    memory = _AttackMemory()

    def emit(fd, fam, c, f, defense, evidence):
        verdict, steps = _simulate(fam, f.name, defense, evidence)
        results.append(_result(fd, fam, f.name, verdict, steps,
                               evidence))
        memory.record(c, f, fam, verdict, evidence)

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
            memory.record(None, None, fam, verdict, "")
            continue
        key = (fam, c.name if c else None, f.name, f.line)
        if key in seen:
            continue
        seen.add(key)
        defense, evidence = _GATES[fam](c, f)
        emit(fd, fam, c, f, defense, evidence)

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
            emit(None, fam, c, f, defense, evidence)
    for pattern, fam in _PROBE_POINTS:
        for c, f in model.by_name(pattern):
            if len(results) >= MAX_PROBES:
                break
            key = (fam, c.name if c else None, f.name, f.line)
            if key in seen:
                continue
            seen.add(key)
            defense, evidence = _GATES[fam](c, f)
            emit(None, fam, c, f, defense, evidence)

    # 3) Hermes-style agent logic over the shared memory: learn what
    # the attacker can acquire, plan multi-step chains, and fall
    # back to alternate entrypoints when a primary path is blocked.
    _learn_capabilities(model, memory, results)
    _chain_phase(model, memory, results, seen)
    _fallback_phase(model, memory, results, seen)
    # 4) independent second pass (different reader): veto unproven
    # confirmed claims, add narrow discoveries.
    sp_info = _second_pass_phase(source, results, memory)
    return _pack(results, partial=model.partial, memory=memory,
                 second_pass_info=sp_info)

# ------------------------------------------- independent second pass
# The primary cockroach model reuses deep_audit's parser, so a parser
# blind spot is shared with the scanner. This second pass is a
# deliberately different, simpler reader: its own comment/string
# stripper (state machine), its own brace-matching function slicer,
# and token-pattern guard/sink classification. It cross-checks every
# Solidity verdict and can only *veto* a "confirmed" claim (downgrade
# to inconclusive when it independently finds a bound guard) or add a
# narrow, fully-evidenced discovery the primary pass missed. It
# never upgrades a verdict: disagreement about "blocked" is recorded,
# not asserted, because blocked is not a bug claim.
_SP_SINKS = [
    ("mint", re.compile(r"\b_?mint(?:To)?\s*\(")),
    ("burn", re.compile(r"\b_?burn(?:From)?\s*\(")),
    ("withdraw", re.compile(r"\.call\s*\{\s*value|\.transfer\s*\(|"
                             r"sendValue\s*\(|\.send\s*\(")),
    ("upgrade", re.compile(r"\.delegatecall\s*\(|selfdestruct\s*\(")),
    ("auth", re.compile(r"\b(?:owner|admin|_owner)\s*=(?!=)")),
]
_SP_GUARD_FAMILIES = {"mint", "burn", "withdraw", "auth", "upgrade"}


def _sp_strip(src):
    """Blank comments/strings, preserving length and newlines."""
    out, i, n = list(src), 0, len(src)
    state = None  # None | '//' | '/*' | quote char
    while i < n:
        c, nxt = src[i], src[i + 1] if i + 1 < n else ""
        if state is None:
            if c == "/" and nxt == "/":
                state = "//"; out[i] = out[i + 1] = " "; i += 2; continue
            if c == "/" and nxt == "*":
                state = "/*"; out[i] = out[i + 1] = " "; i += 2; continue
            if c in "\"'":
                state = c; out[i] = " "; i += 1; continue
            i += 1; continue
        if c == "\n":
            if state == "//":
                state = None
            i += 1; continue
        if state == "/*" and c == "*" and nxt == "/":
            out[i] = out[i + 1] = " "; state = None; i += 2; continue
        if state in "\"'" and c == "\\":
            out[i] = " "
            if nxt and nxt != "\n":
                out[i + 1] = " "
            i += 2; continue
        if state in "\"'" and c == state:
            out[i] = " "; state = None; i += 1; continue
        out[i] = " "; i += 1
    return "".join(out)


def _sp_functions(src):
    """Slice function bodies by brace matching. Independent of
    deep_audit.parse: header regex + depth count only."""
    clean = _sp_strip(src[:MAX_SOURCE])
    fns = []
    for m in re.finditer(r"\bfunction\s+([A-Za-z_]\w*)\s*\(", clean):
        # parameter list (balanced parens)
        i, depth = m.end(), 1
        while i < len(clean) and depth:
            depth += (clean[i] == "(") - (clean[i] == ")")
            i += 1
        params = clean[m.end():i - 1]
        brace = clean.find("{", i)
        semi = clean.find(";", i)
        if brace < 0 or (0 <= semi < brace):
            continue  # declaration without body (interface/abstract)
        header = clean[i:brace]
        depth, j = 0, brace
        while j < len(clean):
            depth += (clean[j] == "{") - (clean[j] == "}")
            j += 1
            if depth == 0:
                break
        body = clean[brace:j]
        fns.append({
            "name": m.group(1),
            "line": clean.count("\n", 0, m.start()) + 1,
            "end_line": clean.count("\n", 0, j) + 1,
            "params": [p.strip().split()[-1] for p in params.split(",")
                       if p.strip() and p.strip().split()],
            "header": header, "body": body,
            "public": bool(re.search(r"\b(?:public|external)\b", header))
                      and not re.search(r"\b(?:internal|private)\b", header),
        })
    return fns


def _sp_depth_at(body, pos):
    return body[:pos].count("{") - body[:pos].count("}")


def _sp_guard(fn):
    """(guarded, evidence): a caller check bound to stored state or a
    role, by token patterns only. A check against a caller-supplied
    parameter binds nobody and is not a guard."""
    header, body, params = fn["header"], fn["body"], set(fn["params"])
    # Strong (veto-grade) guards first: unconditional bound checks in
    # the body. A bare onlyX modifier is NOT veto-grade -- it may be
    # empty or bind nobody (onlyOwner(msg.sender)); it still counts
    # as guarded for discovery exclusion.
    for m in re.finditer(r"_checkRole|_checkOwner|checkOwner", body):
        if _sp_depth_at(body, m.start()) == 1:
            return True, "unconditional role/owner check call in body"
    m = re.search(r"require\s*\([^;]*hasRole\s*\(", body)
    if m and _sp_depth_at(body, m.start()) == 1:
        return True, "require(hasRole(...)) in body"
    for pat in (r"msg\.sender\s*==\s*([A-Za-z_]\w*)",
                r"([A-Za-z_]\w*)\s*==\s*msg\.sender",
                r"msg\.sender\s*!=\s*([A-Za-z_]\w*)",
                r"([A-Za-z_]\w*)\s*!=\s*msg\.sender"):
        for mm in re.finditer(pat, body):
            if mm.group(1) not in params and mm.group(1) != "msg" \
                    and _sp_depth_at(body, mm.start()) == 1:
                return True, f"msg.sender bound to {mm.group(1)}"
    m = re.search(r"require\s*\([^;]*\b\w+\s*\[\s*msg\.sender\s*\]", body)
    if m:
        return True, "require(role[msg.sender]) in body"
    if re.search(r"if\s*\(\s*!\s*\w+\s*\[\s*msg\.sender\s*\]\s*\)\s*"
                 r"(?:\{[^}]*\})?\s*(?:revert|return)", body):
        return True, "role[msg.sender] revert guard in body"
    if re.search(r"\bnonReentrant\b", header):
        return True, "nonReentrant modifier in header"
    m = re.search(r"\bonly[A-Z]\w*|\bonly_\w+", header)
    if m:
        return True, f"modifier {m.group(0)} in header (weak: body " \
                     "not verified by second pass)"
    return False, "no bound caller guard found by second pass"


def second_pass(source):
    """Independent guard/sink view of Solidity source."""
    out = []
    for fn in _sp_functions(source or ""):
        guarded, evidence = _sp_guard(fn)
        sinks = [fam for fam, pat in _SP_SINKS if pat.search(fn["body"])]
        out.append({"function": fn["name"], "line": fn["line"],
                    "end_line": fn["end_line"], "public": fn["public"],
                    "guarded": guarded, "guard_evidence": evidence,
                    "sinks": sinks, "_body": fn["body"],
                    "_header": fn["header"]})
    return out


def _second_pass_phase(source, results, memory):
    """Cross-check verdicts + narrow discoveries. Mutates results."""
    try:
        sp = second_pass(source)
    except Exception:
        return {"checked": 0, "vetoed": 0, "discoveries": 0,
                "error": "second pass failed"}
    by_name = {}
    for e in sp:
        by_name.setdefault(e["function"], []).append(e)
    vetoed = 0
    covered = set()
    for r in results:
        name, fam = r.get("target_function"), r.get("family")
        cands = by_name.get(name) or []
        line = r.get("source_line")
        if line and len(cands) > 1:
            in_range = [e for e in cands
                        if e["line"] <= line <= e["end_line"]]
            if len(in_range) == 1:
                cands = in_range
        if len(cands) != 1 or fam not in _SP_GUARD_FAMILIES:
            r["second_pass"] = "not-applicable"
            continue
        e = cands[0]
        covered.add((e["function"], e["line"]))
        if r["verdict"] == "confirmed" and e["guarded"] \
                and "weak:" not in e["guard_evidence"] \
                and not r.get("chain"):
            # Independent reader found a bound guard the primary
            # model missed: the bug claim is unproven, not asserted.
            r["verdict"] = "inconclusive"
            r["second_pass"] = "disagree-veto"
            r["evidence"] = ("Unproven (inconclusive): independent "
                             "second pass found a guard ("
                             + e["guard_evidence"] + ") the primary "
                             "model did not credit, so no bug is "
                             "claimed. " + (r.get("evidence") or ""))
            vetoed += 1
        elif r["verdict"] == "blocked" and not e["guarded"] \
                and fam in e["sinks"]:
            r["second_pass"] = "disagree-recorded"
        else:
            r["second_pass"] = "agree"
    # Narrow discoveries: public, unguarded, clear value sink, not
    # covered by any primary verdict, not a vault (assets pulled in)
    # and not a name the primary probes already own.
    discoveries = 0
    for e in sp:
        if discoveries >= 5 or len(results) >= MAX_PROBES:
            break
        if not e["public"] or e["guarded"] or not e["sinks"]:
            continue
        if (e["function"], e["line"]) in covered:
            continue
        fam = e["sinks"][0]
        if fam not in ("mint", "upgrade"):
            continue
        if "transferFrom" in e["_body"] or "super." in e["_body"]:
            continue  # vault-shaped: shares backed by pulled assets
        steps = [
            {"step": 1, "action": f"attacker calls {e['function']}() "
                                  "with no role or key",
             "state": "no guard stops the call (second pass)"},
            {"step": 2, "action": f"{fam} sink executes in "
                                  f"{e['function']}()",
             "state": "value/supply moves at attacker's command"},
            {"step": 3, "action": "attacker repeats or exits with "
                                  "the proceeds",
             "state": "loss is realised"}]
        r = _result(None, fam, e["function"], "confirmed", steps,
                    f"second pass: public {e['function']}() at line "
                    f"{e['line']} has a {fam} sink and "
                    + e["guard_evidence"])
        r["second_pass"] = "discovery"
        r["second_pass_discovery"] = True
        r["source_line"] = e["line"]
        results.append(r)
        discoveries += 1
    return {"checked": len(sp), "vetoed": vetoed,
            "discoveries": discoveries,
            "method": "independent token/brace reader (not the "
                      "deep-audit parser)"}


def _pack(results, partial=False, memory=None, second_pass_info=None):
    # Strong-validation rule: "confirmed" needs complete step proof
    # (plan steps + gate evidence). Anything less is inconclusive,
    # never a claimed bug.
    for r in results:
        if r.get("verdict") == "confirmed" and not (
                len(r.get("steps") or []) >= 3
                and (r.get("evidence") or "").strip()):
            r["verdict"] = "inconclusive"
            r["evidence"] = ("Unproven (inconclusive): step proof "
                             "incomplete, so no bug is claimed. "
                             + (r.get("evidence") or ""))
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
        "memory": memory.summary() if memory is not None else None,
        "second_pass": second_pass_info,
        "results": results,
    }


# ------------------------------------------------- non-Solidity probing
# Rust (Anchor / NEAR / Soroban / CosmWasm), Move (Sui / Aptos) and
# TON (Tact / FunC). Same contract as the Solidity model: confirmed =
# modelled defense absent/bypassable and the simulated transition
# succeeds; blocked = defense present on this path; inconclusive =
# target/action/defense could not be located, nothing claimed.
# Guard evaluation is binding-aware (reusing deep_audit's parsers):
# a guard compared against a caller-supplied parameter (Soroban
# `admin.require_auth()`, CosmWasm `info.sender != admin`, NEAR
# `predecessor == owner` param, Move `signer == admin` param, Tact
# `ctx.sender == msg.owner`, Anchor constraint signer==signer) binds
# nobody and is a confirmed bypass, while a guard bound to stored
# state / a non-copyable capability with no public factory blocks.
# Own-balance withdraw/burn is defended by accounting, never
# confirmed. app.py currently only calls probe_source for Solidity;
# language values accepted here are the deep-audit / scanner kinds
# ("rust", "move", "ton" plus near_source / soroban_source /
# cosmwasm_source / ton_source / sui-move / aptos-move aliases).

_LANG_ALIASES = {
    "rust": "rust", "anchor": "rust", "solana": "rust",
    "near": "rust", "near_source": "rust", "soroban": "rust",
    "soroban_source": "rust", "cosmwasm": "rust",
    "cosmwasm_source": "rust", "injective": "rust",
    "move": "move", "sui": "move", "sui-move": "move",
    "aptos": "move", "aptos-move": "move",
    "ton": "ton", "ton_source": "ton", "ton-tact": "ton",
    "ton-func": "ton", "tact": "ton", "func": "ton",
}

_UNMODELLED = ("oracle", "signature", "allowance", "reentrancy",
               "blacklist", "fee")


class _Entry:
    __slots__ = ("f", "dialect", "guarded", "guard_evidence",
                 "shadow", "factory", "private_init", "cap_types")

    def __init__(self, f, dialect):
        self.f = f
        self.dialect = dialect
        self.guarded = bool(f.guarded)
        self.guard_evidence = ""
        self.shadow = None
        self.factory = False
        self.private_init = False
        self.cap_types = []

    @property
    def name(self):
        return self.f.name

    @property
    def body(self):
        return self.f.body_all or self.f.body or ""


def _param_names(params):
    names = []
    for seg in _da._split_top(params or ""):
        m = re.match(r"\s*(?:mut\s+)?([A-Za-z_]\w*)\s*:", seg)
        if m and m.group(1) not in ("self", "ctx", "env", "deps",
                                    "info"):
            names.append(m.group(1))
    return names


def _rust_dialect(src):
    if re.search(r"anchor_lang|#\[program\]|derive\(Accounts\)|"
                 r"Context\s*<", src):
        return "anchor"
    if re.search(r"near_sdk|#\[near_bindgen\]|predecessor_account_id",
                 src):
        return "near"
    if re.search(r"soroban_sdk|#\[contractimpl\]|require_auth", src):
        return "soroban"
    if re.search(r"cosmwasm_std|MessageInfo|info\.sender|DepsMut",
                 src):
        return "cosmwasm"
    return "rust"


def _rust_guard_eval(f, structs, local_names, dialect):
    """(guarded, evidence, shadow_reason) for one Rust function."""
    body, body_all = f.body or "", f.body_all or f.body or ""
    params = _param_names(f.params)
    shadow = None
    for p in params:
        if re.search(r"\b" + re.escape(p) + r"\.require_auth\s*\(",
                     body):
            shadow = (f"require_auth() is called on the caller-"
                      f"supplied parameter `{p}`, not on the stored "
                      "admin: the attacker passes their own address "
                      "and authorizes themselves")
        if re.search(r"info\.sender\s*(==|!=)\s*&?\s*" +
                     re.escape(p) + r"\b|\b" + re.escape(p) +
                     r"\s*(==|!=)\s*&?\s*info\.sender", body):
            shadow = (f"info.sender is compared to the caller-"
                      f"supplied parameter `{p}`, not to the stored "
                      "config admin")
        if re.search(r"predecessor_account_id\(\)\s*(==|!=)\s*&?\s*" +
                     re.escape(p) + r"\b", body):
            shadow = (f"predecessor is compared to the caller-"
                      f"supplied parameter `{p}`, not to the stored "
                      "owner")
    # Anchor accounts-struct binding quality
    real_bound, shadow_constraint = False, False
    st = getattr(f, "_accounts", None)
    if st:
        signers = set(st.get("signer_fields") or [])
        for fname, finfo in (st.get("fields") or {}).items():
            attr = finfo.get("attr") or ""
            m = re.search(r"has_one\s*=\s*(\w+)", attr)
            if m and m.group(1) in signers:
                real_bound = True
            cm = re.search(r"constraint\s*=\s*([^,]+(?:,[^)]*)?)",
                           attr)
            if cm:
                expr = cm.group(1)
                stored_ref = any(
                    re.search(r"\b" + re.escape(fn2) +
                              r"\.(authority|admin|owner)\b", expr)
                    and "Account" in (fi2.get("type") or "")
                    for fn2, fi2 in (st.get("fields") or {}).items())
                signer_ref = any(
                    re.search(r"\b" + re.escape(s) + r"\b", expr)
                    for s in signers)
                if stored_ref and signer_ref:
                    real_bound = True
                elif signer_ref and re.search(
                        r"authority|admin|owner", expr):
                    shadow_constraint = True
        if signers and not real_bound and not shadow_constraint:
            shadow = shadow or (
                "a Signer account is present but never bound to the "
                "stored authority (no has_one / constraint against "
                "state): any signer satisfies it")
    if shadow_constraint:
        shadow = ("Anchor constraint compares signer accounts to "
                  "each other, not to the stored authority in state: "
                  "the attacker supplies both")
    # supplementary real guards deep_audit's comparison scan misses
    supplementary = None
    if "#[private]" in (f.attrs or ""):
        supplementary = "#[private]: only the contract itself can call"
    if re.search(r"storage[^\n;]*\.get[^\n;]*"
                 r"(ADMIN|Admin|admin)[^\n;]*\.require_auth\s*\(",
                 body):
        supplementary = ("require_auth() on the admin loaded from "
                         "contract storage")
    for m in re.finditer(
            r"(?:assert_eq!|ensure_eq!|require_eq!)\s*\(([^;]+)\)",
            body):
        args = m.group(1)
        authed = re.search(r"info\.sender|predecessor_account_id",
                           args)
        stored = re.search(
            r"self\.\w*(owner|admin|authority)|cfg\.|config\.|"
            r"state\.(admin|owner|authority)|[A-Z][A-Z0-9_]*"
            r"(ADMIN|OWNER)", args)
        bare_param = any(re.search(r"(?<![\w.])" + re.escape(p) +
                                   r"(?![\w.])", args)
                         for p in params)
        if authed and stored and not bare_param:
            supplementary = ("authenticated sender compared to the "
                             "stored admin/owner")
    if supplementary is None and st and st.get("own_asset"):
        supplementary = ("token::authority/mint::authority bound "
                         "to the Signer: SPL enforces the signer "
                         "owns the debited account / is the mint "
                         "authority (own-asset movement)")
    if supplementary is None:
        for _cm in re.finditer(
                r"(?:predecessor_account_id\(\)|info\.sender)\s*"
                r"(==|!=)\s*&?\s*(?:self|cfg|config|state)\."
                r"\w*(?:owner|admin|authority)\w*|"
                r"(?:self|cfg|config|state)\.\w*(?:owner|admin|"
                r"authority)\w*\s*(==|!=)\s*&?\s*"
                r"(?:predecessor_account_id\(\)|info\.sender)", body):
            _op = _cm.group(1) or _cm.group(2)
            _tail = body[_cm.start():_cm.start() + 300]
            _head = body[max(0, _cm.start() - 120):_cm.start()]
            if _op == "==" and re.search(
                    r"require!|assert|ensure", _head + _tail[:80]):
                supplementary = ("authenticated sender compared to "
                                 "the stored admin/owner field")
                break
            if _op == "!=" and re.search(
                    r"return\s+Err|Err\s*\(|panic!|bail!", _tail):
                supplementary = ("authenticated sender compared to "
                                 "the stored admin/owner field")
                break
    guarded = bool(f.guarded) or supplementary is not None
    if shadow_constraint and not real_bound and supplementary is None \
            and not _da._rust_guarded(f, local_names):
        guarded = False
    if guarded:
        shadow = None
    evidence = supplementary or ""
    if guarded and not evidence:
        if real_bound:
            evidence = ("Anchor Signer bound to the stored authority "
                        "(has_one / constraint against state)")
        elif "predecessor_account_id" in body_all:
            evidence = ("NEAR predecessor compared to the stored "
                        "owner")
        elif "require_auth" in body_all:
            evidence = ("Soroban require_auth bound to the stored "
                        "admin")
        elif "info.sender" in body_all:
            evidence = ("CosmWasm info.sender compared to the stored "
                        "config admin")
        else:
            evidence = ("binding-aware guard present (stored identity "
                        "/ capability)")
    return guarded, evidence, shadow


def _parse_rust(src, dialect):
    stripped = _da.strip_comments_strings(src[:MAX_SOURCE])
    stripped, _md, _mu = _da._expand_rust_macros(stripped)
    lines = _da._Lines(stripped)
    structs = _da._rust_accounts_structs(stripped)
    fns = _da._rust_functions(stripped, lines)
    fns, _total, skipped = _da._cap_fns(fns)
    _by_name = {g.name: g for g in fns}
    for f in fns:
        if _da._rust_attr_guarded(f, _by_name):
            f.guarded = True
        cm = re.search(r"Context\s*<[^>]*?([A-Z]\w*)\s*"
                       r"(?:<[^>]*>)?\s*>", f.params)
        if cm and cm.group(1) in structs:
            f._accounts = structs[cm.group(1)]
            if structs[cm.group(1)]["bound_signer"]:
                f.guarded = True
    local_names = {f.name for f in fns}
    _da._g_link(fns, _da._RUST_GUARD,
                guard_fn=lambda f: _da._rust_guarded(f, local_names))
    entries = []
    for f in fns:
        e = _Entry(f, dialect)
        e.guarded, e.guard_evidence, e.shadow = _rust_guard_eval(
            f, structs, local_names, dialect)
        entries.append(e)
    return entries, skipped > 0


def _parse_move(src, dialect):
    stripped = _da.strip_comments_strings(src[:MAX_SOURCE])
    stripped, _md, _mu = _da._expand_move_macros(stripped)
    lines = _da._Lines(stripped)
    cap_types = {"TreasuryCap", "AdminCap", "UpgradeCap", "MintCap",
                 "BurnCap", "PauseCap"}
    invalid_caps = {}
    for m in re.finditer(
            r"struct\s+([A-Za-z_]\w*)\s*(?:<[^>{]*>)?\s*"
            r"(?:has\s+([^{;]+))?", stripped):
        name, abilities = m.group(1), m.group(2) or ""
        if name.endswith("Cap"):
            if re.search(r"\b(copy|drop)\b", abilities):
                cap_types.discard(name)
                invalid_caps[name] = (
                    f"{name} has copy/drop abilities: it can be "
                    "fabricated/copied by anyone, so taking it as a "
                    "parameter proves nothing")
            else:
                cap_types.add(name)
    shared_caps = set(re.findall(
        r"(?:public_)?share_object\s*\(\s*([A-Za-z_]\w*Cap)\b",
        stripped))
    fns = []
    rx = re.compile(
        r"(?P<vis>public(?:\s*\(\s*(?:entry|package|friend)\s*\))?"
        r"\s+)?(?P<entry>entry\s+)?fun\s+(?P<name>[A-Za-z_]\w*)\s*"
        r"(?:<[^>{;]*>)?\s*\(")
    for m in rx.finditer(stripped):
        pstart = m.end() - 1
        pend = _da._match(stripped, pstart, "(", ")")
        params = stripped[pstart + 1:pend]
        j, brace = pend + 1, None
        while j < len(stripped) and j < pend + 400:
            if stripped[j] == "{":
                brace = j
                break
            if stripped[j] == ";":
                break
            j += 1
        if brace is None:
            continue
        bend = _da._match(stripped, brace, "{", "}")
        vis = m.group("vis") or ""
        public = bool(m.group("entry")) or (
            bool(vis) and "package" not in vis and "friend" not in vis)
        fns.append(_da._GFn(
            name=m.group("name"), public=public, params=params,
            body=stripped[brace + 1:bend],
            line=lines.no(m.start()), end_line=lines.no(bend),
            header=" ".join(stripped[m.start():brace].split())[:200]))
    fns, _total, skipped = _da._cap_fns(fns)
    local_names = {f.name for f in fns}
    factory_ids = set()
    for f in fns:
        if not f.public:
            continue
        if any(t in cap_types
               for t in re.findall(r"\b([A-Z]\w*)\b", f.params)):
            continue
        if _da._move_guarded(f, local_names):
            continue
        for cap in list(cap_types):
            constructs = re.search(r"\b" + re.escape(cap) +
                                   r"\s*(\{|\()", f.body)
            hands_out = cap in f.header.split(")", 1)[-1] or \
                re.search(r"transfer::(public_)?transfer|"
                          r"public_transfer|transfer\s*\(", f.body)
            if constructs and hands_out:
                cap_types.discard(cap)
                invalid_caps[cap] = (
                    f"a public factory ({f.name}()) creates and hands "
                    f"out {cap} with no cap/sender check: anyone can "
                    "obtain the capability")
                factory_ids.add(id(f))
    for f in fns:
        if any(t in cap_types
               for t in re.findall(r"\b([A-Z]\w*)\b", f.params)):
            f.guarded = True
    _da._g_link(fns, _da._MOVE_GUARD,
                guard_fn=lambda f: _da._move_guarded(f, local_names))
    entries = []
    for f in fns:
        e = _Entry(f, dialect)
        e.factory = id(f) in factory_ids
        e.cap_types = [t for t in re.findall(r"\b([A-Z]\w*Cap)\b",
                                             f.params)]
        params = _param_names(f.params)
        for p in params:
            if re.search(r"(?:signer::address_of\s*\([^)]*\)|"
                         r"tx_context::sender\s*\([^)]*\))\s*==\s*" +
                         re.escape(p) + r"\b", f.body or ""):
                e.shadow = (f"signer/sender is compared to the "
                            f"caller-supplied parameter `{p}`, not "
                            "to a stored/constant admin")
        for cap in e.cap_types:
            if cap in invalid_caps:
                e.shadow = invalid_caps[cap]
            elif cap in shared_caps:
                e.shadow = (f"{cap} is shared (share_object): anyone "
                            "can pass a reference to it, so the cap "
                            "parameter gates nothing")
                if not _da._move_guarded(f, local_names):
                    e.guarded = False
        if e.guarded:
            e.shadow = None
            valid = [c for c in e.cap_types if c in cap_types
                     and c not in shared_caps]
            if valid:
                e.guard_evidence = (
                    f"capability parameter {valid[0]} (non-copyable, "
                    "no public factory): caller must own the cap")
            elif "signer::address_of" in e.body:
                e.guard_evidence = (
                    "Aptos signer compared to stored/constant admin "
                    "or capability resource at the signer address")
            elif "tx_context::sender" in e.body:
                e.guard_evidence = ("sender compared to stored/"
                                    "constant admin")
            else:
                e.guard_evidence = ("binding-aware guard present "
                                    "(capability / stored identity)")
        entries.append(e)
    return entries, skipped > 0


def _parse_ton(src, dialect):
    raw = src[:MAX_SOURCE]
    is_tact = dialect == "tact" or bool(re.search(
        r"contract\s+\w+\s*(with|{)|import\s+\"@stdlib", raw))
    stripped = _da.strip_comments_strings(raw)
    if not is_tact:
        stripped = re.sub(r";[^\n]*", "", stripped)
    lines = _da._Lines(stripped)
    fns = []
    if is_tact:
        for m in re.finditer(
                r"\b(receive|init)\s*\(\s*([^)]*)\)\s*"
                r"(?::\s*[^{]+)?\{", stripped):
            brace = m.end() - 1
            bend = _da._match(stripped, brace, "{", "}")
            kind = m.group(1)
            arg = raw[m.start(2):m.end(2)].strip()
            if kind == "init":
                name, public = "init", False
            else:
                name = "receive(" + (arg.split(":")[-1].strip()
                                     .strip('"') or "msg") + ")"
                public = True
            fns.append(_da._GFn(
                name=name, public=public, params=arg,
                body=stripped[brace + 1:bend],
                line=lines.no(m.start()), end_line=lines.no(bend),
                header=" ".join(stripped[m.start():brace].split())
                [:200]))
        for m in re.finditer(
                r"\bfun\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*"
                r"(?::\s*[^{]+)?\{", stripped):
            brace = m.end() - 1
            bend = _da._match(stripped, brace, "{", "}")
            fns.append(_da._GFn(
                name=m.group(1), public=False, params=m.group(2),
                body=stripped[brace + 1:bend],
                line=lines.no(m.start()), end_line=lines.no(bend),
                header=" ".join(stripped[m.start():brace].split())
                [:200]))
    else:
        m = re.search(r"\brecv_internal\s*\([^)]*\)\s*"
                      r"(?:impure\s*)?\{", stripped)
        if m:
            brace = m.end() - 1
            bend = _da._match(stripped, brace, "{", "}")
            body = stripped[brace + 1:bend]
            base = brace + 1
            branches = list(re.finditer(
                r"if\s*\(\s*op\s*==\s*(?:op::)?"
                r"([A-Za-z_]\w*|0x[0-9a-fA-F]+)", body))
            if not branches:
                fns.append(_da._GFn(
                    name="recv_internal", public=True, params="",
                    body=body, line=lines.no(m.start()),
                    end_line=lines.no(bend),
                    header="recv_internal(...)"))
            else:
                prelude = body[:branches[0].start()]
                prelude_guarded = _da._ton_body_guarded(prelude) or \
                    bool(re.search(
                        r"equal_slices\s*\(\s*sender_address\s*,"
                        r"\s*(admin_address|owner_address)\s*\)|"
                        r"sender_address\s*==\s*"
                        r"(admin_address|owner_address)", prelude)) \
                    and not re.search(
                        r"(admin_address|owner_address)\s*=\s*"
                        r"[^\n]*load", prelude)
                for idx, b in enumerate(branches):
                    seg_end = (branches[idx + 1].start()
                               if idx + 1 < len(branches)
                               else len(body))
                    seg = body[b.start():seg_end]
                    f = _da._GFn(
                        name="recv_internal:" + b.group(1),
                        public=True, params="", body=seg,
                        line=lines.no(base + b.start()),
                        end_line=lines.no(base + seg_end),
                        header=" ".join(seg[:120].split())[:200])
                    if prelude_guarded:
                        f.guarded = True
                    fns.append(f)
        for m in re.finditer(
                r"(?:^|\n)\s*(?:\(\)|int|slice|cell|builder|tuple)\s+"
                r"([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:impure\s*)?\{",
                stripped):
            if m.group(1) in ("recv_internal", "recv_external"):
                continue
            brace = m.end() - 1
            bend = _da._match(stripped, brace, "{", "}")
            fns.append(_da._GFn(
                name=m.group(1), public=False, params=m.group(2),
                body=stripped[brace + 1:bend],
                line=lines.no(m.start()), end_line=lines.no(bend),
                header=" ".join(stripped[m.start():brace].split())
                [:200]))
    fns, _total, skipped = _da._cap_fns(fns)
    local_names = {f.name for f in fns}
    _da._g_link(fns, _da._TON_GUARD,
                guard_fn=lambda f: _da._ton_guarded(f, local_names))
    entries = []
    for f in fns:
        e = _Entry(f, "tact" if is_tact else "func")
        e.private_init = (f.name == "init" and not f.public)
        body = f.body or ""
        loaded = set(re.findall(
            r"\b([A-Za-z_]\w*)\s*=(?!=)\s*[^;\n]*"
            r"(?:load_|in_msg_body|msg\.)", body))
        shadow = None
        if re.search(r"(?:ctx\.sender|sender\s*\(\s*\))\s*==\s*"
                     r"\w+\.(owner|admin|authority)\b", body) and \
                not re.search(r"(?:ctx\.sender|sender\s*\(\s*\))\s*"
                              r"==\s*self\.", body):
            shadow = ("sender is compared to a message field "
                      "(msg.owner/admin), which the attacker chooses, "
                      "not to the stored owner")
        for var in loaded:
            if re.search(r"(?:sender_address|ctx\.sender)\s*==\s*" +
                         re.escape(var) + r"\b|equal_slices\s*\([^)]*"
                         r"sender_address\s*,\s*" + re.escape(var) +
                         r"\b", body):
                shadow = (f"sender is compared to `{var}`, loaded "
                          "from the message body: the attacker "
                          "supplies both sides")
        real = bool(re.search(
            r"(?:ctx\.sender|sender\s*\(\s*\))\s*==\s*self\."
            r"(owner|admin|authority)|self\.(owner|admin|authority)"
            r"\s*==\s*(?:ctx\.sender|sender\s*\(\s*\))|"
            r"equal_slices\s*\(\s*sender_address\s*,\s*"
            r"(admin_address|owner_address)\s*\)", body)) and \
            not ({"admin_address", "owner_address"} & loaded)
        if shadow and not real:
            e.guarded = False
            e.shadow = shadow
        if e.guarded:
            e.shadow = None
            e.guard_evidence = (
                "Tact ctx.sender/sender() compared to the stored "
                "owner" if is_tact else
                "FunC sender_address (message header) compared to "
                "the stored admin")
        entries.append(e)
    return entries, skipped > 0


# ------------------------------------------------------- action model
def _sens_writes_g(e):
    body = e.body
    out = list(_da._sens_writes(body))
    for m in re.finditer(
            r"self\.([A-Za-z_]\w*)\s*(?:\+=|-=|=(?![=>]))", body):
        if _da._SENS_FIELD.search(m.group(1)) or re.search(
                r"total|supply|minted|balance", m.group(1), re.I):
            out.append(m.group(1))
    return out


def _mint_action(e):
    if "mint" in e.name.lower() and (_outflow_action(e)
                                     or _sens_writes_g(e)
                                     or re.search(
                                         r"\b(TOTAL|SUPPLY|BALANCES?)"
                                         r"\.save|storage[^\n;]*"
                                         r"\.set[^\n;]*"
                                         r"(Supply|supply|TOTAL)",
                                         e.body)):
        return True
    return bool(re.search(
        r"mint_to|coin::mint|::mint\s*\(|\.mint\s*\(|\bmint\s*\(|"
        r"create_coin|total_?supply\s*\+=|supply\s*\+=|"
        r"self\.totalSupply\s*\+=|minted\s*\+=", e.body, re.I))


def _outflow_action(e):
    return bool(re.search(
        r"token::transfer|transfer_checked|coin::extract|"
        r"coin::split|coin::take|coin::from_balance|"
        r"balance::(split|take)|public_transfer|"
        r"transfer::(public_)?transfer|Promise::new|BankMsg::Send|"
        r"send_raw_message|nativeSendMessage|\bsend\s*\(|"
        r"lamports\(\)\.borrow_mut|try_borrow_mut_lamports|"
        r"invoke_signed|cosmos_msg|bank_msg", e.body))


def _auth_action(e):
    return bool(_sens_writes_g(e)) or bool(re.search(
        r"set_code\s*\(|nativeSetCode|update_current_contract_wasm|"
        r"set_upgrade_authority|upgrade_authority\s*=", e.body))


def _init_action(e):
    return e.factory or bool(re.search(
        r"\.(authority|admin|owner)\s*=|self\.(owner|admin)\s*=|"
        r"storage[^\n;]*\.set[^\n;]*(ADMIN|Admin|admin|CONFIG|"
        r"Config)|CONFIG\.save|state\.authority|"
        r"\w*Cap\s*(\{|\(|::new)|transfer::(public_)?transfer"
        r"[^;]*Cap", e.body)) or bool(_sens_writes_g(e))


def _own_balance(e):
    """Amount sourced from the caller's own balance / own coin /
    own account (require_auth on the debited account). Pooled
    vault/pool/treasury sources are not own-balance."""
    body = e.body
    pooled = bool(re.search(
        r"(?:coin::extract|balance::(split|take)|coin::split)\s*"
        r"\(\s*&?\s*(?:mut\s+)?\w*(pool|vault|treasury|reserve)|"
        r"(pool|vault|treasury|reserve)\.(balance|amount)|"
        r"account_balance|contract_balance", body, re.I))
    if pooled:
        return False
    # Move: splitting a Coin/Balance the caller passed in
    ptypes = {}
    for seg in _da._split_top(e.f.params or ""):
        m = re.match(r"\s*([A-Za-z_]\w*)\s*:\s*(.+)$", seg, re.S)
        if m:
            ptypes[m.group(1)] = m.group(2)
    sources = re.findall(
        r"(?:coin::split|coin::extract|balance::split|"
        r"balance::take)\s*\(\s*&?\s*(?:mut\s+)?([A-Za-z_]\w*)",
        body)
    if sources and all(re.search(r"Coin|Balance",
                                 ptypes.get(s, ""))
                       for s in sources):
        return True
    # balance keyed by the authenticated caller
    if re.search(
            r"(balances?|bal|shares|deposits)\s*(\.get\s*\(|\[|"
            r"\.load[^\n;]*,|\.may_load[^\n;]*,)[^\n;]*"
            r"(predecessor|info\.sender|ctx\.sender|sender\s*\(\)|"
            r"signer)", body, re.I):
        return True
    if re.search(r"self\.balances?\s*\.\s*get\s*\(\s*"
                 r"(ctx\.sender|sender\s*\(\))", body):
        return True
    # Aptos: resource borrowed at the signer's own address
    _alias = set(re.findall(
        r"let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
        r"signer::address_of\s*\(", body))
    for _gm in re.finditer(
            r"borrow_global(?:_mut)?\s*<[^>]+>\s*\(\s*([^)]+)\)",
            body):
        _addr = _gm.group(1).strip()
        if "signer::address_of" in _addr or _addr in _alias:
            return True
        if _addr.startswith("@"):
            return False
    # Sui owned object by value
    _pt = {}
    for seg in _da._split_top(e.f.params or ""):
        mm = re.match(r"\s*([A-Za-z_]\w*)\s*:\s*(.+)$", seg, re.S)
        if mm:
            _pt[mm.group(1)] = mm.group(2)
    if any(re.search(r"^[A-Z]\w*(<[^>]+>)?$", t.strip())
           and not re.search(r"TxContext|Coin|Balance", t)
           for t in _pt.values()) and re.search(
            r"coin::from_balance|object::delete", body):
        return True
    # rate-limited fixed faucet
    if re.search(r"(last_claim|cooldown)", body, re.I) and \
            re.search(r"unix_timestamp|timestamp", body, re.I):
        return True
    # Soroban/Aptos: debited account itself authorizes
    for p in _param_names(e.f.params):
        if re.search(r"\b" + re.escape(p) + r"\.require_auth\s*\(",
                     body) and re.search(
                r"balance|burn|transfer|withdraw", body, re.I) and \
                re.search(r"\b(from|owner|sender|account)\b", p):
            return True
    return False


def _pause_checked(e):
    return bool(re.search(
        r"check_not_paused|assert_not_paused|ensure_not_paused|"
        r"require!?\s*\([^\n;]*!\s*[\w\.]*paused|"
        r"assert!\s*\([^\n;]*!\s*[\w\.]*paused|"
        r"if\s*\(?\s*[\w\.]*paused\s*\)?\s*\{?\s*"
        r"(throw|return|panic|Err)|"
        r"throw_unless\s*\([^\n;]*paused|"
        r"nativeThrowUnless\s*\([^\n;]*paused|"
        r"paused\s*==\s*false|!\s*self\.paused|"
        r"require\s*\([^\n;]*!\s*self\.paused", e.body, re.I))


_ALREADY_INIT = re.compile(
    r"already|is_initialized|initialized\s*==\s*true|"
    r"require!?\s*\(\s*!\s*[\w\.]*initialized|"
    r"assert!\s*\([^\n;]*!\s*[\w\.]*initialized|"
    r"storage[^\n;]*\.has\s*\(|contains_key|state_exists|"
    r"CONFIG[^\n;]*exists|exists\s*\([^\n;]*(admin|ADMIN)|"
    r"\.get\s*\([^\n;]*(ADMIN|Admin)[^\n;]*\)[^\n;]*is_some|"
    r"try_load|load\s*\([^\n;]*\)\s*\.is_ok|"
    r"if\s*\(?\s*self\.initialized", re.I)


def _gate_generic(e, family, lang):
    """(defense_present|None, evidence) for one entry point."""
    name = e.name.lower()
    if family in _UNMODELLED:
        return None, (f"{family} defense is not modelled for "
                      f"{lang}; nothing claimed")
    if family == "initialize":
        if e.private_init or (lang == "move" and name in
                              ("init", "init_module")
                              and not e.f.public):
            return True, ("private init: runs once at publish/"
                          "deploy, not externally callable")
        if e.dialect == "cosmwasm" and name == "instantiate":
            return True, ("CosmWasm instantiate is called once by "
                          "the chain at deployment")
        if "#[init]" in (e.f.attrs or "") or \
                "#[private]" in (e.f.attrs or ""):
            return True, ("NEAR #[init]/#[private]: re-initialization "
                          "is rejected by the SDK")
        st = getattr(e.f, "_accounts", None)
        if st and st.get("init") and not st.get("init_if_needed"):
            return True, ("Anchor `init` constraint: account is "
                          "created once, re-run fails")
        if _ALREADY_INIT.search(e.body):
            return True, ("already-initialized check present "
                          "(flag/storage existence)")
        if e.guarded:
            return True, e.guard_evidence
        if lang == "move" and e.f.public and name in (
                "init", "init_module", "setup", "initialize",
                "bootstrap"):
            return False, ("public/entry init: Move init must be "
                           "private and run once at publish; a "
                           "public init can be re-called to "
                           "re-create capabilities/state")
        if _init_action(e):
            return False, (e.shadow or
                           "public initializer writes authority/"
                           "state with no init constraint, no "
                           "already-initialized check and no guard: "
                           "anyone can re-run it and take over")
        return None, "initializer action could not be located"
    if family == "pause":
        if _pause_checked(e):
            return True, "pause check present on this fund path"
        return False, ("no pause check on this fund path while "
                       "another path checks the paused flag")
    if family == "withdraw":
        if _own_balance(e):
            return True, ("own-balance withdraw: amount sourced "
                          "from the caller's own balance/coin "
                          "(accounting defense)")
        if e.guarded:
            return True, e.guard_evidence
        if _outflow_action(e) or re.search(
                r"withdraw|sweep|drain|rescue", name):
            return False, (e.shadow or
                           "funds move out with no guard bound to "
                           "a stored identity/capability")
        return None, "withdraw outflow could not be located"
    if family == "burn":
        if _own_balance(e):
            return True, ("own-balance burn: debited account "
                          "authorizes / own coin")
        if e.guarded:
            return True, e.guard_evidence
        if re.search(r"burn", name) or "burn" in e.body.lower():
            return False, (e.shadow or
                           "burn with no capability/signer guard")
        return None, "burn action could not be located"
    if family == "mint":
        if e.guarded:
            return True, e.guard_evidence
        if _mint_action(e):
            return False, (e.shadow or
                           "mint reachable with no guard bound to "
                           "a stored identity/capability")
        return None, "mint action could not be located in the body"
    if family == "upgrade":
        if e.dialect == "cosmwasm" and name == "migrate":
            return True, ("CosmWasm migrate is restricted by the "
                          "chain to the contract admin")
        if e.guarded:
            return True, e.guard_evidence
        if _auth_action(e) or re.search(r"upgrade|migrate|set_code",
                                        name):
            return False, (e.shadow or
                           "upgrade/code replacement with no guard "
                           "bound to a stored identity")
        return None, "upgrade action could not be located"
    if family == "fee-bound":
        if e.guarded:
            return True, e.guard_evidence
        if re.search(r"(fee|tax)[^\n;]*(<=|<)\s*[\d_]+|MAX_FEE|"
                     r"max_fee|require!?\s*\([^\n;]*fee[^\n;]*<=",
                     e.body, re.I):
            return True, "fee setter enforces an upper bound"
        if _auth_action(e):
            return False, (e.shadow or
                           "fee setter unguarded with no upper bound")
        return None, "fee write could not be located"
    # auth / credit / sensitive-write / paired
    if e.guarded:
        return True, e.guard_evidence
    if _auth_action(e) or _mint_action(e) or _outflow_action(e) or \
            re.search(r"pause|unpause|set_|update_|change_|"
                      r"configure", name):
        return False, (e.shadow or
                       "privileged action with no guard bound to a "
                       "stored identity/capability")
    return None, "privileged action could not be located"


def _probe_family(e, lang):
    """Sensitive entry point -> scenario family, or None."""
    raw = e.name
    inner = raw
    m = re.match(r"receive\((\w+)\)", raw)
    if m:
        inner = m.group(1)
    if ":" in raw:  # FunC recv_internal:op
        inner = raw.split(":", 1)[1]
    name = re.sub(r"^(execute_|handle_)", "", inner.lower())
    if e.factory:
        return "initialize"
    if e.private_init:
        return "initialize"
    if re.match(r"(initialize|init|init_module|instantiate|setup|"
                r"bootstrap|__constructor|new)$", name) or \
            re.match(r"initialize_|init_", name):
        # NEAR `new` only when it is the #[init] constructor
        if name == "new" and "#[init]" not in (e.f.attrs or ""):
            return None
        return "initialize"
    if re.search(r"set_code|upgrade|migrate|update_wasm|"
                 r"set_upgrade", name) or \
            re.search(r"set_code\s*\(|nativeSetCode|"
                      r"update_current_contract_wasm", e.body):
        return "upgrade"
    if "mint" in name or name in ("create_coin", "issue"):
        return "mint"
    if re.match(r"(withdraw|sweep|drain|rescue|claim_fees|claim|"
                r"take_all|take)", name) \
            or "withdraw" in name:
        return "withdraw"
    if "burn" in name:
        return "burn"
    st = getattr(e.f, "_accounts", None)
    if st and st.get("close_targets"):
        return "withdraw"
    if re.match(r"(pause|unpause|set_paused|freeze|unfreeze)", name):
        return "auth"
    if re.search(r"(admin|owner|authority|fee|paused|config)",
                 name) and re.match(
                     r"(set_|update_|change_|configure)", name):
        return "auth"
    if _mint_action(e) and e.f.public and lang == "ton":
        return "mint"
    if e.f.public and _auth_action(e):
        return "auth"
    return None


def _locate_generic(entries, finding):
    """Entry a finding points at, or (None, ambiguous)."""
    evidence = finding.get("evidence") or ""
    title = finding.get("title") or ""
    text = title + " " + evidence
    names = []
    for pat in (r"\b(?:fn|fun)\s+([A-Za-z_]\w*)\s*\(",
                r"\bhandler\s+(?:receive\()?([A-Za-z_]\w*)",
                r"\breceive\((\w+)\)",
                r"\b([A-Za-z_]\w*)\s*\(\)"):
        names += re.findall(pat, text)
    line = finding.get("line")
    cands = []
    for nm in names:
        cands = [e for e in entries
                 if e.name == nm or e.name == f"receive({nm})"
                 or e.name.endswith(":" + nm)]
        if cands:
            break
    if not cands and line:
        cands = [e for e in entries
                 if e.f.line and e.f.line <= line
                 <= (e.f.end_line or e.f.line)]
        if len(cands) > 1:
            named = [e for e in cands
                     if re.search(r"\b" + re.escape(
                         e.name.split("(")[-1].strip(")")) + r"\b",
                         text)]
            if len(named) == 1:
                cands = named
    if len(cands) == 1:
        return cands[0], False
    if len(cands) > 1:
        if line:
            in_line = [e for e in cands
                       if e.f.line and e.f.line <= line
                       <= (e.f.end_line or e.f.line)]
            if len(in_line) == 1:
                return in_line[0], False
        return None, True
    return None, False


def _probe_generic(source, findings, lang, dialect_hint=None):
    src = source or ""
    if lang == "rust":
        dialect = _rust_dialect(src)
        entries, partial = _parse_rust(src, dialect)
    elif lang == "move":
        dialect = "aptos" if (dialect_hint == "aptos" or re.search(
            r"signer::|borrow_global|move_to|aptos_framework|@0x",
            src)) else "sui"
        entries, partial = _parse_move(src, dialect)
    else:
        dialect = "tact" if re.search(
            r"contract\s+\w+\s*(with|{)|import\s+\"@stdlib|"
            r"ctx\.sender", src) else "func"
        entries, partial = _parse_ton(src, dialect)
    results, seen = [], set()
    decisive = set()  # (name, line) already verdict-ed via a finding

    def emit(finding, family, e, defense, evidence):
        verdict, steps = _simulate(
            family, e.name if e else "the flagged function",
            defense, evidence)
        r = _result(finding, family, e.name if e else None,
                    verdict, steps, evidence)
        r["language"] = lang
        r["dialect"] = e.dialect if e else dialect
        results.append(r)
        if e is not None and verdict != "inconclusive":
            decisive.add((e.name, e.f.line))

    # 1) one simulated attack per relevant finding
    for fd in findings:
        if len(results) >= MAX_PROBES:
            break
        fam = _family(fd.get("id"))
        if not fam:
            continue
        if "wrapping" in (fd.get("id") or "") or \
                "unchecked-arithmetic" in (fd.get("id") or ""):
            emit(fd, fam, None, None,
                 "arithmetic wrap is not an authority gate; the "
                 "cockroach does not simulate it for "
                 f"{lang}")
            continue
        e, ambiguous = _locate_generic(entries, fd)
        if e is None:
            emit(fd, fam, None, None,
                 ("target function is ambiguous in the source "
                  "(same name, no line to disambiguate); nothing "
                  "claimed" if ambiguous else
                  "target function could not be located in the "
                  "source; nothing claimed"))
            continue
        if not e.f.public and not e.private_init and \
                fam != "initialize":
            emit(fd, fam, e, None,
                 f"{e.name}() is not an externally callable entry "
                 "point in the source; nothing claimed")
            continue
        key = (fam, e.name, e.f.line)
        if key in seen:
            continue
        if fam == "auth" and (e.name, e.f.line) in decisive:
            continue  # generic twin of a specific verdict already given
        seen.add(key)
        defense, evidence = _gate_generic(e, fam, lang)
        emit(fd, fam, e, defense, evidence)

    # 2) defense probes on sensitive entry points (safe -> blocked)
    for e in entries:
        if len(results) >= MAX_PROBES:
            break
        if not e.f.public and not e.private_init and \
                not (lang == "move" and e.name in
                     ("init", "init_module")):
            continue
        fam = _probe_family(e, lang)
        if not fam or (e.name, e.f.line) in decisive:
            continue
        key = (fam, e.name, e.f.line)
        if key in seen:
            continue
        seen.add(key)
        defense, evidence = _gate_generic(e, fam, lang)
        emit(None, fam, e, defense, evidence)

    # 3) pause bypass: a fund path that skips the paused check
    # another fund path enforces (admin-guarded mint exempt: the
    # attacker cannot reach it while paused either way).
    if re.search(r"\bpaused\b", src) and len(results) < MAX_PROBES:
        fund = [e for e in entries if e.f.public and
                (_probe_family(e, lang) in
                 ("mint", "withdraw", "burn") or
                 (re.match(r"(transfer|claim|redeem)",
                           e.name.lower())
                  and _outflow_action(e)))]
        if any(_pause_checked(e) for e in fund):
            for e in fund:
                if len(results) >= MAX_PROBES:
                    break
                key = ("pause", e.name, e.f.line)
                if key in seen:
                    continue
                if not _pause_checked(e) and e.guarded and \
                        _probe_family(e, lang) == "mint":
                    continue
                seen.add(key)
                defense, evidence = _gate_generic(e, "pause", lang)
                emit(None, "pause", e, defense, evidence)
    return _pack(results, partial=partial)
