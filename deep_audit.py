#!/usr/bin/env python3
"""Deep Audit stages 1-2 — structural source analysis (stdlib only).

This is a lightweight structural parser, NOT a compiler AST and NOT an
audit. It extracts contracts, state variables, modifiers and functions,
then reasons per-function and across functions: who can call what, which
state each function writes, where external calls happen relative to state
writes, and whether guards are consistent across paired setters.

Stage 1: Solidity. Stage 2 adds Rust (Anchor/native + NEAR/Soroban/
CosmWasm idioms), Move (Sui/Aptos), TON (Tact/FunC), a multi-level
Solidity internal call graph, an access matrix and a fund-flow summary.

Known limits (reported to users, see docs): inheritance from files that
are not in the scanned source is recognised only by common guard names
(onlyOwner, onlyRole, _checkOwner, ...); inline assembly is not analysed
beyond presence; macro-generated code (Anchor/Move/Tact) is read as
written, not expanded; complex local-variable shadowing and conditional
helper calls can hide or invent paths. This is NOT an audit.
"""
import bisect
import re
import threading
import time

# CPU bounds: analysis is capped and cooperative. Past the cap (or a
# caller-supplied deadline) the result is labelled partial instead of
# silently claiming full coverage.
MAX_FUNCTIONS_ANALYZED = 10000
_DEFAULT_BUDGET_SECONDS = 30.0
_deadline_local = threading.local()


class _DeadlineExceeded(Exception):
    pass


def _set_deadline(deadline):
    """deadline: monotonic timestamp, or None for the default budget.
    Returns the previous value (restore with _restore_deadline)."""
    prev = getattr(_deadline_local, "at", None)
    _deadline_local.at = (deadline if deadline is not None
                          else time.monotonic() + _DEFAULT_BUDGET_SECONDS)
    return prev


def _restore_deadline(prev):
    _deadline_local.at = prev


def _check_deadline():
    at = getattr(_deadline_local, "at", None)
    if at is not None and time.monotonic() > at:
        raise _DeadlineExceeded()


def _partial_finding(reason):
    return _finding(
        "coverage-unverified",
        f"Deep audit partial: {reason}",
        "info", "high", reason,
        "Coverage check: deep structural analysis stopped before every "
        "function was analysed, so absence of a finding here is not "
        "proof the skipped code is safe.",
        "// Split the source or scan the relevant contract/module "
        "separately for full deep-audit coverage.")

# ---------------------------------------------------------------- helpers

def _finding(fid, title, severity, confidence, evidence, why, fix,
             line=None, end_line=None):
    return {"id": fid, "title": str(title)[:200], "severity": severity,
            "confidence": confidence, "line": line,
            "evidence": (evidence or "").strip()[:300],
            "why": why, "fix": fix, "_end": end_line or line}


def strip_comments_strings(src):
    """Blank comments and string contents, preserving length/newlines."""
    out, i, n = [], 0, len(src)
    state = None
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if state is None:
            if c == "/" and nxt == "/":
                state = "line"; out.append("  "); i += 2; continue
            if c == "/" and nxt == "*":
                state = "block"; out.append("  "); i += 2; continue
            if c == '"' or (c == "'" and re.match(
                    r"'(\\.|[^'\\])'", src[i:i + 4])):
                state = c
            out.append(c); i += 1
        elif state in "\"'":
            if c == "\\" and nxt:
                out.append("  "); i += 2; continue
            if c == state or c == "\n":
                state = None; out.append(c)
            else:
                out.append(" ")
            i += 1
        elif state == "line":
            if c == "\n":
                state = None; out.append(c)
            else:
                out.append(" ")
            i += 1
        else:
            if c == "*" and nxt == "/":
                state = None; out.append("  "); i += 2; continue
            out.append("\n" if c == "\n" else " "); i += 1
    return "".join(out)


_MATCH_CACHE = {}


def _match(src, pos, open_ch, close_ch):
    """Index of the bracket matching src[pos].

    Small strings scan directly. Large sources get a one-pass pair
    map per bracket type, cached on the (immutable) source object:
    repeatedly rescanning to EOF for every nested/unclosed bracket
    was quadratic on crafted sources (audit-4 CPU finding)."""
    if pos < 0 or pos >= len(src):
        return len(src) - 1
    if len(src) < 4096 or src[pos] != open_ch:
        depth = 0
        for i in range(pos, len(src)):
            if src[i] == open_ch:
                depth += 1
            elif src[i] == close_ch:
                depth -= 1
                if depth == 0:
                    return i
        return len(src) - 1
    key = (id(src), open_ch, close_ch)
    ent = _MATCH_CACHE.get(key)
    if ent is None or ent[0] is not src:
        pairs, stack = {}, []
        for i, ch in enumerate(src):
            if ch == open_ch:
                stack.append(i)
            elif ch == close_ch and stack:
                pairs[stack.pop()] = i
        if len(_MATCH_CACHE) >= 4:
            _MATCH_CACHE.clear()
        _MATCH_CACHE[key] = (src, pairs)
        ent = _MATCH_CACHE[key]
    return ent[1].get(pos, len(src) - 1)


class _Lines:
    def __init__(self, src):
        self.offs = [0] + [m.end() for m in re.finditer("\n", src)]
        self.lines = src.splitlines()

    def no(self, pos):
        return bisect.bisect_right(self.offs, pos)

    def text(self, pos):
        n = self.no(pos)
        return self.lines[n - 1].strip() if 0 < n <= len(self.lines) else ""


# ------------------------------------------------------------------ model

def _conditional_spans(body):
    """Spans of `body` that only execute conditionally: bodies of
    if/else/for/while/catch blocks and single-statement branches.
    A guard inside one of these does not close the paths around it
    (audit-4: `if (f > 100) { _checkOwner(); } fee = f;`)."""
    spans = []
    stack = []          # (brace_pos, conditional)
    boundary = 0        # start of current header/statement
    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        if ch == "{":
            header = body[boundary:i]
            cond = bool(re.search(
                r"\b(if|else|for|while|catch|do)\b", header))
            stack.append((i, cond))
            boundary = i + 1
        elif ch == "}":
            if stack:
                start, cond = stack.pop()
                if cond:
                    spans.append((start + 1, i))
            boundary = i + 1
        elif ch == ";":
            boundary = i + 1
        i += 1
    # single-statement branches: if (...) stmt; / else stmt; /
    # for (...) stmt;  (block branches already covered above)
    for m in re.finditer(r"\b(if|for|while)\s*\(", body):
        pend = _match(body, m.end() - 1, "(", ")")
        j = pend + 1
        while j < n and body[j] in " \t\r\n":
            j += 1
        if j < n and body[j] != "{":
            end = body.find(";", j)
            if end != -1:
                spans.append((j, end + 1))
    for m in re.finditer(r"\belse\b(?!\s*if\b)", body):
        j = m.end()
        while j < n and body[j] in " \t\r\n":
            j += 1
        if j < n and body[j] != "{":
            end = body.find(";", j)
            if end != -1:
                spans.append((j, end + 1))
    return spans


_SPAN_CACHE = {}


def _in_spans(spans, pos):
    if not spans:
        return False
    if len(spans) < 32:
        return any(a <= pos < b for a, b in spans)
    ent = _SPAN_CACHE.get(id(spans))
    if ent is None or ent[0] is not spans:
        ordered = sorted(spans)
        starts = [a for a, _b in ordered]
        prefix_max, cur = [], -1
        for _a, b in ordered:
            cur = max(cur, b)
            prefix_max.append(cur)
        if len(_SPAN_CACHE) >= 8:
            _SPAN_CACHE.clear()
        ent = (spans, starts, prefix_max)
        _SPAN_CACHE[id(spans)] = ent
    idx = bisect.bisect_right(ent[1], pos) - 1
    return idx >= 0 and ent[2][idx] > pos


def _stmt_bounds(body, pos):
    start = max(body.rfind(";", 0, pos), body.rfind("{", 0, pos),
                body.rfind("}", 0, pos)) + 1
    ends = [e for e in (body.find(";", pos), body.find("{", pos))
            if e != -1]
    return start, (min(ends) if ends else len(body))


def _occurrence_conditional(body, pos, spans=None):
    """True when the check/call at pos may not execute, or executes
    only under a caller-chosen condition (ternary / && / || prefix,
    conditional block or single-statement branch)."""
    if spans is None:
        spans = _conditional_spans(body)
    if _in_spans(spans, pos):
        return True
    start, _end = _stmt_bounds(body, pos)
    prefix = body[start:pos]
    # `cond && _check()` / `cond ? _check() : ...` — but a branch
    # condition itself (`if (a && msg.sender == owner)`) is stricter,
    # not weaker, for the code inside the branch.
    if re.match(r"\s*(if|while|for)\s*\(", prefix):
        return False
    return bool(re.search(r"&&|\|\||\?", prefix))


def _or_weakened(body, pos, privileged_rx):
    """require(msg.sender == owner || open) — the || side that is not
    itself a privileged-identity check lets anyone through."""
    start, end = _stmt_bounds(body, pos)
    stmt = body[start:end]
    if "||" not in stmt and "?" not in stmt:
        return False
    if re.match(r"\s*(if|while)\s*\(", stmt) and "?" not in stmt:
        # branch entry: weakened only if an || side is not privileged
        cond = stmt[stmt.find("(") + 1:]
        return any(not privileged_rx.search(side)
                   for side in cond.split("||"))
    if "?" in stmt.split("require")[0] or re.search(
            r"require\s*\([^;]*\?", stmt):
        return True
    if "||" in stmt:
        return any(not privileged_rx.search(side)
                   for side in stmt.split("||"))
    return False


_PRIVILEGED_NAME = re.compile(
    r"^(owner|admin|_owner|_admin|governor|guardian|operator|"
    r"controller|authority|manager|pauser|minter|blacklister|"
    r"masterMinter|coordinator|vrfCoordinator|treasury|multisig|"
    r"timelock|proxyAdmin|implementation)$", re.I)


def _local_aliases(body, params, state_vars):
    """(sender_aliases, privileged_aliases) from simple assignments:
    `address who = msg.sender;` makes who a sender alias (comparing
    msg.sender to it is a tautology); `address a = owner;` makes a a
    privileged alias. Caller-supplied parameters are neither."""
    sender_alias, priv_alias, param_alias = set(), set(), set()
    for m in re.finditer(
            r"(?:address|var|let|auto)?\s*\b([A-Za-z_]\w*)\s*=\s*"
            r"([^;]+);", body):
        var, expr = m.group(1), m.group(2).strip()
        if var in (params or ()):
            continue
        if state_vars and var in state_vars:
            continue  # state assignment, not a local alias
            # (governanceAddress = g must not poison the guard)
        if expr in (params or ()):
            param_alias.add(var)
            continue
        if re.fullmatch(r"msg\.sender|_msgSender\s*\(\s*\)", expr) \
                or expr in sender_alias:
            sender_alias.add(var)
        elif re.fullmatch(r"[A-Za-z_]\w*(\s*\(\s*\))?", expr):
            base = expr.replace(" ", "").rstrip("()")
            if base in priv_alias or _PRIVILEGED_NAME.match(base) \
                    or (state_vars and base in state_vars):
                priv_alias.add(var)
    return sender_alias, priv_alias, param_alias


def _sender_check(body, params=(), state_vars=None,
                  unconditional_only=False):
    """True only for a check that binds msg.sender to a privileged
    identity. Tautologies (msg.sender != address(0)), self-call checks
    (msg.sender == address(this)), tx.origin, and comparisons against
    a caller-supplied parameter or a msg.sender alias are NOT auth
    guards: they are classic bypass shapes. A bare comparison that
    is never enforced (bool isOwner = msg.sender == owner; then the
    write proceeds) is NOT a guard either: the comparison must sit
    in a require/assert/if condition, be returned by a predicate,
    or be assigned to a bool that is later enforced. With
    unconditional_only, a check that only runs conditionally
    (inside if/for/ternary, or weakened by ||) does not count."""
    body = body or ""
    params = set(params or ())
    sender_alias, priv_alias, param_alias = _local_aliases(
        body, params, state_vars)
    spans = _conditional_spans(body) if unconditional_only else []
    priv_rx = re.compile(
        r"msg\.sender\s*==|==\s*msg\.sender|_checkOwner|_checkRole|"
        r"hasRole|roles?\s*\[|isAdmin|isOwner")

    def ok(pos):
        if not unconditional_only:
            return True
        return not _occurrence_conditional(body, pos, spans) \
            and not _or_weakened(body, pos, priv_rx)

    def bound(other):
        other = (other or "").replace(" ", "")
        if other in ("address(0)", "tx.origin",
                      "msg.sender", "_msgSender()"):
            return False
        if other == "address(this)":
            return True  # governance self-call only
        base = other[:-2] if other.endswith("()") else other
        if base in params or base in sender_alias \
                or base in param_alias:
            return False
        if base in priv_alias or _PRIVILEGED_NAME.match(base) \
                or re.search(r"owner|admin|pauser|minter|guardian|"
                             r"operator|controller|authority|"
                             r"coordinator|treasury|multisig|timelock|"
                             r"rescuer|blacklister|governor|governance|manager|"
                             r"keeper|recipient|beneficiary|vault|"
                             r"gateway|bridge|validator|sequencer|"
                             r"factory|router", base, re.I):
            return True
        if state_vars is not None:
            # known state: only a state variable / getter call binds
            return base in state_vars or other.endswith("()")
        return True

    def enforced(pos, end):
        """The comparison at pos must actually gate execution: inside
        a require/assert/if condition or a return, or assigned to a
        bool that a later require/if enforces. A bare
        `bool isOwner = msg.sender == owner;` followed by the write
        enforces nothing (fake guard, gap audit 2026-12-31)."""
        start = max(body.rfind(";", 0, pos), body.rfind("{", 0, pos),
                    body.rfind("}", 0, pos)) + 1
        seg = body[start:pos]
        if re.search(r"\b(require|assert|if)\s*\(|\breturn\b", seg):
            return True
        m = re.search(r"\b(?:bool\s+)?([A-Za-z_]\w*)\s*=\s*!?\s*\(?\s*$",
                      seg)
        if m:
            var = re.escape(m.group(1))
            rest = body[end:]
            em = re.search(r"\brequire\s*\(\s*!?\s*" + var + r"\b|"
                           r"\bassert\s*\(\s*!?\s*" + var + r"\b|"
                           r"\bif\s*\(\s*!\s*" + var +
                           r"\s*\)\s*(?:\{\s*)?(revert|throw|return\b)|"
                           r"\bif\s*\(\s*" + var + r"\s*\)\s*\{|"
                           r"\breturn\s+!?\s*" + var + r"\b", rest)
            if em:
                # Enforcement after an external call is too late:
                # a callback can observe/exploit the intermediate
                # state before the check runs.
                between = rest[:em.start()]
                if re.search(r"\.(call|delegatecall|staticcall|"
                             r"transfer|send)\s*(\{|\(|;)|"
                             r"\b\w+\.\w+\s*\([^;]*\)\s*;", between) \
                        and not re.search(r"\bif\s*\(\s*" + var +
                                          r"\s*\)\s*\{", em.group(0)):
                    return False
                return True
        return False

    for m in re.finditer(
            r"_checkOwner|_checkRole|checkOwner|"
            r"require\s*\(\s*!?\s*\w+\s*(?:\[[^\]]+\]\s*)+"
            r"\[\s*msg\.sender\s*\]|"
            r"require\s*\(\s*!?\s*\w+\s*\[\s*msg\.sender\s*\]|"
            r"if\s*\(\s*!\s*\w+\s*(?:\[[^\]]+\]\s*)*"
            r"\[\s*msg\.sender\s*\]\s*\)\s*(?:\{\s*)?(revert|throw)",
            body):
        if ok(m.start()):
            return True
    # Predicate calls (hasRole/isOwner/...) only guard when enforced;
    # `bool ok = isOwner(msg.sender);` then writing is a fake guard.
    for m in re.finditer(
            r"hasRole\s*\([^)]*msg\.sender|"
            r"\b(isAdmin|isOwner|isOperator|isMinter|isPauser|"
            r"isGuardian)\s*\(\s*(?:msg\.sender\s*)?\)", body):
        if enforced(m.start(), m.end()) and ok(m.start()):
            return True
    for m in re.finditer(
            r"(?:msg\.sender|_msgSender\s*\(\s*\))\s*==\s*"
            r"(address\s*\([^)]*\)|[A-Za-z_]\w*(?:\s*\(\s*\))?)|"
            r"([A-Za-z_]\w*(?:\s*\(\s*\))?)\s*==\s*"
            r"(?:msg\.sender|_msgSender\s*\(\s*\))", body):
        if bound(m.group(1) or m.group(2)) \
                and enforced(m.start(), m.end()) and ok(m.start()):
            return True
    # if (msg.sender != admin) revert(); — inequality guard with
    # revert, either operand order (owner != msg.sender included).
    for m in re.finditer(
            r"if\s*\(\s*(?:msg\.sender|_msgSender\s*\(\s*\))\s*!="
            r"\s*([A-Za-z_]\w*(?:\s*\(\s*\))?|address\s*\([^)]*\))"
            r"\s*\)\s*(?:\{\s*)?(revert|throw|return\b)|"
            r"if\s*\(\s*([A-Za-z_]\w*(?:\s*\(\s*\))?|address\s*\([^)]*\))"
            r"\s*!=\s*(?:msg\.sender|_msgSender\s*\(\s*\))"
            r"\s*\)\s*(?:\{\s*)?(revert|throw|return\b)", body):
        if bound(m.group(1) or m.group(3)) and ok(m.start()):
            return True
    # EnumerableSet membership: require(_minters.contains(msg.sender))
    # / if (!_minters.contains(msg.sender)) revert NotMinter();
    # The set must be stored state, not a caller-supplied parameter:
    # a set the caller passes in binds nobody.
    for m in re.finditer(
            r"(?:require\s*\(\s*|if\s*\(\s*!\s*)"
            r"([A-Za-z_]\w*)\s*\.\s*contains\s*\(\s*"
            r"(?:msg\.sender|_msgSender\s*\(\s*\))\s*\)", body):
        base = m.group(1)
        if base in params or base in sender_alias \
                or base in param_alias:
            continue
        if state_vars is not None and base not in state_vars:
            continue
        if ok(m.start()):
            return True
    return False


class _SenderCheck:
    """Drop-in for the old _SENDER_CHECK regex: .search returns a
    match-like object (truthy, .start()) or None."""
    @staticmethod
    def search(body):
        body = body or ""
        if not _sender_check(body):
            return None
        m = re.search(r"msg\.sender|_msgSender|_checkOwner|_checkRole",
                      body)
        return m if m else re.match("", body)


_SENDER_CHECK = _SenderCheck
_GUARD_MOD = re.compile(
    r"^only[A-Z_]|^only$|auth|guard|restricted|governance|multisig", re.I)
_REENTRANCY_MOD = re.compile(r"nonReentrant|reentrancy|lock", re.I)

# Sensitive state categories: (regex on variable name, severity, label)
_SENSITIVE = [
    (re.compile(r"^(owner|admin|_owner|_admin|governor|guardian|operator|"
                r"controller|authority|manager|minter|_minter)$", re.I),
     "critical", "ownership/admin"),
    (re.compile(r"implementation|beacon|proxyAdmin", re.I),
     "critical", "proxy implementation/admin"),
    (re.compile(r"^(fee|tax|commission)(Rate|Bps|Percent|Percentage)?$|"
                r"(fee|tax)(Rate|Bps|Percent|Percentage)$|^bps$",
                re.I), "high", "fee/tax"),
    (re.compile(r"paus|frozen|halted|stopped", re.I),
     "high", "pause/freeze"),
    (re.compile(r"blacklist|blocklist|banned|denylist|allowlist|whitelist",
                re.I), "high", "blacklist/allowlist"),
    (re.compile(r"totalSupply|supply|minted|cap$", re.I),
     "high", "supply"),
    (re.compile(r"^(oracle|priceFeed|feed|router|pair|pool|"
                r"oracleAddress|priceOracle|dexRouter)$", re.I),
     "high", "oracle/DEX address"),
    (re.compile(r"^(treasury|recipient|vault|beneficiary|payout|"
                r"collector|feeRecipient|treasuryAddress)$", re.I),
     "high", "fund recipient"),
    (re.compile(r"maxTx|maxWallet|limit|threshold", re.I),
     "medium", "trading limit"),
    (re.compile(r"^_?(roles?|admins|operators|minters|pausers|permissions|"
                r"isAdmin|isOperator|isMinter)$", re.I),
     "critical", "role/admin membership"),
    (re.compile(r"^(delay|timelockDelay|minDelay|eta|queued|timelock)$",
                re.I), "high", "timelock"),
    # Phase 2 (holdout misses): trusted forwarder / relayer / ward
    # state decides whose calls are trusted (crosswise
    # setTrustedForwarder, DAI wards) — writing it is admin surface.
    (re.compile(r"trusted|forwarder|relayer|wards?$|signer|validator|"
                r"sequencer|bridge|gateway", re.I),
     "critical", "trusted caller/relayer"),
]


def _sensitive(var):
    for rx, sev, label in _SENSITIVE:
        if rx.search(var):
            return sev, label
    return None


class Function:
    __slots__ = ("name", "contract", "visibility", "mutability", "modifiers",
                 "params", "body", "start", "end", "line", "end_line",
                 "header", "guarded", "non_reentrant", "writes", "calls", "payable",
                 "internal_calls", "reachable", "body_all", "writes_all")

    def __init__(self, **kw):
        self.guarded = False
        self.non_reentrant = False
        self.payable = False
        for k, v in kw.items():
            setattr(self, k, v)
        self.writes = []        # (var, pos, category or None)
        self.calls = []         # (kind, pos, text)
        self.internal_calls = []
        self.reachable = []
        self.body_all = ""
        self.writes_all = []    # direct + internal-helper writes

    @property
    def public(self):
        return self.visibility in ("public", "external")

    @property
    def view(self):
        return self.mutability in ("view", "pure")


class Contract:
    __slots__ = ("name", "kind", "bases", "state_vars", "functions",
                 "modifiers", "modifier_params")

    def __init__(self, name, kind, bases):
        self.name, self.kind, self.bases = name, kind, bases
        self.state_vars = {}    # name -> declaration text
        self.functions = []
        self.modifiers = {}     # name -> body
        self.modifier_params = {}  # name -> [param names]


def _parse_header(header):
    """function name(params) rest -> (name, params, rest)"""
    m = re.search(r"\b(function|modifier|constructor|fallback|receive)\b",
                  header)
    if not m:
        return None
    kind = m.group(1)
    rest = header[m.end():]
    if kind == "function":
        nm = re.match(r"\s*([A-Za-z_]\w*)\s*\(", rest)
        if not nm:
            return None
        name = nm.group(1)
        pstart = m.end() + nm.end() - 1
    elif kind == "modifier":
        nm = re.match(r"\s*([A-Za-z_]\w*)\s*(\(|$)", rest)
        if not nm:
            return None
        name = nm.group(1)
        pstart = m.end() + nm.end() - 1 if nm.group(2) == "(" else None
    else:
        name = kind
        nm = re.match(r"\s*\(", rest)
        pstart = m.end() + nm.end() - 1 if nm else None
    if pstart is not None and pstart < len(header) and header[pstart] == "(":
        pend = _match(header, pstart, "(", ")")
        params = header[pstart + 1:pend]
        tail = header[pend + 1:]
    else:
        params, tail = "", rest
    return kind, name, params, tail


def _tail_tokens(tail):
    """Visibility/mutability/modifier names from a function header tail."""
    tail = re.sub(r"returns\s*\(", " returns(", tail)
    # drop returns(...) contents
    while True:
        m = re.search(r"returns\s*\(", tail)
        if not m:
            break
        end = _match(tail, m.end() - 1, "(", ")")
        tail = tail[:m.start()] + " " + tail[end + 1:]
    visibility, mutability, modifiers = None, None, []
    for tok in re.findall(r"[A-Za-z_]\w*", tail):
        if tok in ("public", "external", "internal", "private"):
            visibility = tok
        elif tok in ("view", "pure", "payable"):
            mutability = tok if tok != "payable" else mutability
        elif tok in ("virtual", "override", "immutable", "constant"):
            continue
        else:
            modifiers.append(tok)
    return visibility, mutability, modifiers


def _state_var_name(decl):
    d = decl.strip().rstrip(";").strip()
    if not d or re.match(r"(event|error|using|type|import|pragma)\b", d):
        return None
    # drop initializer (top-level single '=', not '=>')
    depth = 0
    for i, c in enumerate(d):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "=" and depth == 0 and d[i:i + 2] != "=>":
            d = d[:i]
            break
    ids = re.findall(r"[A-Za-z_]\w*", d)
    if len(ids) < 2:
        return None
    name = ids[-1]
    if name in ("public", "private", "internal", "constant", "immutable",
                "override", "transient"):
        return None
    return name


def parse(src):
    """Parse stripped Solidity into Contract objects."""
    lines = _Lines(src)
    contracts = []
    for m in re.finditer(
            r"\b(abstract\s+contract|contract|library|interface)\s+"
            r"([A-Za-z_]\w*)\s*(?:is\s+([^{]+))?\{", src):
        kind = m.group(1).split()[-1]
        name = m.group(2)
        bases = [b.strip().split("(")[0].strip()
                 for b in (m.group(3) or "").split(",") if b.strip()]
        body_start = m.end() - 1
        body_end = _match(src, body_start, "{", "}")
        c = Contract(name, kind, bases)
        contracts.append(c)
        if kind == "interface":
            continue
        i = body_start + 1
        while i < body_end:
            while i < body_end and src[i] in " \t\r\n;":
                i += 1
            if i >= body_end:
                break
            # find member end: ';' or '{' at paren depth 0
            j, depth = i, 0
            while j < body_end:
                ch = src[j]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif depth == 0 and ch in ";{":
                    break
                j += 1
            if j >= body_end:
                break
            header = src[i:j]
            if src[j] == ";":
                var = _state_var_name(header)
                if var:
                    c.state_vars[var] = " ".join(header.split())
                i = j + 1
                continue
            block_end = _match(src, j, "{", "}")
            parsed = _parse_header(header)
            if parsed:
                fkind, fname, params, tail = parsed
                body = src[j + 1:block_end]
                if fkind == "modifier":
                    c.modifiers[fname] = body
                    c.modifier_params[fname] = [
                        t.strip().split()[-1].lstrip("*")
                        for t in params.split(",") if t.strip()]
                else:
                    vis, mut, mods = _tail_tokens(tail)
                    _payable = bool(re.search(r"\bpayable\b", tail))
                    if fkind in ("constructor", "fallback", "receive"):
                        vis = vis or "public"
                    c.functions.append(Function(
                        name=fname, contract=name, visibility=vis,
                        mutability=mut, modifiers=mods, params=params,
                        body=body, start=i, end=block_end,
                        line=lines.no(i), end_line=lines.no(block_end),
                        header=" ".join(header.split())[:200],
                        payable=_payable))
            i = block_end + 1
    return contracts, lines


# -------------------------------------------------------------- analysis

def _split_top(text):
    parts, depth, cur = [], 0, ""
    for ch in text or "":
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def _sol_param_names(params):
    names = []
    for seg in _split_top(params):
        ids = re.findall(r"[A-Za-z_]\w*", seg)
        ids = [i for i in ids if i not in (
            "calldata", "memory", "storage", "payable")]
        if len(ids) >= 2:
            names.append(ids[-1])
    return names


_VAULT_MARKER_FNS = {"totalAssets", "convertToShares",
                     "convertToAssets", "previewDeposit", "previewMint",
                     "previewWithdraw", "previewRedeem", "maxDeposit",
                     "maxMint", "asset"}


def _erc4626_vault_mint(c, f, body_all):
    """True only for an ERC4626-style deposit/mint whose shares are
    minted against assets actually pulled from the caller.

    Public-by-design is NOT assumed from the name alone: a bare
    mint(shares, receiver) that just _mints stays a critical
    unguarded mint. Required, all together: (1) deposit/mint with
    (uint assets|shares, address receiver) params, (2) ERC4626
    markers (base or vault interface functions), and (3) an asset
    pull on the path (transferFrom/safeTransferFrom, an internal
    _deposit that pulls, or super.deposit/super.mint)."""
    if f.name not in ("deposit", "mint"):
        return False
    segs = _split_top(f.params)
    if len(segs) != 2:
        return False
    names = _sol_param_names(f.params)
    if len(names) != 2:
        return False
    amount, receiver = names
    if not re.search(r"asset|share", amount, re.I):
        return False
    if not re.search(r"receiver", receiver, re.I):
        return False
    if not re.match(r"u?int\d*\b", segs[0].strip()):
        return False
    if not re.match(r"address\b", segs[1].strip()):
        return False
    markers = any(re.search(r"ERC4626", b) for b in c.bases) or \
        any(g.name in _VAULT_MARKER_FNS for g in c.functions) or \
        bool(re.search(r"ERC4626|totalAssets|convertToShares|"
                       r"convertToAssets|previewDeposit|previewMint",
                       body_all))
    if not markers:
        return False
    pull = bool(re.search(
        r"(safeTransferFrom|transferFrom)\s*\(", body_all)) or \
        bool(re.search(r"super\.(deposit|mint)\s*\(", body_all))
    return pull


def _erc4626_vault_exit(c, f, body_all):
    """ERC4626 withdraw/redeem(assets|shares, receiver, owner):
    public by design only when burning the owner's shares is bound
    by an allowance spend for msg.sender (or owner == caller).
    Without _spendAllowance/allowance evidence it stays flagged."""
    if f.name not in ("withdraw", "redeem"):
        return False
    segs = _split_top(f.params)
    names = _sol_param_names(f.params)
    if len(segs) != 3 or len(names) != 3:
        return False
    if not re.search(r"asset|share", names[0], re.I):
        return False
    if not re.search(r"receiver", names[1], re.I):
        return False
    if not re.search(r"owner", names[2], re.I):
        return False
    markers = any(re.search(r"ERC4626", b) for b in c.bases) or \
        any(g.name in _VAULT_MARKER_FNS for g in c.functions) or \
        bool(re.search(r"ERC4626|totalAssets|convertToShares|"
                       r"convertToAssets|previewWithdraw|previewRedeem",
                       body_all))
    if not markers:
        return False
    # _spendAllowance(owner, spender, shares): spender may be a
    # helper parameter (caller) bound to msg.sender at the entry.
    # Spender == owner would be a tautology, not a defense.
    _sp = re.search(r"_spendAllowance\s*\(\s*" + re.escape(names[2]) +
                    r"\s*,\s*(msg\.sender|[A-Za-z_]\w*)\s*,", body_all)
    allowance = bool(_sp and _sp.group(1) != names[2]) or bool(
        re.search(r"allowance\s*\(\s*" + re.escape(names[2]) +
                  r"\s*,\s*msg\.sender", body_all))
    burns_owner = bool(re.search(
        r"_burn\s*\(\s*" + re.escape(names[2]) + r"\b", body_all))
    return allowance and burns_owner


def _delegatecall_sites(f):
    """[(target_expr, arg_expr)] for direct delegatecalls in f.body,
    including inline-assembly delegatecall(gas, target, inOff, ...)
    where arg_expr is the input-offset expression (a caller-supplied
    bytes parameter shows up as ``data.offset``)."""
    out = []
    for m in re.finditer(r"([A-Za-z_][\w\.\(\)]*?)\s*\.\s*delegatecall"
                         r"\s*(?:\{[^}]*\})?\s*\(", f.body):
        end = _match(f.body, m.end() - 1, "(", ")")
        out.append((m.group(1), f.body[m.end():end].strip()))
    for _bstart, _bend, inner in _asm_blocks(f.body):
        assigns = _asm_assignments(inner)
        for op, pos, args in _asm_calls(inner):
            if op in ("delegatecall", "callcode") and len(args) >= 4:
                target = _asm_resolve(args[1], assigns, pos)
                in_off = _asm_resolve(args[2], assigns, pos)
                out.append((target, in_off))
    return out


def _delegatecall_class(c, f):
    """Classify delegatecall reachable from public entry f.

    Returns (severity, reason) or None when no delegatecall is
    reachable. Guarded (onlyOwner/role/sender check) is a
    centralization risk (medium), not an arbitrary-caller takeover.
    A proxy fallback forwarding msg.data to a stored implementation
    is likewise medium: msg.sender is preserved, so implementation
    guards still bind the original caller. Critical is reserved for
    an unguarded entry where the caller controls the target or
    supplies arbitrary calldata to a fixed target outside the
    proxy-fallback shape."""
    sites = _delegatecall_sites(f)
    helpers = [g for g in getattr(f, "reachable", [])
               if _delegatecall_sites(g)]
    if not sites and not helpers:
        return None
    if f.guarded:
        return ("medium",
                "delegatecall is behind an access guard; the risk is "
                "centralization in that privileged caller, not "
                "arbitrary-caller takeover")
    params = set(_sol_param_names(f.params))
    for target, arg in sites:
        t = re.sub(r"^(address|payable)\s*\(\s*|\s*\)$", "", target)
        if t in params or _asm_mentions(t, params):
            return ("critical",
                    "unguarded entry lets any caller choose the "
                    "delegatecall target")
        arg_id = re.match(r"^([A-Za-z_]\w*)(?:\.(?:offset|length))?$",
                          arg)
        if arg_id and arg_id.group(1) in params \
                and f.name not in ("fallback", "receive"):
            return ("critical",
                    "unguarded entry lets any caller supply arbitrary "
                    "delegatecall calldata")
    if helpers:
        # Helper delegatecall: critical only when this entry passes
        # its own caller-controlled target/data into the helper.
        for g in helpers:
            call = re.search(r"\b" + re.escape(g.name) +
                             r"\s*\(([^)]*)\)", f.body)
            if call and f.name not in ("fallback", "receive"):
                args = {a.strip() for a in call.group(1).split(",")}
                if args & params:
                    return ("critical",
                            "unguarded entry passes caller-controlled "
                            "target/data into a delegatecall helper")
    return ("medium",
            "delegatecall target is not caller-controlled (proxy/"
            "fixed-implementation shape); upgrade authority over "
            "the implementation is the risk to verify")


# ------------------------------------------------ inline assembly (Yul)
# Lightweight Yul reading: assembly blocks, let/assignment resolution,
# caller() guard binding, and sink classification. This is NOT a Yul
# compiler: no dataflow through memory, no loop/switch path proof
# beyond top-level and positive-branch guards, computed mapping
# slots are not resolved. Critical/high requires the full chain:
# reachable public entry, no bound guard, caller-controlled
# target/value/slot, concrete asset/state impact.

_ASM_SINKS = ("delegatecall", "callcode", "call", "staticcall",
              "selfdestruct", "sstore", "tstore", "create", "create2",
              "log0", "log1", "log2", "log3", "log4")
# EIP-1967 slots (implementation / beacon / admin)
_EIP1967_SLOTS = {
    0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc:
        "EIP-1967 implementation",
    0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50:
        "EIP-1967 beacon",
    0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103:
        "EIP-1967 admin",
}
_TRANSFER_TOPIC = \
    0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef


def _asm_blocks(body):
    """[(start, end, inner)] for assembly { ... } blocks in body."""
    out = []
    for m in re.finditer(r"\bassembly\b[^{;]*\{", body or ""):
        start = m.end() - 1
        end = _match(body, start, "{", "}")
        out.append((start, end, body[start + 1:end]))
    return out


def _asm_assignments(inner):
    """[(pos, var, expr)] for let x := expr / x := expr in Yul."""
    out = []
    for m in re.finditer(r"(?:\blet\s+)?([A-Za-z_]\w*)\s*:=\s*",
                         inner or ""):
        # expression runs to end of line or closing brace at depth 0
        i, depth = m.end(), 0
        while i < len(inner):
            ch = inner[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif depth == 0 and ch in "\n}":
                break
            i += 1
        out.append((m.start(), m.group(1), inner[m.end():i].strip()))
    return out


def _asm_resolve(expr, assigns, pos, depth=0):
    """Resolve a bare Yul identifier through its latest assignment
    before pos (bounded). Other expressions return unchanged."""
    expr = (expr or "").strip()
    if depth > 4 or not re.fullmatch(r"[A-Za-z_]\w*", expr):
        return expr
    best = None
    for apos, var, aexpr in assigns:
        if var == expr and apos < pos:
            best = aexpr
    if best is None:
        return expr
    return _asm_resolve(best, assigns, pos, depth + 1)


def _asm_calls(inner):
    """[(op, pos, [args])] for sink opcodes called in a Yul block."""
    out = []
    for m in re.finditer(r"\b(" + "|".join(_ASM_SINKS) + r")\s*\(",
                         inner or ""):
        # skip Yul function definitions: function call(...) { }
        if re.search(r"\bfunction\s+$", inner[max(0, m.start() - 12):
                                              m.start()]):
            continue
        end = _match(inner, m.end() - 1, "(", ")")
        out.append((m.group(1), m.start(),
                    _split_top(inner[m.end():end])))
    return out


def _asm_mentions(expr, names):
    return any(re.search(r"(?<![\w.])" + re.escape(n) + r"\b",
                         expr or "") for n in names or ())


def _asm_depths(inner):
    """Brace depth before each position (list, len+1)."""
    depths, d = [0], 0
    for ch in inner or "":
        if ch == "{":
            d += 1
        elif ch == "}":
            d = max(0, d - 1)
        depths.append(d)
    return depths


def _asm_bound_identity(expr, params, state_vars, assigns, pos):
    """True when expr is a privileged identity a caller() check can
    bind to: sload(<state>.slot), a state variable, a nonzero
    hardcoded address, or an ALL_CAPS constant. A parameter, a
    caller() alias, address(0)/address(this) bind nobody."""
    expr = _asm_resolve(expr, assigns, pos).strip()
    m = re.fullmatch(r"sload\s*\(\s*([A-Za-z_]\w*)\.slot\s*\)", expr)
    if m:
        var = m.group(1)
        return var not in (params or ()) and (
            state_vars is None or var in state_vars
            or bool(_PRIVILEGED_NAME.match(var)))
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", expr):
        return int(expr, 16) != 0
    if re.fullmatch(r"[A-Za-z_]\w*", expr):
        if expr in (params or ()):
            return False
        if state_vars and expr in state_vars:
            return True
        return bool(_PRIVILEGED_NAME.match(expr)
                    or re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", expr))
    return False


def _asm_caller_aliases(assigns, pos):
    return {var for apos, var, expr in assigns
            if apos < pos and expr.strip() in ("caller()", "origin()")}


def _asm_guard_scan(inner, params, state_vars):
    """Caller-guard facts for one Yul block.

    Returns (top_guard_end, positive_spans, origin_guard):
    top_guard_end = offset after a top-level
    `if iszero(eq(caller(), <bound>)) { revert... }` (or switch /
    sub shape); sinks after it are guarded. positive_spans = block
    spans of `if eq(caller(), <bound>) { ... }`; sinks inside are
    guarded. origin_guard = an eq(origin(), ...) check exists
    (tx.origin shape: binds nobody, phishing-prone)."""
    assigns = _asm_assignments(inner)
    depths = _asm_depths(inner)
    top_guard_end = None
    positive_spans = []
    origin_guard = False

    def caller_side(a, b, pos):
        """(is_caller_check, other_expr, is_origin)"""
        a = _asm_resolve(a, assigns, pos).strip()
        b = _asm_resolve(b, assigns, pos).strip()
        aliases = _asm_caller_aliases(assigns, pos)
        for x, y in ((a, b), (b, a)):
            if x == "caller()" or x in aliases:
                return True, y, x == "origin()"
            if x == "origin()":
                return True, y, True
        return False, None, False

    # if iszero(eq(caller(), X)) { revert } / if sub(caller(), X)
    for m in re.finditer(
            r"\bif\s+(iszero\s*\(\s*)?(eq|sub)\s*\(", inner):
        negated = bool(m.group(1)) or m.group(2) == "sub"
        end = _match(inner, m.end() - 1, "(", ")")
        args = _split_top(inner[m.end():end])
        if len(args) != 2:
            continue
        is_caller, other, is_origin = caller_side(
            args[0], args[1], m.start())
        if not is_caller:
            continue
        if is_origin:
            origin_guard = True
            continue
        if not _asm_bound_identity(other, params, state_vars,
                                   assigns, m.start()):
            continue
        # block after the condition (skipping the iszero close)
        brace = inner.find("{", end)
        if brace < 0 or brace - end > 4:
            continue
        bend = _match(inner, brace, "{", "}")
        block = inner[brace:bend + 1]
        if negated:
            if depths[m.start()] == 0 and re.search(
                    r"\brevert\s*\(|\binvalid\s*\(", block):
                if top_guard_end is None or bend < top_guard_end:
                    top_guard_end = bend + 1
        else:
            positive_spans.append((brace, bend))
    # switch eq(caller(), X) case 0 { revert } ...
    for m in re.finditer(r"\bswitch\s+eq\s*\(", inner):
        end = _match(inner, m.end() - 1, "(", ")")
        args = _split_top(inner[m.end():end])
        if len(args) != 2:
            continue
        is_caller, other, is_origin = caller_side(
            args[0], args[1], m.start())
        if not is_caller:
            continue
        if is_origin:
            origin_guard = True
            continue
        if not _asm_bound_identity(other, params, state_vars,
                                   assigns, m.start()):
            continue
        tail = inner[end:end + 400]
        cm = re.search(r"\bcase\s+0\s*\{", tail)
        if cm and depths[m.start()] == 0:
            brace = end + cm.end() - 1
            bend = _match(inner, brace, "{", "}")
            if re.search(r"\brevert\s*\(|\binvalid\s*\(",
                         inner[brace:bend + 1]):
                if top_guard_end is None or bend < top_guard_end:
                    top_guard_end = bend + 1
    return top_guard_end, positive_spans, origin_guard


def _asm_guarded_at(inner, params, state_vars, pos):
    top_end, spans, _origin = _asm_guard_scan(inner, params,
                                              state_vars)
    if top_end is not None and pos > top_end:
        return True
    return any(s <= pos <= e for s, e in spans)


def _asm_body_guarded(body, params, state_vars):
    """True when an assembly caller() guard runs before any
    sensitive Solidity effect in the body (so mint/withdraw behind
    an asm guard is not falsely accused)."""
    for bstart, _bend, inner in _asm_blocks(body):
        top_end, _spans, _o = _asm_guard_scan(inner, params,
                                              state_vars)
        if top_end is None:
            continue
        before = body[:bstart]
        if re.search(r"_mint\s*\(|_burn\s*\(|\.call\b|delegatecall|"
                     r"selfdestruct|\.transfer\s*\(|"
                     r"\.transferFrom\s*\(", before):
            continue
        return True
    return False


def _asm_expr_facts(expr, assigns, pos, controlled):
    """(resolved_expr, caller_controlled, is_caller, is_selfbalance,
    is_callvalue, const_int_or_None)"""
    resolved = _asm_resolve(expr, assigns, pos).strip()
    # substitute one level of let-aliases inside compound exprs
    for apos, var, aexpr in assigns:
        if apos < pos and re.search(
                r"(?<![\w.])" + re.escape(var) + r"\b", resolved):
            resolved = re.sub(r"(?<![\w.])" + re.escape(var) + r"\b",
                              "(" + aexpr.strip() + ")", resolved)
    controlled_hit = _asm_mentions(resolved, controlled)
    const = None
    if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", resolved):
        try:
            const = int(resolved, 0)
        except ValueError:
            const = None
    return (resolved, controlled_hit,
            resolved in ("caller()", "origin()"),
            bool(re.search(r"\bselfbalance\s*\(\)|"
                           r"\bbalance\s*\(\s*address\s*\(\)\s*\)",
                           resolved)),
            bool(re.search(r"\bcallvalue\s*\(\)", resolved)),
            const)


def _asm_controlled_map(c, f):
    """{id(fn): set of caller-controlled parameter names} for entry
    f and its reachable helpers, propagated through call sites."""
    entry_params = set(_sol_param_names(f.params))
    controlled = {id(f): set(entry_params)}
    fns = [f] + list(getattr(f, "reachable", []))
    changed = True
    rounds = 0
    while changed and rounds < 6:
        changed, rounds = False, rounds + 1
        for g in fns[1:]:
            gparams = _sol_param_names(g.params)
            have = controlled.setdefault(id(g), set())
            for caller_fn in fns:
                caller_controlled = controlled.get(id(caller_fn),
                                                   set())
                if not caller_controlled:
                    continue
                for m in re.finditer(
                        r"(?<![\w.])" + re.escape(g.name) + r"\s*\(",
                        caller_fn.body):
                    end = _match(caller_fn.body, m.end() - 1, "(", ")")
                    args = _split_top(caller_fn.body[m.end():end])
                    for idx, arg in enumerate(args):
                        if idx >= len(gparams):
                            break
                        if _asm_mentions(arg, caller_controlled) \
                                or "msg.sender" in arg \
                                or "msg.data" in arg:
                            if gparams[idx] not in have:
                                have.add(gparams[idx])
                                changed = True
    return controlled


def _asm_findings(c, f):
    """Assembly sink findings for public entry f (own body + helpers).
    Returns [(key, fid, title, sev, conf, evidence, why, fix)].
    delegatecall is handled by _delegatecall_class (which now reads
    asm sites); everything else dangerous in Yul is judged here."""
    out = []
    controlled_map = _asm_controlled_map(c, f)
    fns = [f] + list(getattr(f, "reachable", []))
    body_all = f.body_all or f.body
    # own-balance accounting in Solidity part: debit before asm pay
    own_debit = bool(re.search(
        r"\w+\s*\[\s*msg\.sender\s*\]\s*(?:-=|=\s*0\b)", body_all))
    for fn in fns:
        controlled = controlled_map.get(id(fn), set())
        fn_params = set(_sol_param_names(fn.params))
        for bstart, _bend, inner in _asm_blocks(fn.body):
            assigns = _asm_assignments(inner)
            top_end, pos_spans, origin_guard = _asm_guard_scan(
                inner, fn_params, c.state_vars)
            # calldata copied into memory (arbitrary-call evidence)
            has_calldatacopy = bool(re.search(
                r"\bcalldatacopy\s*\(", inner))
            for op, pos, args in _asm_calls(inner):
                guarded = f.guarded or (
                    top_end is not None and pos > top_end) or any(
                    s <= pos <= e for s, e in pos_spans)
                ev = " ".join(
                    inner[max(0, pos - 40):pos + 120].split())[:200]
                facts = [_asm_expr_facts(a, assigns, pos, controlled)
                         for a in args]

                def add(suffix, fid, title, sev, conf, why, fix):
                    out.append(((suffix, c.name, f.name, fn.name),
                                fid, title, sev, conf, ev, why, fix))

                if op == "selfdestruct" and args:
                    _r, ctrl, is_caller, _sb, _cv, _k = facts[0]
                    if guarded:
                        add("asm-selfdestruct", "deep-asm-selfdestruct",
                            f"Deep audit: {f.name}() assembly "
                            "selfdestruct is guarded (centralization "
                            "risk)", "medium", "high",
                            "Structural check: assembly selfdestruct "
                            "sits behind a bound caller guard; that "
                            "privileged caller can force-send the "
                            "balance (and destroy the contract if "
                            "created in the same transaction, "
                            "EIP-6780).",
                            "// Remove selfdestruct; use pause + "
                            "governed withdrawal. Keep any retained "
                            "path behind multisig + timelock.")
                    else:
                        add("asm-selfdestruct", "deep-asm-selfdestruct",
                            f"Deep audit: {f.name}() assembly "
                            "selfdestruct without access control",
                            "critical", "high",
                            "Structural check: any caller reaches "
                            "assembly selfdestruct"
                            + (" to a caller-chosen recipient"
                               if ctrl or is_caller else "")
                            + "; the whole balance is force-sent "
                            "there (destruction itself is limited "
                            "by EIP-6780, the balance transfer is "
                            "not).",
                            "// Remove selfdestruct. If retained, "
                            "guard it: require(msg.sender == owner) "
                            "or the assembly caller() check against "
                            "a stored owner.")
                elif op == "call" and len(args) >= 3:
                    to_r, to_ctrl, to_caller, _1, _2, _3 = facts[1]
                    _vr, val_ctrl, _4, val_self, val_cv, val_const = \
                        facts[2]
                    in_ctrl = len(args) >= 5 and (
                        facts[3][1] or facts[4][1]
                        or re.search(r"\.offset\b|\.length\b",
                                     facts[3][0] + facts[4][0])
                        and _asm_mentions(facts[3][0] + facts[4][0],
                                          controlled))
                    arbitrary_data = in_ctrl or (
                        has_calldatacopy
                        and f.name not in ("fallback", "receive"))
                    value_drain = val_self or val_ctrl
                    if guarded:
                        if value_drain or to_ctrl:
                            add("asm-call", "deep-asm-call",
                                f"Deep audit: {f.name}() assembly "
                                "call is guarded (centralization "
                                "risk)", "medium", "high",
                                "Structural check: assembly call "
                                "with caller-influenced target/value "
                                "sits behind a bound guard; that "
                                "privileged caller controls the "
                                "contract's balance and approvals.",
                                "// Keep the guard (multisig + "
                                "timelock); allowlist targets.")
                    elif value_drain and (to_ctrl or to_caller) \
                            and not own_debit:
                        add("asm-call", "deep-asm-call-drain",
                            f"Deep audit: {f.name}() assembly call "
                            "drains balance to caller-chosen "
                            "recipient", "critical", "high",
                            "Structural check: unguarded assembly "
                            "call sends "
                            + ("the whole balance (selfbalance)"
                               if val_self else
                               "a caller-chosen amount")
                            + " to "
                            + ("the caller" if to_caller else
                               "a caller-chosen address")
                            + ", with no bound guard and no "
                            "own-balance debit before it.",
                            "// Guard it (onlyOwner / assembly "
                            "caller() check vs stored owner), or "
                            "pay only balances[msg.sender] zeroed "
                            "first (CEI).")
                    elif to_ctrl and arbitrary_data \
                            and (val_const == 0 or not value_drain):
                        add("asm-call", "deep-asm-arbitrary-call",
                            f"Deep audit: {f.name}() assembly "
                            "arbitrary external call", "critical",
                            "high",
                            "Structural check: unguarded assembly "
                            "call to a caller-chosen target with "
                            "caller-supplied calldata spends this "
                            "contract's token approvals and "
                            "identity, even at zero value.",
                            "// Guard with onlyOwner/role and "
                            "allowlist targets + selectors.")
                    elif value_drain and not own_debit:
                        add("asm-call", "deep-asm-call-drain",
                            f"Deep audit: {f.name}() assembly call "
                            "sends caller-chosen amount without "
                            "access control", "high", "medium",
                            "Structural check: unguarded assembly "
                            "call value is caller-influenced; even "
                            "to a fixed recipient anyone can force "
                            "the contract to pay out.",
                            "// Guard it, or cap the amount by the "
                            "caller's own recorded balance.")
                elif op == "staticcall" and len(args) >= 2:
                    _r, to_ctrl, _c1, _c2, _c3, _c4 = facts[1]
                    if to_ctrl and not guarded:
                        add("asm-staticcall", "deep-asm-staticcall",
                            f"Deep audit: {f.name}() assembly "
                            "staticcall to caller-chosen target",
                            "low", "medium",
                            "Structural check: staticcall is "
                            "read-only and cannot drain funds, but "
                            "a caller-chosen target can return "
                            "forged data; the result must not be "
                            "trusted for price or authorization.",
                            "// Pin the target (stored feed/"
                            "registry) or validate the returned "
                            "data independently.")
                elif op == "sstore" and len(args) >= 2:
                    slot_r, slot_ctrl, _s1, _s2, _s3, slot_const = \
                        facts[0]
                    _vr, val_ctrl, val_caller, _v2, _v3, val_const = \
                        facts[1]
                    slot_var = re.fullmatch(
                        r"\(?\s*([A-Za-z_]\w*)\.slot\s*\)?", slot_r)
                    if slot_const in _EIP1967_SLOTS:
                        label = _EIP1967_SLOTS[slot_const]
                        if guarded:
                            add("asm-sstore-1967",
                                "deep-asm-upgrade-slot",
                                f"Deep audit: {f.name}() writes "
                                f"{label} slot in assembly "
                                "(guarded)", "medium", "high",
                                "Structural check: guarded "
                                "assembly write to the proxy "
                                "slot; upgrade authority is the "
                                "risk to verify (multisig + "
                                "timelock).",
                                "// Keep the guard; document the "
                                "upgrade authority.")
                        elif val_ctrl or val_caller:
                            add("asm-sstore-1967",
                                "deep-asm-upgrade-slot",
                                f"Deep audit: {f.name}() writes "
                                f"{label} slot in assembly "
                                "without access control",
                                "critical", "high",
                                "Structural check: any caller "
                                "can write a caller-chosen "
                                "address into the proxy slot via "
                                "assembly sstore and replace the "
                                "contract logic.",
                                "// Guard the upgrade path "
                                "(onlyOwner / assembly caller() "
                                "check vs stored admin) + "
                                "multisig/timelock.")
                    elif slot_ctrl and not guarded:
                        add("asm-sstore-any", "deep-asm-sstore",
                            f"Deep audit: {f.name}() assembly "
                            "sstore to caller-chosen slot",
                            "critical", "high",
                            "Structural check: unguarded "
                            "assembly sstore with a "
                            "caller-controlled slot overwrites "
                            "arbitrary storage (owner, balances, "
                            "implementation).",
                            "// Never take a storage slot from "
                            "the caller; write named state "
                            "variables behind a guard.")
                    elif slot_var and not guarded:
                        var = slot_var.group(1)
                        cat = _sensitive(var)
                        if cat and (val_ctrl or val_caller
                                    or val_const is not None):
                            sev, label = cat
                            add("asm-sstore-var", "deep-asm-sstore",
                                f"Deep audit: {f.name}() assembly "
                                f"sstore writes {label} state "
                                f"'{var}' without access control",
                                sev, "high",
                                "Structural check: assembly "
                                f"sstore({var}.slot, ...) in an "
                                "unguarded public entry bypasses "
                                "the Solidity-level guard on "
                                f"'{var}'; any caller sets it"
                                + (" to themselves"
                                   if val_caller else "") + ".",
                                f"// Guard {f.name}() (onlyOwner "
                                "/ assembly caller() check vs "
                                "stored owner) or write the "
                                "variable in Solidity behind the "
                                "same guard as its setter.")
                elif op in ("create", "create2") and len(args) >= 3:
                    _vr, val_ctrl, _c1, val_self, _c2, val_const = \
                        facts[0]
                    code_ctrl = facts[1][1] or facts[2][1] or bool(
                        re.search(r"\.offset\b|\.length\b",
                                  facts[1][0] + facts[2][0])
                        and _asm_mentions(facts[1][0] + facts[2][0],
                                          controlled))
                    if not guarded and code_ctrl and (
                            val_self or val_ctrl):
                        add("asm-create", "deep-asm-create",
                            f"Deep audit: {f.name}() assembly "
                            f"{op} deploys caller-supplied code "
                            "with contract funds", "high",
                            "medium",
                            "Structural check: unguarded "
                            f"assembly {op} with caller-supplied "
                            "bytecode and caller-influenced "
                            "value endows arbitrary code with "
                            "this contract's ETH.",
                            "// Guard deployment, pin the "
                            "bytecode hash, and cap endowment.")
                    elif not guarded and code_ctrl:
                        add("asm-create", "deep-asm-create",
                            f"Deep audit: {f.name}() assembly "
                            f"{op} deploys caller-supplied code",
                            "medium", "medium",
                            "Structural check: anyone can "
                            "deploy arbitrary bytecode through "
                            "this contract (factory shape); "
                            "verify that is intended and the "
                            "deployed code cannot impersonate "
                            "this contract.",
                            "// Pin bytecode hash / guard if "
                            "deployment is privileged.")
                elif op in ("log2", "log3", "log4") and len(args) >= 3:
                    topic = facts[2][5]
                    if topic == _TRANSFER_TOPIC and not guarded:
                        add("asm-log", "deep-asm-fake-transfer-log",
                            f"Deep audit: {f.name}() assembly log "
                            "emits a Transfer-shaped event "
                            "without access control", "high",
                            "medium",
                            "Structural check: unguarded "
                            "assembly log with the ERC20 "
                            "Transfer topic0 fabricates transfer "
                            "history indexers and UIs will "
                            "believe, with no balance movement.",
                            "// Emit Transfer only from real "
                            "balance-moving code paths; never "
                            "expose raw log emission.")
            if origin_guard and not f.guarded:
                out.append((("asm-origin", c.name, f.name, fn.name),
                            "deep-asm-origin-guard",
                            f"Deep audit: {f.name}() assembly "
                            "guard checks origin() (tx.origin)",
                            "high", "high",
                            "eq(origin(), ...) in assembly",
                            "Structural check: origin() is "
                            "tx.origin; an intermediary contract "
                            "phishes the privileged EOA into "
                            "authorizing the call. It binds "
                            "nobody.",
                            "// Check caller() against the stored "
                            "owner instead of origin()."))
            # unchecked assembly call success: let ok := call(...)
            # with ok never tested in the block
            for m in re.finditer(
                    r"\blet\s+([A-Za-z_]\w*)\s*:=\s*"
                    r"(call|delegatecall|callcode)\s*\(", inner):
                var = m.group(1)
                rest = inner[m.end():]
                if not re.search(
                        r"\biszero\s*\(\s*" + re.escape(var) + r"\b|"
                        r"\beq\s*\(\s*" + re.escape(var) + r"\b|"
                        r"\bswitch\s+" + re.escape(var) + r"\b|"
                        r"\bif\s+" + re.escape(var) + r"\b", rest):
                    out.append((("asm-unchecked", c.name, f.name,
                                 fn.name),
                                "deep-asm-unchecked-call",
                                f"Deep audit: {f.name}() assembly "
                                f"{m.group(2)} success is never "
                                "checked", "medium", "medium",
                                " ".join(inner[m.start():
                                               m.start() + 120]
                                         .split())[:200],
                                "Structural check: the assembly "
                                "call result is assigned but never "
                                "tested in the block, so a failed "
                                "call is silently treated as "
                                "success.",
                                "// Test it: if iszero(ok) { "
                                "revert(0, 0) } or bubble up "
                                "returndata."))
                    break
    # dedupe identical keys, keep first
    seen, deduped = set(), []
    for item in out:
        if item[0] in seen:
            continue
        seen.add(item[0])
        deduped.append(item)
    return deduped


def _mod_args(f, mname):
    m = re.search(r"\b" + re.escape(mname) + r"\s*\(", f.header)
    if not m:
        return []
    end = _match(f.header, m.end() - 1, "(", ")")
    return _split_top(f.header[m.end():end])


def _modifier_param_bindings(c, mname):
    """[(index, param, kind)] — kind 'sender' when the modifier
    compares msg.sender to its parameter (onlyOwner(who) with
    require(msg.sender == who): safe only when called with a stored
    privileged identity, a tautology when called with msg.sender),
    kind 'privileged' when it compares its parameter to the stored
    privileged identity (safe only when called with msg.sender)."""
    body = c.modifiers.get(mname, "")
    out = []
    for idx, pname in enumerate(c.modifier_params.get(mname, [])):
        p = re.escape(pname)
        if re.search(r"msg\.sender\s*==\s*" + p + r"\b|\b" + p +
                     r"\s*==\s*msg\.sender|"
                     r"msg\.sender\s*!=\s*" + p + r"\b[^)]*\)\s*"
                     r"(?:\{\s*)?(revert|throw)", body):
            out.append((idx, pname, "sender"))
        elif re.search(r"\b" + p + r"\s*==\s*([A-Za-z_]\w*)|"
                       r"([A-Za-z_]\w*)\s*==\s*" + p + r"\b", body):
            out.append((idx, pname, "privileged"))
    return out


def _modifier_always_guard(c, mname):
    """Modifier body unconditionally binds msg.sender to a stored
    identity / role, independent of its arguments."""
    return _sender_check(c.modifiers.get(mname, ""),
                         params=c.modifier_params.get(mname, []),
                         state_vars=c.state_vars,
                         unconditional_only=True)


def _arg_is_privileged(c, f, arg):
    arg = (arg or "").replace(" ", "")
    if arg in ("msg.sender", "_msgSender()", "tx.origin",
               "address(0)", "address(this)"):
        return False
    base = arg[:-2] if arg.endswith("()") else arg
    if base in _sol_param_names(f.params):
        return False
    return bool(base in c.state_vars or _PRIVILEGED_NAME.match(base)
                or re.search(r"owner|admin|pauser|minter|guardian|"
                             r"operator|controller|authority|"
                             r"coordinator|treasury|multisig|timelock",
                             base, re.I)
                or re.fullmatch(r"[A-Z][A-Z0-9_]+", base))


def _modifier_call_guards(c, f, mname):
    if _modifier_always_guard(c, mname):
        return True
    args = _mod_args(f, mname)
    for idx, _pname, kind in _modifier_param_bindings(c, mname):
        arg = args[idx] if idx < len(args) else ""
        if kind == "sender" and _arg_is_privileged(c, f, arg):
            return True
        if kind == "privileged" and arg.replace(" ", "") in (
                "msg.sender", "_msgSender()"):
            return True
    return False


def _unconditional_calls(body):
    """{callee name: {arg counts}} for calls that always execute."""
    spans = _conditional_spans(body)
    out = {}
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)\s*\(", body):
        name = m.group(1)
        if name in ("if", "for", "while", "require", "assert",
                    "return", "revert", "emit", "keccak256"):
            continue
        if _occurrence_conditional(body, m.start(), spans):
            continue
        end = _match(body, m.end() - 1, "(", ")")
        argc = len(_split_top(body[m.end():end]))
        out.setdefault(name, set()).add(argc)
    # qualified calls: Base._check(...)
    for m in re.finditer(r"\.\s*([A-Za-z_]\w*)\s*\(", body):
        if not _occurrence_conditional(body, m.start(), spans):
            end = _match(body, m.end() - 1, "(", ")")
            argc = len(_split_top(body[m.end():end]))
            out.setdefault(m.group(1), set()).add(argc)
    return out


def _analyse_functions(contracts):
    _all_state_vars = set()
    for _c in contracts:
        _all_state_vars |= set(_c.state_vars)
    _contract_names = {c.name for c in contracts}
    all_funcs = []
    for c in contracts:
        # A modifier DEFINED in this source must prove its guard in
        # its body: an empty onlyOwner(){_;} is no guard at all, and
        # a parameter-binding modifier (require(msg.sender == who))
        # only guards when the call site passes a stored identity —
        # onlyOwner(msg.sender) is a tautology (audit-4). Name
        # convention is trusted only for inherited modifiers.
        func_names = {f.name for f in c.functions}
        for idx_f, f in enumerate(c.functions):
            if idx_f % 512 == 511:
                _check_deadline()
            all_funcs.append((c, f))
            f.guarded = (
                any(_modifier_call_guards(c, f, m)
                    if m in c.modifiers
                    else bool(_GUARD_MOD.search(m))
                    for m in f.modifiers)
                or _sender_check(
                    f.body, params=_sol_param_names(f.params),
                    state_vars=c.state_vars, unconditional_only=True)
                or _asm_body_guarded(
                    f.body, _sol_param_names(f.params), c.state_vars))
            # Same rule: a locally defined empty nonReentrant(){_;}
            # proves nothing; require a lock pattern in its body.
            f.non_reentrant = any(
                _REENTRANCY_MOD.search(m) and (
                    m not in c.modifiers or re.search(
                        r"require|revert|_status|_locked|entered|lock",
                        c.modifiers[m], re.I))
                for m in f.modifiers)
            # state writes: ONE pass over the body (linear even for
            # sources with thousands of functions)
            if c.state_vars:
                _params = set(_sol_param_names(f.params))
                _locals = set(re.findall(
                    r"\b(?:address|uint\d*|int\d*|bool|bytes32|"
                    r"string|var)\s+(?:payable\s+)?([A-Za-z_]\w*)\s*"
                    r"(?:=|;|,|\))", f.body))
                for wm in re.finditer(
                        r"(?<![\w.])([A-Za-z_]\w*)\s*"
                        r"(\[[^\]]*\]\s*)?(\+\+|--|\+=|-=|\*=|/=|%=|"
                        r"=(?![=>]))", f.body):
                    var = wm.group(1)
                    # Inherited sensitive state (e.g. trustedForwarder
                    # declared in a base contract) is not in this
                    # contract's state_vars; a write to a
                    # sensitive-named non-local, non-param variable
                    # is still a sensitive write (crosswise class).
                    if var in c.state_vars or (
                            _sensitive(var)
                            and var in _all_state_vars
                            and var not in _params
                            and var not in _locals):
                        f.writes.append((var, wm.start(),
                                         _sensitive(var)))
                for wm in re.finditer(r"\bdelete\s+([A-Za-z_]\w*)",
                                      f.body):
                    if wm.group(1) in c.state_vars:
                        f.writes.append((wm.group(1), wm.start(),
                                         _sensitive(wm.group(1))))
            f.writes.sort(key=lambda w: w[1])
            # external calls
            for cm in re.finditer(
                    r"\.(call|delegatecall|send)\s*(\{[^}]*\})?\s*\(", f.body):
                f.calls.append((cm.group(1), cm.start(),
                                cm.group(0)[:80]))
            # assembly sinks count as calls / sensitive writes too,
            # so CEI and paired-setter reasoning sees them
            for _bs, _be, _inner in _asm_blocks(f.body):
                for _op, _pos, _args in _asm_calls(_inner):
                    if _op in ("call", "delegatecall", "callcode"):
                        f.calls.append((_op, _bs + _pos, _op))
                    elif _op == "sstore" and _args:
                        _sm = re.fullmatch(
                            r"\(?\s*([A-Za-z_]\w*)\.slot\s*\)?",
                            _args[0].strip())
                        if _sm and _sm.group(1) in c.state_vars:
                            f.writes.append(
                                (_sm.group(1), _bs + _pos,
                                 _sensitive(_sm.group(1))))
            for cm in re.finditer(r"\.transfer\s*\(([^)]*)\)", f.body):
                if "," not in cm.group(1):  # ETH transfer, not ERC20
                    f.calls.append(("transfer", cm.start(),
                                    cm.group(0)[:80]))
            for cm in re.finditer(
                    r"\b[A-Z]\w*\s*\([^)]*\)\s*\.\s*\w+\s*\(|"
                    r"\.\s*(transferFrom|safeTransferFrom|safeTransfer|"
                    r"flashLoan|onERC721Received|onERC1155Received)\s*\(",
                    f.body):
                f.calls.append(("interface", cm.start(),
                                cm.group(0)[:80]))
            f.calls.sort(key=lambda x: x[1])
            # internal calls (one level): identifiers actually called
            called = set(re.findall(r"(?<![\w.])([A-Za-z_]\w*)\s*\(",
                                    f.body))
            # qualified base calls: L2GatewayToken._initialize(...)
            # (this.foo() is an EXTERNAL self-call: msg.sender
            # changes, so guards/writes must not propagate through it).
            # Phase C: a typed-receiver call (vault.mint(...)) is
            # likewise an EXTERNAL cross-contract call -- the
            # callee's guard must not propagate back and mark the
            # caller guarded (confused-deputy shape), nor its writes
            # count as the caller's. Only receivers that are contract
            # names in this source (qualified base/library calls) or
            # super count as internal.
            called |= {nm for recv, nm in re.findall(
                r"([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(", f.body)
                if recv in _contract_names or recv == "super"}
            _this_only = set(re.findall(
                r"this\s*\.\s*([A-Za-z_]\w*)\s*\(", f.body))
            called -= {nm for nm in _this_only
                       if not re.search(r"(?<![\w.])" + nm + r"\s*\(",
                                        f.body)}
            f.internal_calls = [nm for nm in called
                                if (nm in func_names
                                    or nm in _ALL_BY_NAME)
                                and nm != f.name]
    # Multi-level internal call graph: resolve edges, propagate guards
    # only through UNCONDITIONAL call sites (a guard helper called
    # inside `if (cond) { ... }` does not close the other paths),
    # propagate state writes through helpers (fee/role set inside an
    # internal helper is still written by the public caller), and
    # build a bounded transitive body for action detection.
    for c, f in all_funcs:
        f.reachable = _helpers(c, f)
    uncond = {id(f): _unconditional_calls(f.body)
              for _c, f in all_funcs}

    def _via_uncond(f, g):
        argcs = uncond[id(f)].get(g.name)
        if not argcs:
            return False
        pcount = len(_split_top(g.params))
        return pcount in argcs or pcount == 0

    changed = True
    while changed:
        _check_deadline()
        changed = False
        for _c, f in all_funcs:
            for g in f.reachable:
                if not _via_uncond(f, g):
                    continue
                if g.guarded and not f.guarded:
                    f.guarded = True; changed = True
                if g.non_reentrant and not f.non_reentrant:
                    f.non_reentrant = True; changed = True
    for _idx, (_c, f) in enumerate(all_funcs):
        if _idx % 512 == 511:
            _check_deadline()
        seen, writes, frontier = {id(f)}, list(f.writes), \
            list(f.reachable)
        while frontier:
            nxt = []
            for g in frontier:
                if id(g) in seen:
                    continue
                seen.add(id(g))
                writes.extend(g.writes)
                nxt.extend(g.reachable)
            frontier = nxt
        f.writes_all = writes
    max_depth = 2 if len(all_funcs) > 1500 else 6
    _body_cap = 8000 if len(all_funcs) > 1500 else 160000
    for _idx, (_c, f) in enumerate(all_funcs):
        if _idx % 512 == 511:
            _check_deadline()
        seen, parts, frontier = {id(f)}, [f.body], list(f.reachable)
        depth = 0
        while frontier and depth < max_depth:
            nxt = []
            for g in frontier:
                if id(g) in seen:
                    continue
                seen.add(id(g)); parts.append(g.body)
                nxt.extend(g.reachable)
            frontier, depth = nxt, depth + 1
        f.body_all = "\n".join(parts)[:_body_cap]
    return all_funcs


_BY_NAME = {}
_ALL_BY_NAME = {}


def _helpers(c, f):
    by_name = _BY_NAME.get(id(c))
    if by_name is None:
        by_name = {}
        for g in c.functions:
            by_name.setdefault(g.name, []).append(g)
        if len(_BY_NAME) > 64:
            _BY_NAME.clear()
        _BY_NAME[id(c)] = by_name
    out = []
    for nm in f.internal_calls:
        # same contract first, then base/other contracts in the source
        # (e.g. initialize() delegating to L2GatewayToken._initialize)
        out.extend(by_name.get(nm) or _ALL_BY_NAME.get(nm, []))
    return out


def _body_plus_helpers(c, f):
    return f.body_all or f.body



def _init_flag_state(body):
    """(checked, consumed) initializer-flag variables in body.
    A flag that is checked but never set does not stop re-calls
    (audit-4 cockroach: init flag tak di-set)."""
    checked, consumed = set(), set()
    for m in re.finditer(
            r"require\s*\(\s*!\s*([A-Za-z_]\w*)|"
            r"if\s*\(\s*([A-Za-z_]\w*)\s*\)\s*(?:\{\s*)?(revert|throw)|"
            r"require\s*\(\s*([A-Za-z_]\w*)\s*==\s*(false|0)\b|"
            r"require\s*\(\s*([A-Za-z_]\w*)\s*<\s*(\d+)", body):
        var = m.group(1) or m.group(2) or m.group(4) or m.group(6)
        if var and re.search(r"init|setup|configur|done|complete|"
                             r"version|bootstrapped", var, re.I):
            checked.add(var)
    for var in checked:
        if re.search(r"\b" + re.escape(var) +
                     r"\s*(\+\+|=\s*(true|[1-9]\d*)\b|\+=)", body):
            consumed.add(var)
    # require(owner == address(0)) + owner assigned = once-only
    for m in re.finditer(
            r"require\s*\(\s*([A-Za-z_]\w*)\s*==\s*address\s*\(\s*0\s*\)",
            body):
        var = m.group(1)
        if re.search(r"\b" + re.escape(var) + r"\s*=(?![=>])", body):
            checked.add(var)
            consumed.add(var)
    if re.search(r"AlreadyInitialized|ALREADY_INIT", body):
        checked.add("_already_init_error")
        if re.search(r"_initialized\s*=\s*true|initialized\s*=\s*true",
                     body):
            consumed.add("_already_init_error")
    return checked, consumed


def _oracle_checked(c, f):
    """True/False when a Chainlink read is reachable from f (directly
    or via a direct helper) and staleness is/isn't validated, with
    free variable names and helper validation recognised; None when
    no oracle read is reachable."""
    bodies = [f.body] + [g.body for g in f.reachable]
    joined = "\n".join(bodies)
    if "latestRoundData" not in joined:
        return None
    updated_vars = {"updatedAt"}
    for m in re.finditer(
            r"\(([^()]*)\)\s*=\s*[\w\.]+\.latestRoundData\s*\(", joined):
        parts = [p.strip() for p in m.group(1).split(",")]
        if len(parts) >= 4:
            ids = re.findall(r"[A-Za-z_]\w*", parts[3])
            if ids:
                updated_vars.add(ids[-1])
    # A bound so large it accepts ancient prices (e.g. 365 days)
    # is not a staleness check in any useful sense.
    for _bm in re.finditer(
            r"block\.timestamp\s*-\s*\w+\s*(?:<=|<)\s*"
            r"(\d[\d_]*)\s*(seconds?|minutes?|hours?|days?|weeks?)?"
            r"|\w+\s*\+\s*(\d[\d_]*)\s*"
            r"(seconds?|minutes?|hours?|days?|weeks?)?\s*(?:>=|>)\s*"
            r"block\.timestamp", joined):
        _num = int((_bm.group(1) or _bm.group(3)).replace("_", ""))
        _unit = (_bm.group(2) or _bm.group(4) or "seconds").rstrip("s")
        _mult = {"second": 1, "minute": 60, "hour": 3600,
                 "day": 86400, "week": 604800}[_unit]
        if _num * _mult > 7 * 86400:
            return False
    for var in updated_vars:
        v = re.escape(var)
        if re.search(r"block\.timestamp\s*-\s*" + v +
                     r"\s*(<=|<)|" + v +
                     r"\s*\+\s*\w+\s*(>=|>)\s*block\.timestamp|"
                     r"block\.timestamp\s*(<=|<)\s*" + v + r"\s*\+",
                     joined):
            return True
        # helper validation: _checkStale(ts) whose body compares its
        # parameter against block.timestamp
        for g in f.reachable:
            call = re.search(r"\b" + re.escape(g.name) +
                             r"\s*\(([^)]*)\)", f.body)
            if not call or not re.search(r"\b" + v + r"\b",
                                         call.group(1)):
                continue
            gparams = _sol_param_names(g.params)
            args = _split_top(call.group(1))
            for idx, arg in enumerate(args):
                if arg.strip() == var and idx < len(gparams):
                    gp = re.escape(gparams[idx])
                    if re.search(r"block\.timestamp\s*-\s*" + gp +
                                 r"|" + gp +
                                 r"\s*\+\s*\w+\s*(>=|>)\s*"
                                 r"block\.timestamp", g.body):
                        return True
    # named staleness helper called at all, body does the age check
    for g in f.reachable:
        if re.search(r"stale|validate.*price|check.*price|fresh",
                     g.name, re.I) and re.search(
                r"block\.timestamp\s*-", g.body) and re.search(
                r"\b" + re.escape(g.name) + r"\s*\(", f.body):
            return True
    return False


def _typed_params(f):
    """[(type, name)] for a function parameter list."""
    out = []
    for part in _split_top(f.params or ""):
        toks = part.strip().split()
        toks = [t for t in toks if t not in ("calldata", "memory",
                                             "storage", "indexed")]
        if len(toks) >= 2:
            out.append((toks[0], toks[-1]))
    return out


def _phase2_issues(c, f, body_all):
    """Phase-2 detectors (holdout 2026-12-31 misses): arbitrary call /
    third-party allowance spend, accounting invariant smells,
    permit-token confirmation, admin-named / config setters.
    Returns [(id, title, severity, confidence, why, fix)]."""
    issues = []
    if f.view or not f.public:
        return issues
    typed = _typed_params(f)
    params = [n for _t, n in typed]
    addr_params = [n for t, n in typed if t.startswith("address")]
    bytes_params = [n for t, n in typed if t.startswith("bytes")]
    # locals derived from parameters (route = routes[i] etc.)
    derived = set(params)
    for m in re.finditer(r"\b(?:address|bytes|uint\d*|var)?\s*"
                         r"([A-Za-z_]\w*)\s*=\s*([^;]+);", body_all):
        if any(re.search(r"\b" + re.escape(p) + r"\b", m.group(2))
               for p in params):
            derived.add(m.group(1))
    for m in re.finditer(r"\(([^()]{0,400})\)\s*=\s*\(([^;]{0,400})\);",
                         body_all):
        if any(re.search(r"\b" + re.escape(p) + r"\b", m.group(2))
               for p in derived):
            for tok in re.findall(r"[A-Za-z_]\w*", m.group(1)):
                if tok not in ("address", "bytes", "memory", "calldata",
                               "uint256", "uint", "bool"):
                    derived.add(tok)
    sig_checked = bool(re.search(
        r"ecrecover\s*\(|ECDSA\.recover|tryRecover|_hashTypedData",
        body_all))

    # ---- arbitrary external call: caller-chosen target + calldata.
    # BeefyZap/BankrollStackPlus class: a crafted route executes
    # token.transferFrom(victim, attacker, amt) spending allowances
    # granted to this contract. Guarded executors and fixed-target
    # calls with hardcoded selectors are the safe shapes.
    if not f.guarded:
        for m in re.finditer(
                r"([A-Za-z_]\w*(?:\s*\[[^\]]+\])?(?:\s*\.\s*\w+)?)"
                r"\s*\.\s*call\s*(?:\{[^}]*\})?\s*\(\s*"
                r"([A-Za-z_]\w*(?:\s*\[[^\]]+\])?(?:\s*\.\s*\w+)?)",
                body_all):
            recv, data = m.group(1), m.group(2)
            recv_base = re.match(r"[A-Za-z_]\w*", recv).group(0)
            data_base = re.match(r"[A-Za-z_]\w*", data).group(0)
            if recv_base in ("msg", "address", "payable"):
                continue
            if recv_base in c.state_vars and recv_base not in derived:
                continue  # fixed stored target
            if recv_base in derived and data_base in derived:
                if re.search(r"require\s*\(\s*\w+\s*\[\s*" +
                             re.escape(recv_base) +
                             r"(?:\s*\.\s*\w+)?\s*\]|"
                             r"require\s*\(\s*" +
                             re.escape(recv_base) +
                             r"(?:\s*\.\s*\w+)?\s*==\s*[A-Za-z_]\w*|"
                             r"require\s*\(\s*[A-Za-z_]\w*\s*==\s*" +
                             re.escape(recv_base) +
                             r"(?:\s*\.\s*\w+)?\b", body_all):
                    continue  # allowlisted / pinned target (a
                    # denylist revert on specific targets does not
                    # count: BeefyZap blocked permit2/tokenManager
                    # and was still drained via other targets)
                sev = "critical"
                issues.append((
                    "deep-arbitrary-call",
                    f"Deep audit: {f.name}() executes a caller-chosen "
                    f"call (target '{recv_base}', calldata "
                    f"'{data_base}') without access control",
                    sev, "medium",
                    "Phase-2 check: both the call target and the "
                    "calldata come from caller-supplied parameters "
                    "(directly or via a route/step array), so anyone "
                    "can make this contract call e.g. "
                    "token.transferFrom(victim, attacker, amount) and "
                    "spend allowances users granted to this contract "
                    "(BeefyZap/BankrollStackPlus exploit class).",
                    "// Allowlist targets+selectors, or bind execution "
                    "to msg.sender's own funds:\n"
                    "require(allowedTarget[target], \"target\");\n"
                    "// and never execute transferFrom with a "
                    "caller-chosen 'from'."))
                break

    # ---- third-party allowance spend: transferFrom(param, ...)
    # where 'from' is not bound to msg.sender and no signature
    # authorizes it. migrateStake/buyFor class.
    if not f.guarded and not sig_checked and f.name != "transferFrom":
        for m in re.finditer(
                r"\.\s*(?:safe)?[Tt]ransferFrom\s*\(\s*([A-Za-z_]\w*)\s*,\s*"
                r"(msg\.sender|address\s*\(\s*this\s*\)|"
                r"[A-Za-z_]\w*)",
                body_all):
            frm, to = m.group(1), m.group(2).replace(" ", "")
            if frm not in params:
                continue
            if re.search(r"\b" + re.escape(frm) +
                         r"\s*==\s*msg\.sender|msg\.sender\s*==\s*" +
                         re.escape(frm), body_all):
                continue
            if to in ("msg.sender", "address(this)") or to in params:
                issues.append((
                    "deep-allowance-spend-third-party",
                    f"Deep audit: {f.name}() spends transferFrom "
                    f"allowance of caller-chosen '{frm}'",
                    "high", "medium",
                    "Phase-2 check: the 'from' account is a parameter "
                    "never bound to msg.sender and no signature "
                    "authorizes the spend, so anyone can pull tokens "
                    "from any account that approved this contract, "
                    "to themselves or a chosen recipient "
                    "(migrateStake/buyFor exploit class).",
                    "require(from == msg.sender, \"own funds only\");\n"
                    "// or verify a signature by 'from' over "
                    "(to, amount, nonce, deadline)."))
                break

    # ---- admin-named / config setter without guard.
    # buyBYAdmin, setTrustedForwarder, set(address) class: the name
    # or shape says privileged, the guard is absent.
    writes_state = [v for v, _p, _cat in f.writes_all]
    moves_value = bool(re.search(
        r"\.\s*(transfer|transferFrom|call)\s*\(|_mint\s*\(|_burn\s*\(",
        body_all))
    if not f.guarded and f.name != "constructor":
        admin_named = bool(re.search(
            r"admin|owner|trusted|forwarder", f.name, re.I)) and \
            not re.match(r"transferOwnership|renounceOwnership|"
                         r"owner$|isAdmin|isOwner", f.name)
        if admin_named and (writes_state or moves_value) and not any(
                cat for _v, _p, cat in f.writes_all):
            issues.append((
                "deep-admin-function-unguarded",
                f"Deep audit: {f.name}() is admin-named but has no "
                "access control",
                "high", "medium",
                "Phase-2 check: the function name signals a "
                "privileged operation and it writes state or moves "
                "value, yet no owner/role guard binds the caller "
                "(buyBYAdmin/setTrustedForwarder exploit class).",
                f"function {f.name}(...) external onlyOwner "
                "{ ... }"))
        elif re.match(r"set[A-Z_]|set$", f.name) and writes_state \
                and f.name not in ("setApprovalForAll",):
            # scalar config write from a parameter, not own-keyed
            # mapping state (balances[msg.sender] style is user state)
            scalar = [v for v in writes_state
                      if not re.search(
                          re.escape(v) + r"\s*\[\s*msg\.sender\s*\]",
                          body_all)]
            param_written = any(
                re.search(r"\b" + re.escape(v) + r"\b\s*=\s*[^;]*\b" +
                          re.escape(p) + r"\b", body_all)
                for v in scalar for p in params)
            already = any(cat for _v, _p, cat in f.writes_all)
            if scalar and param_written and not already:
                issues.append((
                    "deep-config-setter-unguarded",
                    f"Deep audit: {f.name}() sets config state "
                    f"'{scalar[0]}' from a parameter without access "
                    "control",
                    "high", "medium",
                    "Phase-2 check: a public setter writes contract "
                    "configuration straight from a caller parameter "
                    "with no owner/role guard, so anyone can "
                    "reconfigure the contract (set(address) presale "
                    "exploit class).",
                    f"function {f.name}(...) external onlyOwner "
                    "{ ... }"))

    # ---- accounting invariant smells.
    is_deposit = bool(re.match(r"deposit|mint|stake|buy", f.name))
    is_exit = bool(re.match(r"withdraw|redeem|exit|unstake|sell",
                            f.name))
    share_math = bool(re.search(
        r"totalSupply\s*\(\s*\)|totalSupply\b|totalShares|"
        r"convertToShares|previewDeposit", body_all))
    balance_assets = bool(re.search(
        r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)|"
        r"address\s*\(\s*this\s*\)\s*\.\s*balance", body_all))
    virtual_offset = bool(re.search(
        r"_decimalsOffset|virtualShares|virtualAssets|"
        r"MINIMUM_LIQUIDITY|0x000000000000000000000000000000000000dEaD|"
        r"deadShares|totalSupply\s*\(\s*\)\s*\+\s*1\b|"
        r"totalAssets\s*\(\s*\)\s*\+\s*1\b", body_all))
    if is_deposit and share_math and balance_assets \
            and not virtual_offset:
        issues.append((
            "deep-vault-share-inflation",
            f"Deep audit: {f.name}() prices shares off live balance "
            "with no virtual offset / dead shares",
            "high", "medium",
            "Phase-2 check: share issuance divides by a "
            "balance-derived total (donation-sensitive) with no "
            "virtual shares/assets offset or minimum-liquidity "
            "burn, so a first depositor can donate to inflate the "
            "share price and steal later deposits (ERC4626 "
            "inflation class).",
            "// OpenZeppelin ERC4626 virtual offset:\n"
            "function _decimalsOffset() internal pure override "
            "returns (uint8) { return 6; }\n"
            "// or burn MINIMUM_LIQUIDITY shares on first deposit."))
    elif balance_assets and share_math and (is_deposit or is_exit) \
            and re.search(r"totalAssets|sharePrice|pricePerShare|"
                          r"exchangeRate", body_all):
        issues.append((
            "deep-balance-based-accounting",
            f"Deep audit: {f.name}() derives share value from "
            "token.balanceOf(address(this))",
            "medium", "medium",
            "Phase-2 check: valuation reads the live token balance "
            "instead of an internal ledger, so direct donations / "
            "fee-on-transfer / rebasing change the share price "
            "without any deposit (balance-vs-ledger accounting "
            "class).",
            "// Track totalAssets in internal state updated only "
            "by deposit/withdraw paths."))
    if is_exit and moves_value:
        burns = bool(re.search(
            r"_burn\s*\(|totalShares\s*-=|totalSupply\s*-=|"
            r"shares\s*\[\s*msg\.sender\s*\]\s*-=|"
            r"\w+\s*\[\s*msg\.sender\s*\]\s*-=|"
            r"\w+\s*\[\s*msg\.sender\s*\]\s*=\s*0\b", body_all))
        if not burns and re.search(
                r"shares|stake|investment|deposit",
                body_all + " " + " ".join(c.state_vars), re.I):
            issues.append((
                "deep-withdraw-no-share-burn",
                f"Deep audit: {f.name}() pays out without burning/"
                "decrementing shares",
                "high", "medium",
                "Phase-2 check: the exit path transfers assets out "
                "but never burns shares or decrements the caller's "
                "share/stake balance, so the same position can be "
                "withdrawn repeatedly (withdrawInvestment "
                "exploit class).",
                "// Burn/decrement shares BEFORE paying out (CEI):\n"
                "_burn(msg.sender, shares);"))
    if is_exit and re.search(
            r"mulDivUp|ceilDiv|Math\.ceil|"
            r"\(\s*\w+\s*\+\s*\w+\s*-\s*1\s*\)\s*/", body_all):
        issues.append((
            "deep-rounding-favors-exiter",
            f"Deep audit: {f.name}() rounds payout up in the "
            "exiter's favour",
            "medium", "low",
            "Phase-2 check: exit math rounds up (ceil division / "
            "mulDivUp) on the amount paid out; repeated small "
            "exits can extract more than the position is worth "
            "(rounding-direction class). Vaults must round "
            "against the user on both entry and exit.",
            "// Round down on withdraw/redeem, up on "
            "deposit/mint (ERC4626 convention)."))
    if re.search(r"get_virtual_price|getVirtualPrice", body_all) \
            and (is_deposit or is_exit or re.search(
                r"price|value|worth", f.name, re.I)):
        issues.append((
            "deep-virtual-price-valuation",
            f"Deep audit: {f.name}() values assets via Curve "
            "get_virtual_price",
            "high", "medium",
            "Phase-2 check: virtual price is manipulable within "
            "a transaction (pool imbalance / read-only "
            "reentrancy during remove_liquidity), so using it to "
            "price deposits/withdrawals lets an attacker mint or "
            "redeem at a forced rate (Yearn yDAI class).",
            "// Use a manipulation-resistant oracle (TWAP / "
            "Chainlink) and guard read-only reentrancy."))
    if re.match(r"_?transfer", f.name) and re.search(
            r"_burn\s*\(", body_all) and re.search(
            r"pair|pool|sync\s*\(", body_all):
        issues.append((
            "deep-burn-on-transfer-sync",
            f"Deep audit: {f.name}() burns on transfer toward the "
            "pair/pool",
            "medium", "medium",
            "Phase-2 check: transfers burn tokens while the pair "
            "reserves still count them; a sync()/skim() after the "
            "burn reprices the pool in the attacker's favour "
            "(FPC burn-sync exploit class).",
            "// Do not burn on pair transfers; if deflationary, "
            "exclude the pair and document reserve effects."))

    # ---- permit token not confirmed (Anyswap class): caller picks
    # the token, router trusts its permit() success, then pulls.
    if re.search(r"\.\s*permit\s*\(", body_all) and re.search(
            r"[Tt]ransferFrom\s*\(", body_all):
        for m in re.finditer(
                r"(?:[A-Za-z_]\w*\s*\(\s*)?([A-Za-z_]\w*)"
                r"(?:\s*\))?\s*\.\s*permit\s*\(",
                body_all):
            tok = m.group(1)
            if tok in derived and tok not in c.state_vars:
                confirmed = bool(re.search(
                    r"\b" + re.escape(tok) +
                    r"\s*==\s*[A-Za-z_]\w*|[A-Za-z_]\w*\s*==\s*" +
                    re.escape(tok) + r"\b|allowed\w*\s*\[\s*" +
                    re.escape(tok) + r"\s*\]", body_all))
                if not confirmed:
                    issues.append((
                        "deep-permit-token-not-confirmed",
                        f"Deep audit: {f.name}() trusts permit() on "
                        f"caller-chosen token '{tok}'",
                        "critical", "medium",
                        "Phase-2 check: the token address is a "
                        "parameter and its permit() success is "
                        "trusted before transferFrom, without "
                        "confirming it is the expected token — a "
                        "fake token whose permit always succeeds "
                        "lets the caller pull the real asset "
                        "(Anyswap permit exploit class).",
                        "require(token == expectedToken, \"token\");\n"
                        "// verify permit on the real token contract "
                        "only."))
                break

    # ---- signature domain gap: hash built in-function with no
    # chainId / verifyingContract / domain separator binding.
    if sig_checked and re.search(r"keccak256\s*\(", body_all) \
            and moves_value and not re.search(
                r"DOMAIN_SEPARATOR|domainSeparator|chainid|chainId|"
                r"address\s*\(\s*this\s*\)|_hashTypedDataV4|"
                r"EIP712", body_all):
        issues.append((
            "deep-signature-no-domain",
            f"Deep audit: {f.name}() signed hash binds no domain "
            "(chainId / verifying contract)",
            "medium", "low",
            "Phase-2 check: the recovered signature's hash is "
            "built without an EIP-712 domain separator, chainId, "
            "or this contract's address, so a signature is "
            "replayable across chains and sibling deployments.",
            "bytes32 digest = _hashTypedDataV4(keccak256(abi.encode"
            "(TYPEHASH, ...)));  // EIP-712 domain binds chainId + "
            "verifyingContract"))
    return issues



def _phase3_issues(c, f, body_all):
    """Phase-3 detectors (fresh holdout 2026-12-31): view-function
    LP/live-balance oracles + latestAnswer staleness (Sentiment/
    Sturdy A-grade misses — phase-2 skipped view functions), and
    ERC777/callback-token transfer before accounting writes
    (LendfMe). Returns [(id,title,sev,conf,why,fix)]."""
    issues = []
    if not f.public:
        return issues
    price_ctx = bool(re.search(r"price|oracle|value|rate|worth",
                               f.name + " " + c.name, re.I))
    # LP price from live pool balances / invariant / totalSupply:
    # read-only reentrancy + flash-loan imbalance move it intra-tx.
    if price_ctx and re.search(
            r"getPoolTokens|getReserves|getNormalizedWeights|"
            r"invariant", body_all) and re.search(
            r"balances|totalSupply|weights", body_all):
        issues.append((
            "deep-lp-live-balance-oracle",
            f"Deep audit: {f.name}() prices LP tokens from live "
            "pool balances (read-only reentrancy surface)",
            "high", "medium",
            "Phase-3 check: LP valuation reads live pool balances/"
            "invariant and totalSupply with no reentrancy/lock "
            "check on the pool/vault, so during a pool exit the "
            "balances are mid-update and the price is wrong "
            "(Balancer read-only reentrancy, Sentiment class); a "
            "flash-loan imbalance moves it the same way.",
            "// Check the vault/pool reentrancy lock (e.g. Balancer "
            "Vault getReentrancyState / managed-pool guard) or use "
            "a TWAP/Chainlink price; never price from live "
            "balances alone."))
    elif price_ctx and re.search(
            r"get_virtual_price|getVirtualPrice|getRate\s*\(|"
            r"exchangeRate\s*\(|pricePerShare\s*\(", body_all):
        issues.append((
            "deep-virtual-price-valuation",
            f"Deep audit: {f.name}() values assets via virtual "
            "price / exchange rate",
            "high", "medium",
            "Phase-3 check: virtual price / exchange rate is "
            "manipulable within a transaction (pool imbalance, "
            "donation, read-only reentrancy during liquidity "
            "removal), so pricing deposits/borrows/liquidations "
            "from it lets an attacker transact at a forced rate "
            "(Curve/Balancer LP oracle class).",
            "// Use a manipulation-resistant oracle (TWAP / "
            "Chainlink with staleness) and guard read-only "
            "reentrancy."))
    if re.search(r"\.latestAnswer\s*\(", f.body or ""):
        issues.append((
            "deep-latest-answer-no-staleness",
            f"Deep audit: {f.name}() uses latestAnswer() with no "
            "staleness check",
            "high", "medium",
            "Phase-3 check: latestAnswer() returns a price with "
            "no updatedAt, so a stale/halted feed is trusted "
            "indefinitely for valuation (Sturdy oracle class).",
            "// Use latestRoundData() and require price > 0, "
            "answeredInRound >= roundId and "
            "block.timestamp - updatedAt <= heartbeat."))
    # ERC777/callback token: transfer before accounting writes.
    if not f.view and not f.non_reentrant and re.match(
            r"supply|withdraw|borrow|repay|deposit|redeem|stake|"
            r"unstake|liquidate", f.name):
        body = f.body or ""
        tm = re.search(
            r"doTransferIn\s*\(|doTransferOut\s*\(|"
            r"\.(?:safe)?[Tt]ransferFrom\s*\(|"
            r"\.(?:safe)?[Tt]ransfer\s*\([^)]*,", body)
        if tm:
            after = body[tm.end():]
            acct = re.search(
                r"\b(principal|totalSupply|totalBorrows|"
                r"supplyBalances|borrowBalances|balances|shares|"
                r"totalShares)\b[^;\n]{0,80}(?:\+=|-=|=(?![=>]))",
                after)
            if acct:
                issues.append((
                    "deep-erc777-hook-reentrancy",
                    f"Deep audit: {f.name}() transfers tokens "
                    "before updating accounting (ERC777 hook "
                    "reentrancy)",
                    "high", "medium",
                    "Phase-3 check: the token transfer (which "
                    "fires ERC777 tokensReceived / callback hooks "
                    "for hook-capable assets) runs before "
                    "principal/totalSupply/balance accounting is "
                    "written, with no nonReentrant guard, so the "
                    "hook can re-enter against stale accounting "
                    "(LendfMe imBTC class).",
                    "// CEI + nonReentrant: write principal/"
                    "totalSupply/balances first, then transfer; "
                    "or guard the whole market entry."))
    return issues


def _phase5_issues(c, f, body_all):
    """Phase-5 detectors (fresh logic/accounting holdout
    2026-12-31, point 5): solvency check after payout /
    emergencyWithdraw without solvency, Aave-fork liquidity-index
    inflation + rayDiv rounding, pseudo-pool share conversion,
    epoch claim without claimed-marking, unvalidated caller-chosen
    market/oToken in liquidation, same-token swap aliasing,
    rebalance/shift without slippage bound, unbounded fee
    multiplier in unchecked math, internal-vs-live reserve
    mismatch on liquidity removal.
    Returns [(id,title,sev,conf,why,fix)]."""
    issues = []
    if f.view or not f.public:
        return issues
    body = f.body or ""
    typed = _typed_params(f)
    params = [n for _t, n in typed]
    addr_params = [n for t, n in typed if t.startswith("address")]
    moves_value = bool(re.search(
        r"\.\s*(safeTransfer|transfer|transferFrom|call)\s*\(|"
        r"safeTransfer\w*\s*\(|_mint\s*\(", body_all))

    # ---- solvency/health check AFTER payout (Platypus class):
    # collateral leaves and the user record is zeroed before
    # isSolvent() runs, so the check reads post-withdraw state.
    if re.match(r"emergencyWithdraw|withdraw|redeem|unstake|"
                r"removeLiquidity|exit", f.name):
        pay = re.search(
            r"\.\s*(safeTransfer|transfer)\s*\(|"
            r"safeTransfer\w*\s*\(", body)
        solv = re.search(
            r"isSolvent|solvency|healthFactor|getAccountLiquidity|"
            r"shortfall|isHealthy|checkSolvency", body)
        if pay and solv and solv.start() > pay.start():
            issues.append((
                "deep-solvency-check-after-payout",
                f"Deep audit: {f.name}() pays out collateral "
                "before the solvency/health check runs",
                "high", "medium",
                "Phase-5 check: the transfer out (and usually the "
                "zeroing of the user's staked amount) happens "
                "before isSolvent/healthFactor is evaluated, so "
                "the check reads post-withdraw accounting and "
                "debt can be left unbacked (Platypus "
                "emergencyWithdraw exploit class).",
                "// Check solvency on the POST-withdraw position "
                "BEFORE transferring:\n"
                "require(treasure.isSolventAfter(msg.sender, "
                "amount), \"insolvent\");\n"
                "// then update accounting, then transfer."))
        elif re.match(r"emergencyWithdraw", f.name) and moves_value \
                and not solv and re.search(
                    r"debt|borrow|solvent|collateral|treasure",
                    body_all + " " + " ".join(c.state_vars), re.I):
            issues.append((
                "deep-emergency-withdraw-no-solvency",
                f"Deep audit: {f.name}() withdraws collateral "
                "with no solvency/debt check",
                "high", "medium",
                "Phase-5 check: emergencyWithdraw returns staked "
                "collateral in a contract that also tracks "
                "debt/borrowing, but never checks solvency, so "
                "borrowed funds stay while the collateral leaves "
                "(Platypus exploit class).",
                "require(isSolvent(msg.sender), \"debt "
                "outstanding\");  // before paying out"))

    # ---- Aave-fork liquidity-index inflation + rounding
    # (Hopelend/MahaLend/Radiant class): index cumulates by
    # amount/totalLiquidity; in a near-empty reserve a donation /
    # flash-loan deposit inflates the index and rayDiv truncation
    # burns fewer scaled receipts than the value withdrawn.
    _cumulate_helpers = _ALL_BY_NAME.get(
        "cumulateToLiquidityIndex", [])
    _index_shape = bool(re.search(
        r"cumulateToLiquidityIndex|liquidityIndex\s*=[^;]*"
        r"rayDiv\s*\(|rayDiv\s*\([^)]*totalLiquidity",
        body_all)) or bool(
        _cumulate_helpers and re.search(
            r"Logic\.execute|executeSupply|executeWithdraw|"
            r"executeBorrow|executeFlashLoan", body_all))
    if re.match(r"supply|withdraw|borrow|repay|flashLoan|deposit|"
                r"mint|burn|liquidate", f.name) and _index_shape \
            and not re.search(
            r"MINIMUM_LIQUIDITY|minimumLiquidity|deadShares|"
            r"seedLiquidity|virtualShares|_decimalsOffset",
            body_all + " ".join(g.body or ""
                                 for g in _cumulate_helpers)):
        issues.append((
            "deep-liquidity-index-inflation",
            f"Deep audit: {f.name}() cumulates the liquidity "
            "index by amount/totalLiquidity with no "
            "minimum-liquidity / dead-share guard",
            "medium", "medium",
            "Phase-5 check: Aave-style index accounting "
            "((amount/totalLiquidity)+1)*liquidityIndex with "
            "rayDiv truncation is donation/flash-loan inflatable "
            "in a near-empty reserve: the index explodes, scaled "
            "receipts burn for more than they cost, and borrows "
            "pass against inflated collateral (Hopelend/"
            "MahaLend/Radiant empty-market class).",
            "// Seed every reserve with dead shares / minimum "
            "liquidity that can never be withdrawn, enforce a "
            "supply cap + minimum first deposit, and round "
            "scaled burns UP (rayDivUp)."))

    # ---- pseudo-pool share conversion (Wise Lending class):
    # shares = totalDepositShares * amount / pseudoTotalPool with
    # a 1-wei seed and token-amount solvency checks.
    if re.match(r"deposit|withdraw|borrow|redeem|mint", f.name) \
            and re.search(r"totalDepositShares|totalShares",
                          body_all) and re.search(
            r"pseudoTotalPool|pseudoTotal|totalPool\b", body_all) \
            and not re.search(
                r"_decimalsOffset|virtualShares|MINIMUM_LIQUIDITY|"
                r"deadShares", body_all):
        issues.append((
            "deep-pseudo-pool-share-inflation",
            f"Deep audit: {f.name}() converts amount<->shares "
            "via totalDepositShares/pseudoTotalPool with no "
            "virtual offset",
            "medium", "medium",
            "Phase-5 check: share price is the ratio of two "
            "internal counters seeded near zero; deposit/withdraw "
            "rounding (+1 share) plus donation inflates the "
            "ratio until one share claims the pool, while "
            "solvency checks in token amounts miss the share "
            "rounding (Wise Lending exploit class).",
            "// Virtual shares/assets offset (ERC4626 "
            "_decimalsOffset), minimum first deposit burned to "
            "dead address, and solvency checks computed in "
            "shares, rounding against the user."))

    # ---- epoch/period claim without claimed-marking (Level
    # Finance class): same epoch claimed repeatedly.
    if re.match(r"claim", f.name) and moves_value and re.search(
            r"epoch|period|round", f.params, re.I) and not re.search(
            r"claimed\s*\[[^\]]+\](\s*\[[^\]]+\])?\s*=\s*true|"
            r"alreadyClaimed|isClaimed|hasClaimed|"
            r"require\s*\(\s*!\s*\w*[Cc]laimed", body_all):
        issues.append((
            "deep-claim-epoch-not-marked",
            f"Deep audit: {f.name}() pays an epoch/period claim "
            "without marking it claimed",
            "high", "medium",
            "Phase-5 check: the claim takes an epoch/period id "
            "and pays out, but nothing records that epoch as "
            "claimed for the caller, so the same epoch can be "
            "submitted repeatedly (Level Finance claimMultiple "
            "exploit class).",
            "require(!claimed[epoch][msg.sender], \"claimed\");\n"
            "claimed[epoch][msg.sender] = true;  // before paying"))

    # ---- unvalidated caller-chosen market/oToken in liquidation
    # (OnyxDAO class): fake oToken/underlying accounting is
    # trusted to seize real collateral.
    if re.match(r"liquidate|seize|redeem|borrow", f.name):
        for p in addr_params:
            if not re.search(r"oToken|market|pool|collateral|"
                             r"underlying|vault", p, re.I):
                continue
            pp = re.escape(p)
            trusts = bool(re.search(
                r"\b\w+\s*\(\s*" + pp + r"\s*\)\s*\.\s*"
                r"(underlying|borrowBalance\w*|liquidateBorrow|"
                r"mint|redeem|getAccountSnapshot|exchangeRate\w*)",
                body_all))
            validated = bool(re.search(
                r"isListed|markets\s*\[\s*" + pp + r"\s*\]|"
                r"isMarket\s*\(\s*" + pp + r"|allowed\w*\s*\[\s*"
                + pp + r"\s*\]|require\s*\([^;]*\b" + pp +
                r"\s*==|require\s*\([^;]*==\s*" + pp + r"\b",
                body_all))
            if trusts and not validated:
                issues.append((
                    "deep-unvalidated-market-token",
                    f"Deep audit: {f.name}() trusts caller-chosen "
                    f"market/token '{p}' without an allowlist/"
                    "listed check",
                    "high", "medium",
                    "Phase-5 check: liquidation/seize accounting "
                    "(underlying(), borrowBalance, liquidateBorrow, "
                    "mint/redeem) is read from a caller-supplied "
                    "contract that is never checked against the "
                    "comptroller's listed markets, so a fake "
                    "oToken/underlying can fabricate debt repaid "
                    "and seize real collateral (OnyxDAO class).",
                    "require(comptroller.markets(oToken).isListed,"
                    " \"unlisted market\");\n"
                    "// validate BOTH collateral and repay markets "
                    "before trusting their accounting."))
                break

    # ---- same-token swap aliasing (CometDEX class, general):
    # tokenIn == tokenOut overwrites the same reserve record.
    if re.match(r"swap|exchange|trade", f.name):
        ins = [p for p in params if re.search(
            r"tokenIn|assetIn|fromToken|inputToken|token0In", p)]
        outs = [p for p in params if re.search(
            r"tokenOut|assetOut|toToken|outputToken|token1Out", p)]
        if ins and outs:
            a, b = re.escape(ins[0]), re.escape(outs[0])
            distinct = bool(re.search(
                r"\b" + a + r"\s*!=\s*" + b + r"\b|\b" + b +
                r"\s*!=\s*" + a + r"\b", body_all))
            writes_both = bool(re.search(
                r"\w+\s*\[\s*" + a + r"\s*\][^;]*=[^;]*;[^}]*"
                r"\w+\s*\[\s*" + b + r"\s*\][^;]*=", body_all,
                re.S)) or bool(re.search(
                r"reserve|balance", body_all, re.I))
            if not distinct and writes_both and moves_value:
                issues.append((
                    "deep-same-token-swap-alias",
                    f"Deep audit: {f.name}() never checks "
                    f"{ins[0]} != {outs[0]} (aliased reserve "
                    "record overwrite)",
                    "medium", "medium",
                    "Phase-5 check: swap accounting writes reserve/"
                    "balance records keyed by both tokens; with "
                    "tokenIn == tokenOut the second write "
                    "overwrites the first and understates the "
                    "reserve, letting later swaps drain the pool "
                    "(CometDEX same-token class).",
                    f"require({ins[0]} != {outs[0]}, "
                    "\"same token\");"))

    # ---- rebalance/shift at spot price, no slippage bound
    # (Jimbo class): anyone can trigger protocol liquidity
    # deployment into a flash-loan-manipulated pool.
    if re.match(r"shift|rebalance|reset|reinvest|compound", f.name) \
            and not f.guarded and re.search(
                r"getActiveId|getReserves|slot0|activeBin|"
                r"addLiquidity|removeLiquidity", body_all) \
            and not re.search(
                # amount-min slippage alone does not bound the
                # PRICE the rebalance executes at (Jimbo had 1%
                # amount slippage and was still drained)
                r"priceDeviation|maxDeviation|twap|TWAP|"
                r"oraclePrice|priceOracle", body_all, re.I):
        issues.append((
            "deep-rebalance-no-slippage",
            f"Deep audit: {f.name}() rebalances protocol "
            "liquidity at spot pool price with no slippage/"
            "deviation bound",
            "medium", "medium",
            "Phase-5 check: a public shift/rebalance moves "
            "protocol funds into pool bins/ranges priced by the "
            "spot active bin/reserves, with no slippage, "
            "price-deviation or TWAP check, so a flash-loan "
            "price push makes the protocol deploy at the "
            "attacker's price (Jimbo shift() exploit class).",
            "// Bound execution: require spot within X% of TWAP/"
            "oracle and min amounts out; or gate the trigger "
            "behind a keeper + deviation check."))

    # ---- unbounded fee multiplier in unchecked math (Velocore
    # class): effectiveFee > 100% underflows growth accounting.
    if re.search(r"feeMultiplier|effectiveFee", body_all) \
            and "unchecked" in body_all and not re.search(
                r"effectiveFee\w*\s*(<=|<)\s*(1e9|100|1_000_000_000)|"
                r"require\s*\([^;]*fee\w*\s*(<=|<)", body_all, re.I):
        issues.append((
            "deep-fee-multiplier-unbounded",
            f"Deep audit: {f.name}() fee multiplier/effective "
            "fee has no upper bound inside unchecked math",
            "medium", "medium",
            "Phase-5 check: a feeMultiplier that grows per "
            "withdrawal feeds effectiveFee with no cap; past "
            "100% the unchecked growth subtraction underflows "
            "and a withdrawal is accounted as a huge deposit/"
            "LP mint (Velocore exploit class).",
            "require(effectiveFee1e9 <= 1e9, \"fee > 100%\");\n"
            "// cap feeMultiplier and keep fee math checked."))

    # ---- internal-vs-live reserve mismatch on liquidity removal
    # (ElasticSwap class): payout from live balanceOf while
    # internal reserve accounting tracks a different number.
    if re.match(r"removeLiquidity|burn|redeem|withdraw", f.name) \
            and re.search(r"balanceOf\s*\(\s*address\s*\(\s*this",
                          body) and re.search(
                r"internalBalances|internalReserve|kLast",
                body_all):
        issues.append((
            "deep-internal-live-balance-mismatch",
            f"Deep audit: {f.name}() pays liquidity out from "
            "live token balance while internal reserve "
            "accounting tracks a different total",
            "high", "medium",
            "Phase-5 check: add-liquidity uses internal "
            "constant-K accounting but removal computes payout "
            "from IERC20.balanceOf(address(this)); donating/"
            "transferring tokens in before removing returns "
            "more than the internal accounting owes "
            "(ElasticSwap exploit class).",
            "// Compute removal payout from the SAME internal "
            "reserve accounting used on deposit (or sync "
            "internal reserves to balances before pricing, "
            "with skim of excess)."))
    return issues

_ACCT_VAR = re.compile(
    r"balance|share|total|reserve|debt|collateral|liquidity|pool|"
    r"credit|stake|supply|index|price|amount|claim|reward|owed|"
    r"deposit|borrow|principal|asset|fee|nonce|lock|order|position|"
    r"health|solvency|accounting|ledger|vault|treasury", re.I)


def _phase6_derived(f, body_all):
    """Parameter names + locals derived from parameters (incl.
    struct-field extraction: `address t = data.callTo;`)."""
    typed = _typed_params(f)
    params = [n for _t, n in typed]
    derived = set(params)
    for _ in range(3):
        grew = False
        for m in re.finditer(
                r"(?:^|[;{}])\s*(?:address|bytes\w*|uint\d*|int\d*|"
                r"bool|var|[A-Z]\w*)?\s*(?:payable\s+)?"
                r"([A-Za-z_]\w*)\s*=\s*([^;]+);", body_all):
            if m.group(1) not in derived and any(
                    re.search(r"\b" + re.escape(p) + r"\b",
                              m.group(2)) for p in list(derived)):
                derived.add(m.group(1)); grew = True
        if not grew:
            break
    return typed, params, derived


def _phase6_allowlisted(body_all, base):
    b = re.escape(base)
    return bool(re.search(
        r"\b(?:allowed|allowlist|whitelist|approved|isAllowed|"
        r"isApproved|registered|isFacet|facets|targets|routers|"
        r"dexes|exchanges)\w*\s*(?:\[[^\]]*\]\s*)?\[\s*" + b +
        r"(?:\s*\.\s*\w+)?\s*\]|"
        r"require\s*\([^;]*\b" + b + r"(?:\s*\.\s*\w+)?\s*==\s*"
        r"(?!\s*address\s*\(\s*0)[A-Za-z_]\w*|"
        r"require\s*\([^;]*(?<!\w)[A-Za-z_]\w*\s*==\s*" + b +
        r"(?:\s*\.\s*\w+)?\b|"
        r"\b(?:isAllowed|isApproved|isWhitelisted|isRegistered|"
        r"isFacet)\w*\s*\(\s*" + b + r"\b|"
        r"\b" + b + r"(?:\s*\.\s*\w+)?\.codehash\s*==", body_all))


def _phase6_issues(c, f, body_all):
    """Phase-6 detectors (fresh holdout #6 miss classes, general
    shapes only): state write after an outbound/callback external
    call incl. cross-function shared state, claim amount unbound by
    proof/signature/recorded balance, caller-chosen router/facet
    call-or-approval target without an allowlist, spot-pool price
    in a borrow/liquidate path, share price off unrealized PnL.
    Returns [(id,title,sev,conf,why,fix)]."""
    issues = []
    if f.view or not f.public:
        return issues
    body = f.body or ""
    typed, params, derived = _phase6_derived(f, body_all)
    addr_params = [n for t, n in typed if t.startswith("address")]
    # A body check like require(!claimed[msg.sender]) makes
    # f.guarded true but binds no entitlement; only a privileged
    # modifier means an admin-only path.
    _mod_guarded = any(_GUARD_MOD.search(m) for m in f.modifiers)

    # ---------- reentrancy: outbound/callback call, then state write
    # Inbound pulls (transferFrom(msg.sender, this)) are excluded:
    # crediting after a pull is the normal deposit shape. Outbound
    # value, safe-mint hooks, flash-loan callbacks and external
    # withdraw/swap calls hand control to another contract.
    _out_rx = re.compile(
        r"\.\s*call\s*(?:\{[^}]*\})?\s*\(|"
        r"\.\s*delegatecall\s*(?:\{[^}]*\})?\s*\(|"
        r"\.\s*(?:safeTransfer|transfer)\s*\(\s*"
        r"(?!address\s*\(\s*this\s*\))[^)]*,|"
        r"\.\s*(?:safeTransferFrom|safeBatchTransferFrom)\s*\(|"
        r"_mint\s*\([^)]*,[^)]*,[^)]*,|"
        r"\bsafeTransfer\w*\s*\(\s*[A-Za-z_]\w*\s*,\s*"
        r"(?!address\s*\(\s*this\s*\))|"
        r"\.\s*safeMint\s*\(|"
        r"\bflashLoan\w*\s*\(|"
        r"\.\s*transferFrom\s*\(\s*address\s*\(\s*this\s*\)\s*,|"
        r"\bsendValue\s*\(|"
        r"\.\s*(?:withdraw|redeem|claim|swap|exchange|borrow|"
        r"liquidate|take|fill|deposit|mint|burn|stake|unstake|"
        r"repay|harvest|collect|settle|execute|supply|"
        r"removeLiquidity|exit)\s*\(")
    _locals = set(params) | set(re.findall(
        r"\b(?:address|uint\d*|int\d*|bool|bytes32|string|var|"
        r"[A-Z]\w*)\s+(?:payable\s+)?(?:memory\s+|calldata\s+|"
        r"storage\s+)?([A-Za-z_]\w*)\s*(?:=|;|,|\))", body))
    _write_rx = re.compile(
        r"(?<![\w.])([A-Za-z_]\w*)\s*"
        r"(\[[^\]]*\]\s*)?(\.\s*[A-Za-z_]\w+\s*)?"
        r"(\+\+|--|\+=|-=|\*=|/=|%=|=(?![=>]))")
    def _writes_in(text):
        out = []
        for wm in _write_rx.finditer(text):
            var = wm.group(1)
            # storage-alias field write (Account storage a = ...;
            # a.debt -= x) is an accounting write even though the
            # base name is a local.
            _field = (wm.group(3) or "").strip(" .")
            if _field and _ACCT_VAR.search(_field):
                out.append((_field, wm.start()))
                continue
            if var in _locals and var not in c.state_vars:
                continue
            if re.search(r"^(?:_status|_locked|locked|entered|"
                         r"_reentrancy)", var):
                continue
            if var in c.state_vars or wm.group(2) or wm.group(3) \
                    or _ACCT_VAR.search(var):
                out.append((var, wm.start()))
        for dm in re.finditer(r"\bdelete\s+([A-Za-z_]\w*)", text):
            if dm.group(1) in c.state_vars:
                out.append((dm.group(1), dm.start()))
        return out
    _events = [(m.start(), m.group(0).strip()[:60])
               for m in _out_rx.finditer(body)]
    # helper call sites: an internal helper that itself makes an
    # outbound call is an event at the call site; a helper that
    # writes state is a write at the call site.
    _helper_writes = []
    for g in f.reachable:
        for hm in re.finditer(r"(?<![\w.])" + re.escape(g.name) +
                              r"\s*\(", body):
            if _out_rx.search(g.body or ""):
                _events.append((hm.start(), g.name + "()"))
            gw = _writes_in(g.body or "")
            if gw:
                _helper_writes.append((gw[0][0], hm.start()))
    _events.sort()
    _writes = sorted(_writes_in(body) + _helper_writes,
                     key=lambda w: w[1])
    _value_ctx = bool(re.match(
        r"withdraw|claim|redeem|exit|unstake|borrow|liquidate|"
        r"swap|sell|buy|deposit|stake|mint|burn|pay|send|execute|"
        r"handle|take|fill|settle|harvest|collect|removeLiquidity|"
        r"repay|seize|flashLoan|bridge|route", f.name))
    _body_lock = bool(re.search(
        r"require\s*\(\s*!\s*(?:locked|_locked|entered)|"
        r"(?:locked|_locked|entered|_status)\s*==\s*"
        r"(?:false|0|_NOT_ENTERED)", body)) and bool(re.search(
        r"(?:locked|_locked|entered|_status)\s*=\s*"
        r"(?:true|2|_ENTERED)", body))
    if _body_lock:
        f.non_reentrant = True
    _later, _first_call = [], None
    if _events and f.name not in ("constructor", "initialize"):
        _first_call = _events[0]
        _later = [w for w in _writes if w[1] > _first_call[0]]
    if _later and not f.non_reentrant and (
            _value_ctx or any(_ACCT_VAR.search(w[0])
                              for w in _later)):
        _vars = sorted({w[0] for w in _later})
        _read_before = any(re.search(r"\b" + re.escape(v) + r"\b",
                                     body[:_first_call[0]])
                           for v in _vars)
        _sev = "high" if (_read_before or any(
            _ACCT_VAR.search(v) for v in _vars)) else "medium"
        if _mod_guarded and _sev == "high" and not _read_before:
            _sev = "medium"
        issues.append((
            "deep-reentrancy-cei",
            f"Deep audit: {f.name}() writes state "
            f"({', '.join(_vars[:4])}) after an external call "
            f"({_first_call[1]}) with no nonReentrant guard — "
            "state-write-after-external-call reentrancy",
            _sev, "high",
            "Phase-6 check: value/callback control leaves this "
            "contract (outbound transfer/call, safe-mint hook, "
            "flash-loan or external withdraw/swap) BEFORE the "
            "accounting state above is updated, and no "
            "nonReentrant guard covers the function, so the "
            "receiver/callee can re-enter this or a sibling "
            "function against stale balances/debt/reserves and "
            "repeat the payout or borrow (CEI / cross-function "
            "reentrancy class).",
            "// Checks-Effects-Interactions + guard: write ALL "
            "accounting state first, then make the external "
            "call, and add nonReentrant (one shared lock across "
            "every function touching the same state)."))
    # cross-function: shared accounting state, guard asymmetry or
    # read-before-call with a sibling writer that moves value.
    if _events and f.name not in ("constructor", "initialize"):
        _shared = {w[0] for w in _writes if _ACCT_VAR.search(w[0])}
        _read_vars = {v for v in c.state_vars
                      if _ACCT_VAR.search(v) and re.search(
                          r"\b" + re.escape(v) + r"\b",
                          body[:_events[0][0]])}
        for g in c.functions:
            if g is f or not g.public or g.name in (
                    "constructor", "initialize"):
                continue
            g_body = g.body_all or g.body or ""
            g_moves = bool(_out_rx.search(g_body)) or bool(re.search(
                r"safeTransfer|_mint\s*\(|_burn\s*\(", g_body))
            g_writes = {w[0] for w in _writes_in(g.body or "")}
            _hit = None
            if f.non_reentrant and not g.non_reentrant and _later:
                _hit = sorted(_shared & (g_writes | {
                    v for v in _shared
                    if re.search(r"\b" + re.escape(v) + r"\b",
                                 g_body)}))
                _kind = ("this function is nonReentrant but "
                         f"{g.name}() touching the same state is not")
            elif not f.non_reentrant \
                    and not g.non_reentrant and g_moves:
                _hit = sorted((_read_vars & g_writes)
                              - {w[0] for w in _later})
                _kind = (f"state is read before the external call "
                         f"and only written by sibling {g.name}()")
            if _hit and (g_moves or g.view):
                issues.append((
                    "deep-cross-function-reentrancy",
                    f"Deep audit: {f.name}() external call exposes "
                    f"shared state ({', '.join(_hit[:3])}) to "
                    f"re-entry via {g.name}() — cross-function "
                    "reentrancy",
                    "high" if g_moves else "medium", "medium",
                    "Phase-6 check: " + _kind + ", so during the "
                    "external call a receiver can re-enter the "
                    "sibling function and act on stale shared "
                    "accounting (balances/debt/reserves/price) "
                    "before this call settles.",
                    "// One shared nonReentrant lock on EVERY "
                    "function reading/writing this state (incl. "
                    "price views used for valuation), and finish "
                    "all state writes before external calls."))
                break

    # ---------- claim amount unbound
    if re.match(r"claim|redeemRewards|distribute|airdrop|vest|"
                r"release", f.name) and not _mod_guarded:
        _amt_params = [n for t, n in typed
                       if t.startswith(("uint", "int")) and re.search(
                           r"amount|value|qty|quantity|shares|reward",
                           n, re.I)]
        _pays = bool(re.search(
            r"\.\s*(?:safeTransfer|transfer)\s*\(|safeTransfer\w*\s*\(|"
            r"_mint\s*\(|\.\s*call\s*\{[^}]*value", body_all))
        if _amt_params and _pays:
            amt = _amt_params[0]
            a = re.escape(amt)
            _proof = bool(re.search(
                r"MerkleProof|verifyProof|merkleRoot|merkle|"
                r"ecrecover|ECDSA\.recover|tryRecover", body_all, re.I))
            _admin_inline = bool(re.search(
                r"hasRole|_checkRole|onlyRole", body_all)) or any(
                re.search(r"msg\.sender\s*==\s*" + re.escape(v) +
                          r"\b|" + re.escape(v) +
                          r"\s*==\s*msg\.sender", body_all)
                for v in c.state_vars)
            _computed_bound = bool(re.search(
                r"\b" + a + r"\s*(?:<=|<)\s*(?:[A-Z][A-Z0-9_]+|"
                r"[A-Za-z_]\w*\s*\()", body_all))
            _recorded = bool(re.search(
                r"\b" + a + r"\s*(?:<=|<)\s*[A-Za-z_]\w*\s*\[|"
                r"[A-Za-z_]\w*\s*\[[^\]]+\]\s*(?:>=|>)\s*" + a + r"\b|"
                r"require\s*\([^;]*\b" + a + r"\b[^;]*"
                r"(?:claimable|rewards?|balances?|entitlement|"
                r"allocation|vested|earned|pending|owed)|"
                r"[A-Za-z_]\w*\s*\[[^\]]+\]\s*-=\s*" + a + r"\b|"
                r"_burn\s*\(\s*(?:msg\.sender|_msgSender)[^)]*\b" +
                a + r"\b", body_all))
            if _admin_inline or _computed_bound:
                pass
            elif _proof:
                _leaves = re.findall(
                    r"keccak256\s*\(\s*abi\.encode\w*\s*\(([^)]*)\)",
                    body_all)
                _leaf_bound = any(re.search(r"\b" + a + r"\b", lf)
                                  for lf in _leaves) or bool(
                    re.search(r"\w*[Ll]eaf\w*\s*\([^)]*\b" + a +
                              r"\b|_hashTypedData\w*\s*\([^)]*\b"
                              + a + r"\b", body_all))
                if _leaves and not _leaf_bound and not _recorded:
                    issues.append((
                        "deep-claim-proof-not-bound",
                        f"Deep audit: {f.name}() proof/signature "
                        f"does not bind the claimed amount '{amt}'",
                        "high", "medium",
                        "Phase-6 check: a merkle/signature proof is "
                        "verified, but the hashed leaf/payload "
                        "never includes the amount parameter that "
                        "is paid out, so one valid proof for a "
                        "small entitlement can be replayed with an "
                        "arbitrary amount (claim input-validation "
                        "class).",
                        "// Bind every payout field in the leaf: "
                        "keccak256(abi.encodePacked(msg.sender, "
                        "amount, index)) and mark the index "
                        "claimed before paying."))
            elif _recorded and not re.search(
                    r"[A-Za-z_]\w*\s*\[[^\]]+\]\s*-=\s*" + a +
                    r"\b|claimed\w*\s*\[[^\]]+\](?:\s*\[[^\]]+\])?"
                    r"\s*=\s*true|_burn\s*\(", body_all):
                issues.append((
                    "deep-claim-amount-unbound",
                    f"Deep audit: {f.name}() checks amount '{amt}' "
                    "against a recorded balance but never consumes "
                    "it — repeat claims",
                    "medium", "medium",
                    "Phase-6 check: the entitlement bound is "
                    "checked but the recorded balance is never "
                    "decremented nor the claim marked, so the same "
                    "entitlement can be claimed repeatedly up to "
                    "the bound each time.",
                    "claimable[msg.sender] -= amount;  // consume "
                    "before paying, or mark claimed[index] = true"))
            elif not _recorded:
                issues.append((
                    "deep-claim-amount-unbound",
                    f"Deep audit: {f.name}() pays caller-chosen "
                    f"amount '{amt}' with no proof, signature or "
                    "recorded-balance bound",
                    "critical", "medium",
                    "Phase-6 check: the payout amount is a caller "
                    "parameter and nothing binds it — no merkle/"
                    "signature proof over the amount, no check "
                    "against a recorded claimable/reward balance, "
                    "no decrement of such a balance, no share "
                    "burn — so anyone can claim an arbitrary "
                    "amount (claim input-validation class).",
                    "require(amount <= claimable[msg.sender], "
                    "\"exceeds entitlement\");\n"
                    "claimable[msg.sender] -= amount;  // before "
                    "paying\n// or verify a merkle/signature proof "
                    "whose leaf binds (claimant, amount)."))

    # ---------- caller-chosen router/facet target
    if not f.guarded:
        _router_ctx = bool(re.search(
            r"swap|route|bridge|execute|facet|diamond|zap|"
            r"aggregat|relay|forward|multicall|batch|permit2",
            f.name + " " + c.name, re.I))
        _approve_targets, _call_targets = [], []
        for m in re.finditer(
                r"\.\s*(?:approve|safeApprove|forceApprove|"
                r"increaseAllowance)\s*\(\s*([A-Za-z_]\w*)"
                r"(?:\s*\.\s*([A-Za-z_]\w*))?\s*,", body_all):
            if m.group(1) in derived:
                _approve_targets.append(m.group(1))
        for m in re.finditer(
                r"(?<![\w.])([A-Za-z_]\w*)(?:\s*\.\s*[A-Za-z_]\w*)?"
                r"\s*\.\s*(call|delegatecall)\s*(?:\{[^}]*\})?\s*\(",
                body_all):
            if m.group(1) in derived and m.group(1) not in (
                    "msg", "address", "payable"):
                _call_targets.append((m.group(1), m.group(2)))
        for m in re.finditer(
                r"\b[A-Z]\w*\s*\(\s*([A-Za-z_]\w*)"
                r"(?:\s*\.\s*[A-Za-z_]\w*)?\s*\)\s*\.\s*"
                r"(transferFrom|approve|call|swap|deposit|withdraw|"
                r"execute)\s*\(", body_all):
            if m.group(1) in derived:
                _call_targets.append((m.group(1), m.group(2)))
        for m in re.finditer(
                r"\.\s*(?:approve|safeApprove|forceApprove|"
                r"increaseAllowance)\s*\(\s*([A-Za-z_]\w*)"
                r"(?:\s*\.\s*([A-Za-z_]\w*))?\s*,", body_all):
            _nm = m.group(2) or m.group(1)
            if re.search(r"callTo|approveTo|target|spender|facet|"
                         r"router|dex|exchange", _nm, re.I) and \
                    m.group(1) not in c.state_vars:
                _approve_targets.append(m.group(1))
        for m in re.finditer(
                r"(?<![\w.])([A-Za-z_]\w*)(?:\s*\.\s*"
                r"([A-Za-z_]\w*))?\s*\.\s*(call|delegatecall)"
                r"\s*(?:\{[^}]*\})?\s*\(", body_all):
            _nm = m.group(2) or m.group(1)
            if re.search(r"callTo|approveTo|target|spender|facet|"
                         r"router|dex|exchange", _nm, re.I) and \
                    m.group(1) not in c.state_vars:
                _call_targets.append((m.group(1), m.group(3)))
        _targets = sorted({t for t in _approve_targets} |
                          {t for t, _k in _call_targets})
        _delegate = any(k == "delegatecall"
                        for _t, k in _call_targets)
        # phase-2 arbitrary-call already names target+calldata both
        # caller-chosen; do not double-report that exact shape.
        _arb_m = re.search(
            r"\.\s*call\s*(?:\{[^}]*\})?\s*\(\s*([A-Za-z_]\w*)"
            r"(?:\s*\[[^\]]+\])?(?:\s*\.\s*\w+)?\s*\)", body_all)
        _arb = bool(_arb_m and _arb_m.group(1) in derived
                    and _call_targets)
        if _targets and (_router_ctx or _delegate or
                         (_approve_targets and _call_targets)) \
                and not _arb:
            for t in _targets:
                if _phase6_allowlisted(body_all, t):
                    continue
                if re.search(r"\b" + re.escape(t) +
                             r"\s*=\s*[^;]*(?:getPair|getPool|"
                             r"createPair|factory)", body_all, re.I):
                    continue  # factory-derived, not caller-chosen
                _combo = bool(_approve_targets and _call_targets)
                issues.append((
                    "deep-router-target-unvalidated",
                    f"Deep audit: {f.name}() "
                    + ("approves and calls" if _combo else
                       "delegatecalls" if _delegate else
                       "approves/calls")
                    + f" caller-supplied target '{t}' with no "
                    "allowlist check (router/facet input "
                    "validation)",
                    "critical" if (_combo or _delegate) else "high",
                    "medium",
                    "Phase-6 check: the approval spender / call "
                    "target comes from caller-supplied route/facet "
                    "input (directly or via a struct field) and is "
                    "never checked against an allowlist or pinned "
                    "address. Anyone can point it at a token "
                    "contract and execute transferFrom(victim, "
                    "attacker, amount) spending allowances granted "
                    "to this contract, or drain its balances "
                    "(diamond-facet / router arbitrary-call class; "
                    "a denylist of specific targets does not fix "
                    "it).",
                    "require(allowedTarget[target], \"target not "
                    "allowlisted\");\n// allowlist (target, "
                    "selector) pairs; approve the exact amount "
                    "and reset allowance to 0 after the call."))
                break

    # ---------- spot-pool price in borrow/liquidate path
    if re.match(r"borrow|liquidate|seize|leverage|mint|withdraw|"
                r"redeem", f.name) or re.search(
            r"healthFactor|isSolvent|accountLiquidity", body_all):
        _spot = re.search(
            r"getReserves\s*\(|slot0\s*\(|getAmountsOut\s*\(|"
            r"\breserve[01]\b|getSpotPrice|spotPrice|"
            r"balanceOf\s*\(\s*(?:pair|pool)\b", body_all)
        _resistant = re.search(
            r"\btwap\b|observe\s*\(|consult\s*\(|cumulative\w*|"
            r"latestRoundData|Chainlink|"
            r"deviation|maxDeviation|priceBound", body_all, re.I)
        if _spot and not _resistant and re.search(
                r"price|value|collateral|debt|health|liquidat",
                body_all, re.I):
            issues.append((
                "deep-spot-oracle-in-borrow-path",
                f"Deep audit: {f.name}() values collateral/debt "
                "from spot pool reserves in a borrow/liquidate "
                "path (oracle manipulation)",
                "high", "medium",
                "Phase-6 check: the price feeding this "
                "borrow/liquidation/health decision is derived "
                "from live pool reserves/spot quote in the same "
                "transaction, with no TWAP, Chainlink feed or "
                "deviation bound — a flash-loan swap moves the "
                "price, borrows/liquidates against the forced "
                "rate, and unwinds (oracle price-manipulation "
                "class; staleness checks do not address this).",
                "// Price from a manipulation-resistant source: "
                "Chainlink with staleness + deviation bound, or "
                "a TWAP window longer than one block; never spot "
                "reserves for borrow/liquidate decisions."))

    # ---------- share price off unrealized PnL
    if re.match(r"buy|sell|mint|redeem|deposit|withdraw|"
                r"addLiquidity|removeLiquidity", f.name) and \
            re.search(r"getAum|\baum\b|totalAssets|sharePrice|"
                      r"pricePerShare|getPrice", body_all, re.I) and \
            re.search(r"getGlobalShortPnl|getPnl|unrealised|"
                      r"unrealized|\bpnl\b|profitAndLoss|"
                      r"globalShortAveragePrice", body_all, re.I) and \
            not re.search(r"cooldown|lockPeriod|timelock|deviation",
                          body_all + " " + " ".join(f.modifiers),
                          re.I):
        issues.append((
            "deep-share-price-unrealized-pnl",
            f"Deep audit: {f.name}() prices shares off AUM "
            "including live unrealized PnL (share/PnL accounting)",
            "medium", "medium",
            "Phase-6 check: mint/redeem share price is computed "
            "from assets-under-management that adds/subtracts "
            "unrealized position PnL read live, with no cooldown, "
            "lock or deviation bound — opening/closing positions "
            "around a mint/redeem moves the share price in the "
            "same block and extracts value from other holders "
            "(GLP-style share-price/PnL accounting class).",
            "// Settle/realize PnL before pricing shares, or "
            "enforce a mint/redeem cooldown + max price-deviation "
            "bound so position changes cannot move the entry/"
            "exit price atomically."))
    return issues


def _phase7_issues(c, f, body_all):
    """Phase-7 detectors (accounting/reentrancy recall, general
    shapes only): refund paid before debt/total accounting settles,
    duplicate registry entry without an existence check, settlement
    netted off the raw contract balance instead of a per-account
    ledger, reward-per-share claims with no entry checkpoint,
    permissionless harvest repricing shares off the live balance,
    value-moving callbacks with no caller authentication, and
    read-only-reentrancy price views. Returns
    [(id,title,sev,conf,why,fix)]."""
    issues = []
    body = f.body or ""
    _mod_guarded = any(_GUARD_MOD.search(m) for m in f.modifiers)

    # ---- read-only reentrancy: price view over live balance while
    # a sibling hands control out before its accounting settles.
    if f.view and f.public and re.match(
            r"getPrice|price|virtualPrice|exchangeRate|sharePrice|"
            r"pricePerShare|getVirtualPrice|convertToAssets|"
            r"totalAssets|getRate|rate", f.name) and re.search(
            r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)|"
            r"address\s*\(\s*this\s*\)\s*\.\s*balance|"
            r"getReserves\s*\(|reserve[01]\b", body_all) and \
            not re.search(r"locked|_status|entered|nonReentrant",
                          body_all):
        for g in c.functions:
            if g is f or g.view or not g.public:
                continue
            gb = g.body or ""
            call_m = re.search(
                r"\.\s*(?:call|safeTransfer|transfer|withdraw|"
                r"redeem|swap|claim)\s*(?:\{[^}]*\})?\s*\(", gb)
            if not call_m:
                continue
            later_write = any(
                _ACCT_VAR.search(wm.group(1)) and
                wm.start() > call_m.start()
                for wm in re.finditer(
                    r"(?<![\w.])([A-Za-z_]\w*)\s*"
                    r"(?:\[[^\]]*\]\s*)?(?:\.\s*[A-Za-z_]\w+\s*)?"
                    r"(?:\+\+|--|\+=|-=|\*=|/=|=(?![=>]))", gb))
            if later_write and not g.non_reentrant:
                issues.append((
                    "deep-readonly-reentrancy-price",
                    f"Deep audit: {f.name}() prices off the live "
                    f"balance while {g.name}() calls out before "
                    "its accounting settles — read-only "
                    "reentrancy price",
                    "medium", "medium",
                    "Phase-7 check: this price/share view reads "
                    "the live token/ETH balance or reserves, and "
                    f"sibling {g.name}() makes an external call "
                    "before writing its accounting state with no "
                    "nonReentrant lock. During that callback the "
                    "view returns a stale/manipulated price that "
                    "integrators (lending, vaults) consume as "
                    "truth (read-only reentrancy class).",
                    "// Guard the view with the same lock: "
                    "require(!locked) / _reentrancyGuardEntered() "
                    "check in the price view, and finish all "
                    "accounting writes before external calls in "
                    "siblings."))
                break
        return issues
    if f.view or not f.public:
        return issues

    _out_m = re.search(
        r"\.\s*(?:safeTransfer|transfer)\s*\(\s*"
        r"(?!address\s*\(\s*this\s*\))|"
        r"safeTransfer\w*\s*\(|"
        r"\.\s*call\s*(?:\{[^}]*\})?\s*\(|"
        r"payable\s*\([^)]*\)\s*\.\s*(?:call|transfer|send)\b",
        body)
    _acct_write_rx = re.compile(
        r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?"
        r"(?:\.\s*([A-Za-z_]\w+)\s*)?"
        r"(\+\+|--|\+=|-=|\*=|/=|=(?![=>]))")

    def _acct_writes(text):
        out = []
        for wm in _acct_write_rx.finditer(text):
            names = wm.group(1) + " " + (wm.group(2) or "")
            if _ACCT_VAR.search(names) and (
                    wm.group(1) in c.state_vars or wm.group(2)
                    or "[" in text[wm.start():wm.start() + 80]):
                out.append((wm.group(2) or wm.group(1),
                            wm.start()))
        return out

    # ---- refund/excess paid BEFORE debt/total accounting settles.
    # The receiver re-enters a sibling (redeem/withdraw/borrow)
    # priced off the not-yet-updated debt/total. Fires even when
    # this function is nonReentrant if a sibling touching the same
    # accounting is not (guard asymmetry is the exploit path).
    if re.match(r"repay|refund|redeem|withdraw|liquidate|settle|"
                r"close|exit", f.name) and _out_m:
        _later = [w for w in _acct_writes(body)
                  if w[1] > _out_m.start() and re.search(
                      r"debt|borrow|total|reserve|supply|balance|"
                      r"share|principal|owed", w[0], re.I)]
        _refund_ctx = bool(re.search(
            r"refund|excess|overpay|change|remainder|surplus",
            body, re.I)) or bool(re.match(r"repay", f.name))
        if _later and _refund_ctx:
            _vars = sorted({w[0] for w in _later})
            _sibling_open = any(
                g is not f and g.public and not g.view
                and not g.non_reentrant and any(
                    re.search(r"\b" + re.escape(v) + r"\b",
                              g.body_all or g.body or "")
                    for v in _vars)
                for g in c.functions)
            if not f.non_reentrant or _sibling_open:
                _stipend_only = not re.search(
                    r"\.\s*call\s*\{|safeTransfer|"
                    r"\.\s*transfer\s*\([^)]*,", body)
                issues.append((
                    "deep-refund-before-accounting",
                    f"Deep audit: {f.name}() pays out "
                    "(refund/excess) before updating "
                    f"{', '.join(_vars[:3])} — re-entry prices "
                    "off stale debt/total accounting",
                    "medium" if _stipend_only else "high",
                    "medium",
                    "Phase-7 check: value leaves to the payer/"
                    "receiver before the debt/total/reserve "
                    "accounting above is written, and "
                    + ("a sibling function touching the same "
                       "accounting has no nonReentrant guard"
                       if f.non_reentrant else
                       "no nonReentrant guard covers the "
                       "function")
                    + ". The receiver can re-enter redeem/"
                    "withdraw/borrow during the refund while "
                    "the exchange rate still reflects the "
                    "pre-repayment debt/total, extracting more "
                    "than the repaid position is worth "
                    "(refund-before-accounting reentrancy "
                    "class).",
                    "// Settle ALL accounting first, refund "
                    "last, under one shared nonReentrant lock:\n"
                    "totalBorrows -= repaid; debt[user] -= "
                    "repaid;\nif (excess > 0) token.safeTransfer"
                    "(payer, excess);"))

    # ---- duplicate registration: registry push / mapping set with
    # no existence check, unguarded. Re-registering the same
    # pair/market/pool resets or double-counts its accounting.
    if re.match(r"register|addPair|addMarket|addPool|listPair|"
                r"listMarket|listToken|createPair|createMarket|"
                r"createVault|addVault|addToken|registerPair|"
                r"registerMarket|registerPool", f.name) \
            and not f.guarded and not _mod_guarded:
        _push = re.search(
            r"([A-Za-z_]\w*)\s*\.\s*push\s*\(", body)
        _map_set = re.search(
            r"([A-Za-z_]\w*)\s*\[[^\]]+\]\s*"
            r"(?:\.\s*[A-Za-z_]\w+\s*)?=(?![=>])", body)
        _exists = bool(re.search(
            r"require\s*\([^;]*(?:==\s*address\s*\(\s*0|"
            r"!=\s*address\s*\(\s*0|!\s*\w*(?:exists|registered|"
            r"isPair|isMarket|known)\w*\s*(?:\[|\())|"
            r"if\s*\([^)]*(?:exists|registered|isPair|isMarket)"
            r"[^)]*\)\s*(?:revert|return)|"
            r"\.contains\s*\(|alreadyRegistered|alreadyExists",
            body_all, re.I))
        _idempotent_bool = bool(_map_set and not _push and
                                re.search(
            r"=\s*true\s*;", body))
        _registry = not _idempotent_bool and ((_push and re.search(
            r"pair|market|pool|token|regist|list|vault|asset",
            _push.group(1), re.I)) or (_map_set and re.search(
            r"pair|market|pool|token|regist|vault|asset|index|id",
            _map_set.group(1), re.I)))
        if _registry and not _exists:
            _reg = (_push or _map_set).group(1)
            issues.append((
                "deep-duplicate-registration",
                f"Deep audit: {f.name}() registers into "
                f"'{_reg}' with no existence check — duplicate "
                "registration",
                "high", "medium",
                "Phase-7 check: this permissionless "
                "registration appends/overwrites a registry "
                "entry keyed by caller-chosen pair/market/"
                "token input without checking whether it is "
                "already registered. Registering the same "
                "entry twice (or again after activity) can "
                "reset its accumulated accounting, double-"
                "count it in iteration/settlement, or split "
                "one position across duplicate records that "
                "each claim against the same balance "
                "(duplicate-registration accounting class).",
                "require(pairIndex[pair] == 0 && "
                "pairs[0] != pair, \"already registered\");\n"
                "// or require(!registered[pair]); "
                "registered[pair] = true; before pushing."))

    # ---- settlement netted off raw contract balance, no ledger.
    if re.match(r"settle|net|clear|closePosition|finalize|"
                r"liquidate|take|fill", f.name) and not f.guarded \
            and len(re.findall(
                r"balanceOf\s*\(\s*address\s*\(\s*this",
                body_all)) < 2 and not re.search(
                r"\b(?:delta|received|amountIn|balBefore|"
                r"balanceBefore)\b", body_all) and re.search(
            r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)|"
            r"address\s*\(\s*this\s*\)\s*\.\s*balance", body_all) \
            and re.search(
            r"\.\s*(?:safeTransfer|transfer)\s*\(|"
            r"safeTransfer\w*\s*\(|\.\s*call\s*\{[^}]*value",
            body_all) and not re.search(
            r"[A-Za-z_]\w*\s*\[[^\]]+\]\s*(?:\.\s*\w+\s*)?-=",
            body_all):
        issues.append((
            "deep-settle-raw-balance-netting",
            f"Deep audit: {f.name}() settles/netts off the "
            "raw contract balance instead of a per-account "
            "ledger",
            "high", "medium",
            "Phase-7 check: the settlement amount is derived "
            "from token.balanceOf(address(this)) / the raw "
            "ETH balance and paid out, with no per-account/"
            "per-pair ledger debit in the function. Anyone "
            "can move the raw balance first (donation, "
            "callback supply/take, another pair's funds "
            "sharing the contract) and settlement then pays "
            "against funds that were never this position's "
            "(raw-balance netting accounting class).",
            "// Settle from the recorded ledger only:\n"
            "uint owed = ledger[pair][user]; "
            "ledger[pair][user] = 0;\n"
            "token.safeTransfer(user, owed);  // never "
            "balanceOf(address(this))"))

    # ---- reward-per-share claim, no entry checkpoint. Pending =
    # accPerShare * currentBalance - rewardDebt[acct]; if entry
    # (deposit/stake/transfer-in) never sets rewardDebt, shares
    # moved to a fresh account re-claim historical rewards.
    if re.match(r"claim|harvest|getReward|collect|redeemRewards",
                f.name) and re.search(
            r"(?:acc\w*(?:PerShare|Reward)|rewardPerToken|"
            r"accumulated\w*)\b[^;]*\*[^;]*-",
            body_all, re.I) and re.search(
            r"rewardDebt|userDebt|debt\s*\[|claimed\s*\[|"
            r"checkpoint", body_all, re.I):
        _entry_fns = [g for g in c.functions
                      if g is not f and g.public and re.match(
                          r"deposit|stake|supply|mint|transfer|"
                          r"enter|join|provide|addLiquidity",
                          g.name)]
        _checkpointed = any(re.search(
            r"rewardDebt|userDebt|checkpoint\w*\s*(?:\[[^\]]+\])?"
            r"\s*(?:\.\s*\w+\s*)?=(?![=>])|"
            r"_updateReward|updateReward\s*\(|"
            r"_?checkpoint\s*\(",
            g.body_all or g.body or "", re.I)
            for g in _entry_fns)
        if _entry_fns and not _checkpointed:
            issues.append((
                "deep-reward-checkpoint-missing",
                f"Deep audit: {f.name}() pays acc-per-share "
                "rewards minus a per-account debt, but entry "
                "never checkpoints that debt — fresh accounts "
                "re-claim historical rewards",
                "high", "medium",
                "Phase-7 check: pending rewards are computed "
                "as accumulated-reward-per-share times the "
                "account's current balance minus its recorded "
                "reward debt, yet no deposit/stake/transfer "
                "entry path in this contract initializes that "
                "debt/checkpoint. Moving the same shares into "
                "a fresh account (debt = 0) re-claims the "
                "full historical reward stream again "
                "(reward-checkpoint accounting class).",
                "// Checkpoint on EVERY balance change:\n"
                "user.rewardDebt = accRewardPerShare * "
                "user.amount / PRECISION;\n// in deposit, "
                "withdraw AND transfer hooks, before the "
                "balance changes."))

    # ---- permissionless harvest repricing shares off live balance
    if re.match(r"harvest|compound|rebalance|collectFees|"
                r"skim", f.name) and not f.guarded \
            and not _mod_guarded:
        _live = bool(re.search(
            r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)|"
            r"address\s*\(\s*this\s*\)\s*\.\s*balance|"
            r"totalAssets\s*\(\s*\)", body_all))
        _benefit = bool(re.search(
            r"_mint\s*\(\s*msg\.sender|"
            r"\.\s*(?:safeTransfer|transfer)\s*\(\s*msg\.sender|"
            r"safeTransfer\w*\s*\([^,]+,\s*msg\.sender|"
            r"shares?\s*\[[^\]]*msg\.sender[^\]]*\]\s*\+=",
            body_all))
        _reprice = bool(re.search(
            r"(?:sharePrice|pricePerShare|"
            r"exchangeRate|totalShares|"
            r"totalSupply)\w*\s*(?:\+=|-=|=(?![=>]))",
            body_all))
        if _live and (_benefit or _reprice):
            issues.append((
                "deep-permissionless-harvest-reprice",
                f"Deep audit: {f.name}() is permissionless "
                "and reprices/pays shares off the live "
                "contract balance",
                "high" if _benefit else "medium", "medium",
                "Phase-7 check: anyone can call this harvest/"
                "compound path, which reads the live balance "
                "and "
                + ("pays/mints value to the caller"
                   if _benefit else
                   "rewrites the share price/total-assets "
                   "accounting")
                + ". A dominant shareholder (or flash-loaned "
                "balance) can time harvest after inflating "
                "the live balance so the reprice credits "
                "value that was never earned yield, diluting "
                "or draining other holders "
                "(permissionless-harvest share-price class).",
                "// Restrict harvest to a keeper/owner, or "
                "price shares off internal accounting "
                "(totalAssets tracked on deposit/withdraw), "
                "never the live balance; add a harvest "
                "cooldown + max price-move bound."))

    # ---- value-moving callback, caller not authenticated.
    if re.search(r"Callback$|onFlashLoan|executeOperation|"
                 r"receiveFlashLoan|flashLoanCallback|"
                 r"onERC721Received|onERC1155Received|"
                 r"onERC1155BatchReceived|uniswapV2Call|"
                 r"tokensReceived|onTransferReceived", f.name) \
            and not f.guarded:
        _moves = bool(re.search(
            r"\.\s*(?:safeTransfer|transfer|transferFrom|"
            r"approve|safeApprove)\s*\(|safeTransfer\w*\s*\(|"
            r"\.\s*call\s*(?:\{[^}]*\})?\s*\(|_mint\s*\(",
            body_all))
        _caller_checked = bool(re.search(
            r"msg\.sender\s*==|==\s*msg\.sender|"
            r"require\s*\([^;]*msg\.sender|"
            r"if\s*\([^)]*msg\.sender[^)]*\)\s*revert",
            body_all))
        # receiver hooks that only return a selector move nothing
        if _moves and not _caller_checked:
            issues.append((
                "deep-callback-caller-unvalidated",
                f"Deep audit: {f.name}() callback moves "
                "value with no msg.sender authentication — "
                "anyone can invoke it directly",
                "high", "medium",
                "Phase-7 check: this flash-loan/pool/token "
                "callback transfers, approves or calls out, "
                "but never checks msg.sender against the "
                "expected pool/lender/token. The callback "
                "is a public function: anyone can call it "
                "directly with crafted data (e.g. encoding "
                "transferFrom(victim, attacker)) and spend "
                "allowances/balances this contract holds, "
                "without any real loan/swap occurring "
                "(unauthenticated-callback class).",
                "require(msg.sender == expectedPool, "
                "\"unauthorized callback\");\n// pin the "
                "pool/lender address (or verify it via the "
                "factory) before touching value."))
    return issues


def _signature_issues(c, f, body_all):
    """[(id, title, severity, why, fix)] for signature binding gaps:
    nonce read but never consumed, amount not in the signed hash,
    permit without an enforced deadline."""
    issues = []
    has_recover = bool(re.search(
        r"ecrecover\s*\(|ECDSA\.recover|tryRecover", body_all))
    is_permit = bool(re.match(r"permit", f.name))
    if not has_recover and not is_permit:
        return issues
    if re.search(r"super\.permit\s*\(", body_all):
        return issues
    # nonce consumed?
    nonce_bases = set(re.findall(
        r"\b(\w*nonces?\w*)\s*\[[^\]]+\]", body_all, re.I))
    consumed = bool(re.search(
        r"_useNonce|_useCheckedNonce|usedHashes\s*\[[^\]]+\]\s*=\s*true|"
        r"claimed\s*\[[^\]]+\]\s*=\s*true", body_all))
    for base in nonce_bases:
        if re.search(re.escape(base) +
                     r"\s*\[[^\]]+\]\s*(\+\+|\+=|=(?![=>]))", body_all):
            consumed = True
    if has_recover and nonce_bases and not consumed:
        issues.append((
            "deep-signature-nonce-not-consumed",
            f"Deep audit: {f.name}() reads the nonce but never "
            "consumes it — signature is replayable",
            "high",
            "Per-function check: the nonce is included in the signed "
            "hash but is never incremented/marked used in this "
            "function or its helpers, so the same signature verifies "
            "again on every call.",
            "uint256 nonce = nonces[msg.sender]++;\n"
            "// consume before crediting; or mark usedHashes[hash] "
            "= true after checking it was false."))
    # amount bound into the hash?
    amount_params = [p for p in _sol_param_names(f.params)
                     if re.search(r"amount|value|amt|qty|quantity|"
                                  r"tokens", p, re.I)]
    hash_segments = []
    for m in re.finditer(
            r"(?:keccak256|abi\.encodePacked|abi\.encode|"
            r"_hashTypedDataV4|hashTypedData)\s*\(", body_all):
        end = _match(body_all, m.end() - 1, "(", ")")
        hash_segments.append(body_all[m.end():end])
    for amount in amount_params:
        a = re.escape(amount)
        used_for_value = bool(re.search(
            r"(\+=|allowance\s*\[[^\]]+\]\s*\[[^\]]+\]\s*=|"
            r"_mint\s*\(|transfer\s*\(|transferFrom\s*\(|"
            r"safeTransfer\w*\s*\()"
            r"[^;]*\b" + a + r"\b", body_all))
        bound = any(re.search(r"\b" + a + r"\b", seg)
                    for seg in hash_segments)
        # amount handed to a local hashing helper before recovery
        if not bound and has_recover:
            rec_pos = re.search(r"ecrecover\s*\(|ECDSA\.recover",
                                f.body)
            head = f.body[:rec_pos.start()] if rec_pos else f.body
            if re.search(r"\b\w+\s*\([^;]*\b" + a + r"\b", head) and \
                    "keccak256" in body_all:
                bound = True
        if has_recover and hash_segments and used_for_value \
                and not bound:
            issues.append((
                "deep-signature-amount-not-bound",
                f"Deep audit: {f.name}() signature does not cover "
                f"'{amount}' — a signature for any amount claims "
                "an arbitrary amount",
                "critical",
                "Per-function check: the signed hash is built without "
                f"the '{amount}' parameter, but that parameter decides "
                "how much is credited/approved, so one valid "
                "signature can be presented with any amount.",
                f"bytes32 hash = keccak256(abi.encode(msg.sender, "
                f"{amount}, nonces[msg.sender]++, deadline));\n"
                "// bind every value-deciding parameter into the hash."))
            break
    # spender bound into the hash? A permit whose signed hash omits
    # the spender lets anyone who sees a valid signature re-present
    # it naming themselves as spender (gap audit 2026-12-31).
    if is_permit and has_recover and hash_segments:
        for spender in [p for p in _sol_param_names(f.params)
                        if re.search(r"spender", p, re.I)]:
            sp = re.escape(spender)
            used_for_value = bool(re.search(
                r"allowance\s*\[[^\]]+\]\s*\[\s*" + sp + r"\s*\]\s*=|"
                r"_approve\s*\([^;]*\b" + sp + r"\b", body_all))
            bound_sp = any(re.search(r"\b" + sp + r"\b", seg)
                           for seg in hash_segments)
            if not bound_sp:
                rec_pos = re.search(r"ecrecover\s*\(|ECDSA\.recover",
                                    f.body)
                head = f.body[:rec_pos.start()] if rec_pos else f.body
                if re.search(r"\b\w+\s*\([^;]*\b" + sp + r"\b", head) \
                        and "keccak256" in body_all:
                    bound_sp = True
            if used_for_value and not bound_sp:
                issues.append((
                    "deep-permit-spender-not-bound",
                    f"Deep audit: {f.name}() signature does not cover "
                    f"'{spender}' — anyone can re-present a valid "
                    "permit naming themselves as spender",
                    "critical",
                    "Per-function check: the signed hash is built "
                    f"without the '{spender}' parameter, but that "
                    "parameter receives the allowance, so one valid "
                    "signature can be presented by any spender.",
                    "bytes32 hash = keccak256(abi.encode("
                    "DOMAIN_SEPARATOR, owner, spender, value, "
                    "nonces[owner]++, deadline));\n"
                    "// bind spender (and chainId/verifyingContract "
                    "via the EIP-712 domain) into the hash."))
                break
    # permit deadline enforced?
    if is_permit:
        deadline_params = [p for p in _sol_param_names(f.params)
                           if "deadline" in p.lower()
                           or "expiry" in p.lower()]
        enforced = any(re.search(
            r"(?:block\.timestamp|now)\s*(<=|<|>|>=)\s*" +
            re.escape(d) + r"\b|\b" + re.escape(d) +
            r"\s*(>=|>|<=|<)\s*(?:block\.timestamp|now)\b|"
            r"\b" + re.escape(d) + r"\s*==\s*0\s*\|\|", body_all)
            for d in deadline_params)
        if not enforced:
            issues.append((
                "deep-permit-no-deadline",
                f"Deep audit: {f.name}() permit signature has no "
                "enforced deadline",
                "medium",
                "Per-function check: this permit verifies a signature "
                "with no deadline parameter compared against "
                "block.timestamp, so a signed permit stays valid "
                "indefinitely until its nonce is consumed.",
                "function permit(address owner, address spender, "
                "uint256 value, uint256 deadline, uint8 v, "
                "bytes32 r, bytes32 s) external {\n"
                "    require(block.timestamp <= deadline, "
                "\"expired\"); /* ... */ }"))
    return issues


def _run_deep(impl, src, deadline, language, *args, **kw):
    prev = _set_deadline(deadline)
    try:
        return impl(src, *args, **kw)
    except _DeadlineExceeded:
        reason = "deep-audit deadline exceeded before analysis finished"
        return [_partial_finding(reason)], {
            "language": language, "units_label": "contract(s)",
            "contracts": 0, "functions_analyzed": 0,
            "functions_total": None, "functions_skipped": None,
            "partial": True, "coverage": f"partial ({reason})",
            "deep_findings": 1, "access_matrix": [],
            "access_matrix_total": 0, "fund_flow": [],
            "fund_flow_total": 0,
            "parser": "lightweight structural (not a compiler AST)",
            "_guarded_ranges": [], "_nonreentrant_ranges": []}
    finally:
        _restore_deadline(prev)


def deep_audit(src, deadline=None):
    """Returns (findings, meta). Optional deadline is a monotonic
    timestamp; past it (or the default budget) the result is
    labelled partial instead of running unbounded."""
    return _run_deep(_deep_audit_impl, src, deadline, "solidity")


def deep_audit_rust(src, deadline=None):
    return _run_deep(_deep_audit_rust_impl, src, deadline, "rust")


def deep_audit_move(src, aptos=False, deadline=None):
    return _run_deep(_deep_audit_move_impl, src, deadline,
                     "aptos-move" if aptos else "sui-move",
                     aptos=aptos)


def deep_audit_ton(src, deadline=None):
    return _run_deep(_deep_audit_ton_impl, src, deadline, "ton")


def _deep_audit_impl(src):
    """Returns (findings, meta). Findings use the scanner finding shape
    plus a private _end (function end line) used for dedupe."""
    stripped = strip_comments_strings(src or "")
    contracts, lines = parse(stripped)
    _check_deadline()
    _total_funcs = sum(len(c.functions) for c in contracts)
    _skipped = 0
    if _total_funcs > MAX_FUNCTIONS_ANALYZED:
        _budget = MAX_FUNCTIONS_ANALYZED
        for _c in contracts:
            keep = max(0, min(len(_c.functions), _budget))
            _skipped += len(_c.functions) - keep
            _c.functions = _c.functions[:keep]
            _budget -= keep
    _ALL_BY_NAME.clear()
    _BY_NAME.clear()  # id(c) keys are reused after GC across scans
    for _c in contracts:
        for _f in _c.functions:
            _ALL_BY_NAME.setdefault(_f.name, []).append(_f)
    pairs = _analyse_functions(contracts)
    findings = []
    if _skipped:
        findings.append(_partial_finding(
            f"{_skipped} of {_total_funcs} functions skipped "
            f"(cap {MAX_FUNCTIONS_ANALYZED})"))
    seen_keys = set()

    def add(key, *args, **kw):
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append(_finding(*args, **kw))

    # writers per (contract, sensitive var) for paired-setter analysis
    writers = {}
    for c, f in pairs:
        if not f.public or f.view:
            continue
        for var, _pos, cat in f.writes_all:
            if cat:
                writers.setdefault((c.name, var), []).append(f)

    # ---- bypass pre-analysis: guards that look like access control
    # but can be walked around. A specific bypass finding replaces the
    # generic unguarded finding for the same function (no double count).
    bypass_replace = set()
    _timelock_cache = {}

    def _sensitive_action(c, f):
        if any(cat for _v, _p, cat in f.writes_all) or re.match(
                r"mint|burn|withdraw|sweep|rescue|recover|drain|"
                r"upgrade|setImplementation|claim", f.name):
            return True
        body_all = _body_plus_helpers(c, f)
        return "_mint(" in body_all or "_burn(" in body_all

    def _timelock_execute(c, f):
        """True for a genuine timelock execute step, not a bypass:
        no caller-chosen arguments, an eta that must be set and
        reached (eta != 0 && block.timestamp >= eta) checked before
        the write, and every sensitive value copied from a pending
        state variable whose only public writers are guarded (the
        queue). A direct setter taking the new value as a parameter,
        or copying a pending value anyone can queue, is a bypass."""
        if (f.params or "").strip():
            return False
        body = _body_plus_helpers(c, f)
        if re.search(r"_mint\s*\(|_burn\s*\(|\.call\b|delegatecall|"
                     r"selfdestruct|\.transfer\s*\(", body):
            return False
        eta_vars = [v for v in c.state_vars
                    if re.search(r"eta|queued|unlock|executeAfter|"
                                 r"readyAt", v, re.I)]
        eta_at = None
        for v in eta_vars:
            ev = re.escape(v)
            if re.search(r"\b" + ev + r"\b(?:\[[^\]]*\])?\s*"
                         r"(?:!=\s*0|>\s*0)", body):
                m = re.search(r"block\.timestamp\s*>=\s*" + ev + r"\b|"
                              r"\b" + ev + r"\b(?:\[[^\]]*\])?\s*"
                              r"<=\s*block\.timestamp", body)
                if m:
                    # eta itself must be set by guarded code only
                    # (this function clearing it is fine).
                    eta_writers = [
                        g for g in c.functions
                        if g.public and g is not f
                        and g.name != "constructor"
                        and any(w == v for w, _p, _cat in g.writes_all)]
                    if eta_writers and all(g.guarded
                                           for g in eta_writers):
                        eta_at = m.start()
                        break
        if eta_at is None:
            return False
        targets = [var for var, _p, cat in f.writes_all
                   if cat and var not in eta_vars]
        if not targets:
            return False
        for var in targets:
            m = re.search(r"\b" + re.escape(var) +
                          r"\b(?:\[[^\]]*\])?\s*=\s*"
                          r"([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*;", body)
            if not m or m.start() < eta_at:
                return False
            pending = m.group(1)
            if pending == var or pending not in c.state_vars:
                return False
            # This function may only clear the pending value.
            for am in re.finditer(
                    r"\b" + re.escape(pending) +
                    r"\b(?:\[[^\]]*\])?\s*=\s*([^;]+);", body):
                if am.group(1).strip() != "0":
                    return False
            pending_writers = [
                g for g in c.functions
                if g.public and g is not f
                and g.name != "constructor"
                and any(w == pending for w, _p, _cat in g.writes_all)]
            if not pending_writers or not all(
                    g.guarded for g in pending_writers):
                return False
        return True

    # self-call targets: require(msg.sender == address(this))
    _self_rx = re.compile(
        r"msg\.sender\s*==\s*address\s*\(\s*this\s*\)|"
        r"address\s*\(\s*this\s*\)\s*==\s*msg\.sender")
    _this_callers = {}
    for _c2, _g in pairs:
        if _g.public:
            for _t in re.findall(r"this\s*\.\s*(\w+)\s*\(", _g.body):
                _this_callers.setdefault(_t, []).append(_g)
    for c, f in pairs:
        if not f.public or c.kind == "interface":
            continue
        mod_bodies = [c.modifiers[m] for m in f.modifiers
                      if m in c.modifiers]
        if not (_self_rx.search(f.body)
                or any(_self_rx.search(b) for b in mod_bodies)):
            continue
        callers = [g for g in _this_callers.get(f.name, [])
                   if g is not f]
        if callers and all(g.guarded for g in callers):
            f.guarded = True  # only reachable via a guarded entry
            continue
        if callers and _sensitive_action(c, f):
            bypass_replace.add(id(f))
            add(("bypass-self", c.name, f.name),
                "deep-auth-bypass-self-call",
                f"Deep audit: {f.name}() self-call guard is bypassable "
                f"via public {callers[0].name}()",
                "critical", "high", f.header,
                "Bypass check: this function trusts "
                "msg.sender == address(this), but a public unguarded "
                f"function ({callers[0].name}()) calls it via this., "
                "so anyone can trigger the privileged path.",
                "// Check the real caller, and make the helper internal:\n"
                "function _admin() internal { /* privileged logic */ }\n"
                "function admin() external onlyOwner { _admin(); }",
                f.line, f.end_line)

    for c, f in pairs:
        if not f.public or c.kind == "interface":
            continue
        if id(f) in bypass_replace or not _sensitive_action(c, f):
            continue
        body_all = _body_plus_helpers(c, f)
        # Parameter-binding guard, both directions:
        #  require(who == owner)      + onlyOwner(owner)
        #    -> passes for every caller;
        #  require(msg.sender == who) + onlyOwner(msg.sender)
        #    -> tautology, passes for every caller.
        # Safe forms pass msg.sender to the first and a stored
        # privileged identity to the second (handled in _analyse).
        param_bypass = None
        for mname in f.modifiers:
            if mname not in c.modifiers:
                continue
            for idx, pname, kind in _modifier_param_bindings(c, mname):
                args = _mod_args(f, mname)
                arg = args[idx] if idx < len(args) else ""
                if not arg:
                    continue
                if kind == "privileged" and arg.replace(" ", "") not in (
                        "msg.sender", "_msgSender()"):
                    param_bypass = (mname, pname, arg, kind)
                elif kind == "sender" and not _arg_is_privileged(
                        c, f, arg):
                    param_bypass = (mname, pname, arg, kind)
        if f.guarded:
            continue
        if param_bypass:
            mname, pname, arg, kind = param_bypass
            bypass_replace.add(id(f))
            why = ("the modifier compares msg.sender to its parameter "
                   f"'{pname}', but this call site passes '{arg}' — "
                   "the caller is compared to themselves, so the "
                   "check is a tautology that passes for everyone."
                   if kind == "sender" else
                   "the modifier compares its parameter to the "
                   "privileged identity, but this call site passes "
                   f"'{arg}' instead of msg.sender, so the check "
                   "passes for every caller.")
            add(("bypass-param", c.name, f.name),
                "deep-auth-bypass-param-guard",
                f"Deep audit: {f.name}() guard checks parameter "
                f"'{pname}', called with '{arg}' — binds nobody",
                "critical", "high", f.header,
                "Bypass check: " + why,
                f"// Check msg.sender against stored state:\n"
                f"modifier {mname}() {{\n"
                "    require(msg.sender == owner, \"not owner\"); _; }",
                f.line, f.end_line)
            continue
        # weak/tautology guard: guard-like modifier or body check that
        # binds nobody (msg.sender != address(0), tx.origin).
        weak = None
        for mname in f.modifiers:
            if mname in c.modifiers and _GUARD_MOD.search(mname):
                mbody = c.modifiers[mname]
                if not _sender_check(mbody) and re.search(
                        r"msg\.sender\s*!=\s*address\s*\(\s*0\s*\)|"
                        r"tx\.origin", mbody):
                    weak = mname
        if weak is None and re.search(
                r"require\s*\([^;]*tx\.origin\s*==", f.body):
            weak = "tx.origin"
        if weak:
            bypass_replace.add(id(f))
            add(("bypass-weak", c.name, f.name),
                "deep-auth-bypass-weak-guard",
                f"Deep audit: {f.name}() guard ({weak}) does not bind "
                "the caller — bypassable by anyone",
                "critical", "high", f.header,
                "Bypass check: the only access check is a tautology "
                "(msg.sender != address(0)) or tx.origin, neither of "
                "which identifies a privileged caller.",
                "modifier onlyOwner() {\n"
                "    require(msg.sender == owner, \"not owner\"); _; }",
                f.line, f.end_line)
            continue
        # role-membership bypass: writing roles/admins unguarded
        role_vars = [var for var, _p, cat in f.writes_all
                     if cat and cat[1] == "role/admin membership"]
        if role_vars and not f.guarded:
            bypass_replace.add(id(f))
            add(("bypass-role", c.name, f.name),
                "deep-role-bypass",
                f"Deep audit: {f.name}() grants role/admin membership "
                f"('{role_vars[0]}') without access control",
                "critical", "high", f.header,
                "Bypass check: anyone can write themselves into the "
                "role/admin set through this public function, whatever "
                "guard the official grant function has.",
                "function grantAdmin(address u) external onlyOwner {\n"
                "    require(u != address(0), \"zero\");\n"
                "    admins[u] = true;\n}",
                f.line, f.end_line)
            continue
        # timelock bypass: direct sensitive write while a timelock /
        # queue exists in the same contract
        if id(c) not in _timelock_cache:
            _sv = " ".join(c.state_vars)
            _timelock_cache[id(c)] = bool(
                re.search(r"timelock|queued|eta|executeAfter", _sv, re.I)
                and any(re.match(r"queue|execute|schedule", g.name)
                        for g in c.functions))
        has_timelock = _timelock_cache[id(c)]
        sens_vars = [var for var, _p, cat in f.writes_all if cat]
        if has_timelock and sens_vars and not f.guarded and \
                _timelock_execute(c, f):
            # Permissionless execute of a value bound by the guarded
            # queue + eta: the timelock is the guard.
            f.guarded = True
            continue
        if (has_timelock and sens_vars and not f.guarded
                and re.match(r"set|update|change|configure", f.name)
                and not re.match(r"queue|execute|schedule|cancel",
                                 f.name)):
            bypass_replace.add(id(f))
            add(("bypass-timelock", c.name, f.name),
                "deep-timelock-bypass",
                f"Deep audit: {f.name}() writes '{sens_vars[0]}' "
                "directly, bypassing the timelock/queue",
                "high", "high", f.header,
                "Bypass check: this contract has a timelock/queue, but "
                "a public unguarded function changes the same sensitive "
                "state immediately, so the delay protects nothing.",
                "// Route the change through the timelock only:\n"
                "function setFee(uint256 f) external onlyTimelock {\n"
                "    require(f <= MAX_FEE_BPS, \"fee too high\");\n"
                "    fee = f;\n}",
                f.line, f.end_line)
            continue

    for c, f in pairs:
        if c.kind == "interface":
            continue
        if not f.public and f.name != "_authorizeUpgrade":
            continue
        body_all = _body_plus_helpers(c, f)
        ev = f.header
        is_init = bool(re.match(r"initialize|reinitialize|__\w+_init",
                                f.name))
        _mint_effect = bool(re.search(
            r"_mint\s*\(|totalSupply\s*[+\-]?=|"
            r"\w+\s*(\[[^\]]+\])?\s*\+=", body_all))
        is_mint = (bool(re.match(r"mint", f.name)) and _mint_effect) \
            or "_mint(" in body_all
        is_burn = (bool(re.match(r"burn", f.name)) and bool(re.search(
            r"_burn\s*\(|totalSupply\s*-=|"
            r"totalSupply\s*=\s*sub\s*\(", body_all))) \
            or "_burn(" in body_all
        is_withdraw = bool(re.match(
            r"withdraw|sweep|rescue|recover|drain|claimFees", f.name))
        is_upgrade = bool(re.match(
            r"upgrade|setImplementation|_authorizeUpgrade", f.name))

        # -- initialize() re-callable. An auth guard (onlyOwner) or a
        # flag that is both checked AND set closes it; a flag checked
        # but never set, an empty locally-defined initializer
        # modifier, or a reinitializer(version>=2) migration that
        # writes ownership with no auth guard does not.
        if is_init:
            def _once_modifier(mname, owner_contract):
                if mname not in ("initializer", "reinitializer"):
                    return False
                bodies = []
                for cc in contracts:
                    if mname in cc.modifiers:
                        bodies.append(cc.modifiers[mname])
                if not bodies:
                    return True   # inherited (OpenZeppelin) modifier
                return any(re.search(
                    r"initialized|_initializing|version", b)
                    and re.search(r"revert|require|AlreadyInitialized",
                                  b) for b in bodies)
            once_mods = [m for m in f.modifiers
                         if _once_modifier(m, c)] + [
                m for g in _helpers(c, f) for m in g.modifiers
                if _once_modifier(m, c)]
            checked_flags, consumed_flags = _init_flag_state(body_all)
            flag_guard = bool(checked_flags & consumed_flags)
            reinit_version = 0
            for mname in f.modifiers:
                if mname == "reinitializer":
                    args = _mod_args(f, mname)
                    if args and args[0].strip().isdigit():
                        reinit_version = int(args[0].strip())
            is_reinit = bool(re.match(
                r"reinitialize|initializeV[2-9]|__\w+_init_v[2-9]",
                f.name)) or reinit_version >= 2
            owner_write = any(
                cat and cat[1] in ("ownership/admin",
                                   "proxy implementation/admin",
                                   "role/admin membership")
                for _v, _p, cat in f.writes_all) or "_mint(" in body_all
            if f.guarded:
                pass    # onlyOwner etc.: re-call is privileged-only
            elif is_reinit and owner_write:
                add(("init", c.name, f.name),
                    "deep-unprotected-initialize",
                    f"Deep audit: {f.name}() reinitializer migration "
                    "writes ownership with no access guard",
                    "critical", "high", ev,
                    "Structural check: a reinitializer only proves the "
                    "migration runs once — with no owner/role guard "
                    "anyone can be the one to run it first after the "
                    "upgrade and seize ownership/state.",
                    "function initializeV2(address owner_) external "
                    "onlyOwner reinitializer(2) { /* ... */ }\n"
                    "// or run the migration atomically in "
                    "upgradeToAndCall.",
                    f.line, f.end_line)
            elif not once_mods and not flag_guard:
                detail = ("its initialized flag is checked but never "
                          "set, so the check passes on every call"
                          if checked_flags else
                          "it has no initializer/reinitializer "
                          "modifier and no initialized-flag check")
                add(("init", c.name, f.name),
                    "deep-unprotected-initialize",
                    f"Deep audit: {f.name}() can be called again "
                    "(no initializer guard)", "critical", "high", ev,
                    "Structural check: this public initializer: "
                    + detail + ", so anyone can re-run it and seize "
                    "ownership/state of the proxy.",
                    "function initialize(address owner_) external "
                    "initializer {\n"
                    "    require(owner_ != address(0), \"zero owner\");\n"
                    "    __Ownable_init(owner_); }\n"
                    "// + constructor() { _disableInitializers(); }",
                    f.line, f.end_line)
            continue

        # -- VRF fulfill callback open to anyone: only the coordinator
        # may deliver randomness; an internal override behind
        # VRFConsumerBase.rawFulfillRandomWords is fine.
        if re.match(r"(raw)?[Ff]ulfill(RandomWords|Randomness|"
                    r"_randomness)?$", f.name) and f.public \
                and not f.guarded \
                and id(f) not in bypass_replace:
            bypass_replace.add(id(f))
            add(("vrf", c.name, f.name),
                "deep-vrf-callback-unguarded",
                f"Deep audit: {f.name}() VRF callback accepts "
                "randomness from any caller",
                "critical", "high", ev,
                "Structural check: this public VRF fulfill callback "
                "never checks msg.sender is the VRF coordinator, so "
                "anyone can deliver chosen 'random' words and win "
                "whatever the callback pays out.",
                "function rawFulfillRandomWords(uint256 id, "
                "uint256[] calldata words) external {\n"
                "    require(msg.sender == coordinator, "
                "\"only coordinator\");\n"
                "    fulfillRandomWords(id, words); }\n"
                "// or inherit VRFConsumerBase and keep "
                "fulfillRandomWords internal.",
                f.line, f.end_line)

        # -- upgrade authority
        if is_upgrade and id(f) not in bypass_replace:
            empty_auth = (f.name == "_authorizeUpgrade"
                          and not f.guarded
                          and len(re.sub(r"\s|//.*", "", f.body)) < 40)
            if not f.guarded:
                add(("upgrade", c.name, f.name),
                    "deep-unguarded-upgrade",
                    f"Deep audit: {f.name}() upgrades logic without "
                    "access control", "critical", "high", ev,
                    "Structural check: the upgrade path has no owner/role "
                    "guard" + (" and _authorizeUpgrade is effectively "
                               "empty" if empty_auth else "") +
                    ", so anyone may replace the contract logic.",
                    "function _authorizeUpgrade(address) internal "
                    "override onlyOwner {}",
                    f.line, f.end_line)

        # -- mint / burn paths
        _asset_pull = bool(re.search(
            r"(?:safe)?[Tt]ransferFrom\s*\(\s*(?:msg\.sender|"
            r"_msgSender\s*\(\s*\))|doTransferIn\s*\(|"
            r"\w+\s*\[\s*msg\.sender\s*\]\s*-=|"
            r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)",
            body_all))
        backed_mint = bool(re.search(
            r"_mint\s*\([^)]*msg\.value", body_all)) or (
            f.payable and f.name in ("deposit", "depositTo", "receive",
                                     "fallback")) or \
            _erc4626_vault_mint(c, f, body_all) or (
            _asset_pull and re.match(
                r"deposit|stake|addLiquidity|buy|supply|borrow|repay|"
                r"liquidate|seize|leverage|cross|handle|clear|refund|"
                r"initiate|claim|mint", f.name)) or (
            # internal share/debt mint inside market accounting, not
            # a mint-named entry: recipient/amount are computed, and
            # collateral/debt state is checked in the same path
            not re.match(r"mint", f.name) and re.search(
                r"collateral|debt|shares|totalAssets|exchangeRate|"
                r"liquidity|healthFactor|accountLiquidity", body_all,
                re.I))
        if is_mint and backed_mint:
            # 1:1 ETH-backed wrap, or ERC4626 shares minted against
            # assets pulled from the caller: public by design, not
            # an unguarded free mint.
            is_mint = False
        if _erc4626_vault_exit(c, f, body_all):
            # Shares burned from owner only against caller's
            # allowance: the standard ERC4626 exit, not a sweep.
            is_withdraw = False
            is_burn = False
            backed_mint = True  # supply write is share accounting
        if is_mint and id(f) not in bypass_replace:
            if not f.guarded:
                add(("mint", c.name, f.name),
                    "deep-unguarded-mint",
                    f"Deep audit: {f.name}() mints without access control",
                    "critical", "high", ev,
                    "Structural check: a public mint path (directly or via "
                    "an internal helper) has no owner/role guard in its "
                    "modifiers or body.",
                    "function mint(address to, uint256 amt) external "
                    "onlyOwner {\n"
                    "    require(totalSupply() + amt <= MAX_SUPPLY, "
                    "\"cap\");\n    _mint(to, amt);\n}",
                    f.line, f.end_line)
            else:
                capped = bool(re.search(
                    r"(totalSupply|supply)\s*(\(\))?\s*\+[^;]*(<=|<)[^;]*"
                    r"(cap|max|MAX|limit)|require\s*\([^;]*(cap|MAX_SUPPLY)",
                    body_all, re.I))
                if not capped:
                    add(("mintcap", c.name, f.name),
                        "deep-uncapped-mint",
                        f"Deep audit: {f.name}() has no supply cap on "
                        "any mint path", "low", "medium", ev,
                        "Structural check: every mint path was read; none "
                        "checks a maximum supply, so the mint authority "
                        "can inflate without limit.",
                        "// Immutable MAX_SUPPLY checked inside mint().",
                        f.line, f.end_line)
        _burn_backed = bool(re.search(
            r"_burn\s*\(\s*(?:msg\.sender|_msgSender\s*\(\s*\))|"
            r"_spendAllowance|allowances?\s*\[[^\]]+\]\s*\[\s*"
            r"(?:msg\.sender|_msgSender)|"
            r"\w+\s*\[\s*msg\.sender\s*\]\s*(?:-=|=\s*0)|"
            r"super\.burnFrom", body_all)) or (
            re.match(r"withdraw|redeem|exit|unstake|removeLiquidity|"
                     r"liquidate|seize|repay|sell", f.name)
            and re.search(r"safeTransfer|transfer\s*\(|shares|"
                          r"liquidity|collateral", body_all, re.I))
        if is_burn and not _burn_backed and id(f) not in bypass_replace and not f.guarded and re.search(
                r"_burn\s*\(\s*(?!msg\.sender|_msgSender)", body_all):
            add(("burn", c.name, f.name),
                "deep-unguarded-burn",
                f"Deep audit: {f.name}() can burn another account's "
                "tokens without access control", "high", "medium", ev,
                "Structural check: burn targets an arbitrary account and "
                "the function has no owner/role guard.",
                "// Burn only msg.sender's balance, or guard with "
                "onlyOwner/role + allowance.",
                f.line, f.end_line)

        # -- withdraw / sweep without guard (own-balance excluded)
        if is_withdraw and id(f) not in bypass_replace and not f.guarded:
            own_balance = bool(re.search(
                r"\w+\s*\[\s*msg\.sender\s*\]|"
                r"_burn\s*\(\s*msg\.sender", body_all))
            sends = bool(f.calls) or bool(re.search(
                r"safeTransfer|transfer\s*\(", body_all))
            if sends and not own_balance:
                add(("withdraw", c.name, f.name),
                    "deep-unguarded-withdraw",
                    f"Deep audit: {f.name}() moves funds out without "
                    "access control", "critical", "medium", ev,
                    "Structural check: a public withdraw/sweep path sends "
                    "value/tokens and neither checks the caller nor "
                    "limits itself to the caller's recorded balance.",
                    "function withdraw() external onlyOwner { ... }\n"
                    "// or pay out only balances[msg.sender], zeroed first.",
                    f.line, f.end_line)

        # -- unguarded sensitive state writes (+ paired-setter asymmetry)
        if (not f.guarded and id(f) not in bypass_replace
                and f.name not in ("constructor",)):
            done_vars = set()
            for var, _pos, cat in f.writes_all:
                if not cat or var in done_vars:
                    continue
                # standard ERC20 bookkeeping is not an admin surface
                if f.name in ("transfer", "transferFrom", "approve",
                              "increaseAllowance", "decreaseAllowance"):
                    continue
                if cat[1] == "supply" and (
                        is_mint or is_burn or backed_mint
                        or f.name in ("deposit", "depositTo", "receive",
                                      "fallback", "withdraw",
                                      "withdrawTo")):
                    continue
                # Accounting paths update pooled/fee/supply state by
                # design; only privileged categories with a direct
                # caller-parameter assignment are admin surface there.
                _acct_fn = bool(re.match(
                    r"deposit|withdraw|redeem|stake|unstake|swap|buy|"
                    r"sell|addLiquidity|removeLiquidity|borrow|repay|"
                    r"liquidate|seize|claim|supply|createPool|mint|burn",
                    f.name))
                _param_assign = any(re.search(
                    r"\b" + re.escape(var) +
                    r"\b\s*(?:\[[^\]]+\]\s*)?=\s*[^;]*\b" +
                    re.escape(pn) + r"\b", body_all)
                    for pn in _sol_param_names(f.params))
                if _acct_fn and cat[1] not in (
                        "ownership/admin", "proxy implementation/admin",
                        "role/admin membership",
                        "trusted caller/relayer"):
                    continue
                if cat[1] in ("fee/tax", "oracle/DEX address",
                              "fund recipient", "supply",
                              "trading limit") and not _param_assign \
                        and not re.match(r"set|update|change|configure",
                                         f.name):
                    continue
                done_vars.add(var)
                sev, label = cat
                paired = [g for g in writers.get((c.name, var), [])
                          if g.guarded and g is not f and re.match(
                              r"set|update|change|configure|migrate",
                              g.name)]
                if paired:
                    add(("paired", c.name, f.name, var),
                        "deep-paired-setter-unguarded",
                        f"Deep audit: {f.name}() writes {label} state "
                        f"'{var}' unguarded while "
                        f"{paired[0].name}() is guarded",
                        sev, "high", ev,
                        "Cross-function check: one path that changes "
                        f"'{var}' requires a privileged caller, this "
                        "public path does not — the guard on the other "
                        "setter gives no protection.",
                        f"function {f.name}(...) external onlyOwner "
                        f"{{ {var} = ...; }}",
                        f.line, f.end_line)
                else:
                    add(("senswrite", c.name, f.name, var),
                        "deep-unguarded-sensitive-write",
                        f"Deep audit: {f.name}() writes {label} state "
                        f"'{var}' without access control",
                        sev, "high", ev,
                        "Structural check: this public function writes "
                        f"sensitive state '{var}' and has no owner/role "
                        "guard in its modifiers or body.",
                        f"function {f.name}(...) external onlyOwner "
                        f"{{ {var} = ...; }}",
                        f.line, f.end_line)

        _p6 = _phase6_issues(c, f, body_all)
        _p7 = _phase7_issues(c, f, body_all)
        # -- CEI / reentrancy: external call before later state write
        # (phase-6's richer state-after-call finding supersedes it)
        # send()/ETH transfer() forward a 2300-gas stipend: a
        # state-changing reentrant call is largely (not
        # absolutely) priced out, so stipend-only CEI is medium,
        # not high (Hermes FP kill-test).
        _eff_calls = [c for c in f.calls
                      if c[0] not in ("send", "transfer")]
        _cei_calls = _eff_calls or f.calls
        if _cei_calls and f.writes and not f.non_reentrant and not any(
                _i[0] in ("deep-reentrancy-cei",
                          "deep-refund-before-accounting",
                          "deep-callback-caller-unvalidated")
                for _i in _p6 + _p7):
            first_call = _cei_calls[0]
            later = [w for w in f.writes if w[1] > first_call[1]]
            if later:
                sev = "high" if first_call[0] == "call" else "medium"
                add(("cei", c.name, f.name),
                    "deep-reentrancy-cei",
                    f"Deep audit: {f.name}() makes an external call "
                    "before updating state (CEI violation)",
                    sev, "high", ev,
                    "Structural check: in this function an external call "
                    f"({first_call[2]}) happens before state write(s) to "
                    + ", ".join(sorted({w[0] for w in later})) +
                    ", with no nonReentrant guard — a receiver can "
                    "re-enter with stale state.",
                    "// Checks-Effects-Interactions: update state first, "
                    "then call; add nonReentrant.",
                    f.line, f.end_line)

        # -- oracle staleness: read directly or via a direct helper;
        # validation may live in a helper and the updated-at variable
        # may have any name (audit-4 FP class).
        if _oracle_checked(c, f) is False:
            add(("oracle", c.name, f.name),
                "deep-oracle-staleness",
                f"Deep audit: {f.name}() reads Chainlink price without "
                "staleness check", "high", "high", ev,
                "Per-function check: latestRoundData() is consumed here "
                "(directly or via a helper) with no age validation of "
                "the round's updated-at timestamp against "
                "block.timestamp in this function or its helpers.",
                "(uint80 roundId, int256 price,, uint256 updatedAt, "
                "uint80 answeredInRound) = feed.latestRoundData();\n"
                "require(price > 0 && updatedAt != 0 && "
                "answeredInRound >= roundId && updatedAt <= "
                "block.timestamp && block.timestamp - updatedAt <= "
                "heartbeat, \"stale\");",
                f.line, f.end_line)

        # -- signature binding: nonce consumed, amount in hash,
        # permit deadline enforced (specific issues), plus the
        # generic no-nonce/deadline replay check.
        for _sid, _title, _sev, _why, _fix in _signature_issues(
                c, f, body_all):
            add((_sid, c.name, f.name), _sid, _title, _sev, "high",
                ev, _why, _fix, f.line, f.end_line)
        for _sid, _title, _sev, _conf, _why, _fix in _phase2_issues(
                c, f, body_all):
            add((_sid, c.name, f.name), _sid, _title, _sev, _conf,
                ev, _why, _fix, f.line, f.end_line)
        for _sid, _title, _sev, _conf, _why, _fix in _phase3_issues(
                c, f, body_all):
            add((_sid, c.name, f.name), _sid, _title, _sev, _conf,
                ev, _why, _fix, f.line, f.end_line)
        for _sid, _title, _sev, _conf, _why, _fix in _phase5_issues(
                c, f, body_all):
            add((_sid, c.name, f.name), _sid, _title, _sev, _conf,
                ev, _why, _fix, f.line, f.end_line)
        for _sid, _title, _sev, _conf, _why, _fix in _p6:
            add((_sid, c.name, f.name), _sid, _title, _sev, _conf,
                ev, _why, _fix, f.line, f.end_line)
        for _sid, _title, _sev, _conf, _why, _fix in _p7:
            add((_sid, c.name, f.name), _sid, _title, _sev, _conf,
                ev, _why, _fix, f.line, f.end_line)
        if re.search(r"ecrecover\s*\(|ECDSA\.recover|tryRecover",
                     f.body):
            if not re.search(r"nonce|deadline|DOMAIN|domainSeparator|"
                             r"usedHashes|_useNonce", body_all, re.I):
                add(("sig", c.name, f.name),
                    "deep-signature-replay",
                    f"Deep audit: {f.name}() verifies signatures with "
                    "no nonce/deadline", "high", "medium", ev,
                    "Per-function check: signature recovery is used with "
                    "no nonce, deadline or domain separation visible in "
                    "this function or its helpers — signatures may be "
                    "replayable.",
                    "// EIP-712 with nonce + deadline + domain separator "
                    "(OpenZeppelin ECDSA/EIP712).",
                    f.line, f.end_line)

        # -- public credit: supply/balance increased by a caller-chosen
        # amount with no payment, proof or guard (free-mint claim)
        param_names = re.findall(r"\b(?:uint\d*|int\d*)\s+(\w+)", f.params)
        credits = bool(re.search(
            r"\w+\s*\[[^\]]+\]\s*\+=|_mint\s*\(", body_all))
        supply_write = any(cat and cat[1] == "supply"
                           for _v, _p, cat in f.writes) or bool(re.search(
            r"\b(total|supply|minted)\w*\s*\+=", body_all, re.I))
        proof = bool(re.search(
            r"msg\.value|msg\.tokenvalue|ecrecover|ECDSA|merkle|Merkle|proof|claimable|"
            r"allowlist|whitelist|_spendAllowance|transferFrom|"
            r"safeTransferFrom", body_all))
        if (not f.guarded and id(f) not in bypass_replace
                and not is_mint and credits and supply_write
                and param_names and not proof
                and f.name not in ("transfer", "transferFrom", "approve",
                                   "deposit", "depositTo", "receive",
                                   "fallback", "constructor")):
            add(("credit", c.name, f.name),
                "deep-unguarded-credit",
                f"Deep audit: {f.name}() credits balances/supply by a "
                "caller-chosen amount with no payment or proof",
                "high", "medium", ev,
                "Structural check: a public function increases recorded "
                "balances and total supply by an amount parameter, with "
                "no access control, payment (msg.value), signature/"
                "merkle proof or allowance spend visible — anyone can "
                "credit themselves for free.",
                "// Charge for it or prove eligibility:\n"
                "require(msg.value >= price * amount, \"underpaid\");\n"
                "// or verify a signature/merkle proof + mark claimed.",
                f.line, f.end_line)

        # -- payable function that credits/mints but ignores msg.value
        if (f.payable and "msg.value" not in body_all
                and "msg.tokenvalue" not in body_all
                and "msg.tokenid" not in body_all
                and (credits or is_mint or re.match(
                    r"buy|mint|purchase|claim", f.name))
                and f.name not in ("receive", "fallback")):
            add(("payable", c.name, f.name),
                "deep-payable-ignores-value",
                f"Deep audit: payable {f.name}() never checks msg.value",
                "high", "medium", ev,
                "Structural check: this payable function credits/mints "
                "but never reads msg.value, so the asset can be taken "
                "for free (or for 1 wei).",
                "require(msg.value >= price * amount, \"underpaid\");\n"
                "// refund any excess; never credit before this check.",
                f.line, f.end_line)

        # -- transferFrom implementation without allowance enforcement
        if f.name == "transferFrom" and f.writes and not re.search(
                r"allowance|_spendAllowance|super\.transferFrom",
                body_all, re.I):
            add(("tfrom", c.name, f.name),
                "deep-transferfrom-no-allowance",
                "Deep audit: transferFrom() moves balances with no "
                "allowance check", "critical", "high", ev,
                "Structural check: this transferFrom implementation "
                "debits/credits balances and never reads or spends an "
                "allowance — anyone can move anyone else's tokens.",
                "uint256 allowed = allowance[from][msg.sender];\n"
                "require(allowed >= amount, \"allowance\");\n"
                "if (allowed != type(uint256).max) "
                "allowance[from][msg.sender] = allowed - amount;",
                f.line, f.end_line)

        # -- fee/tax setter with no upper bound (honeypot surface)
        for var, _pos, cat in f.writes_all:
            if cat and cat[1] == "fee/tax" and param_names and not re.search(
                    r"require\s*\([^;]*(<=|<)\s*(MAX|10000|1000|100\b)|"
                    r"if\s*\([^)]*(>|>=)[^)]*\)\s*revert", body_all):
                add(("feebound", c.name, f.name, var),
                    "deep-unbounded-fee",
                    f"Deep audit: {f.name}() sets '{var}' with no upper "
                    "bound", "medium", "medium", ev,
                    "Structural check: the fee/tax value is written "
                    "straight from a parameter with no maximum check — "
                    "it can be raised to 100% (honeypot) even by a "
                    "legitimate-looking owner key.",
                    f"require({param_names[0]} <= MAX_FEE_BPS, "
                    "\"fee too high\");  // e.g. MAX_FEE_BPS = 1000 (10%)",
                    f.line, f.end_line)
                break

        # -- unchecked arithmetic on caller-influenced values
        for um in re.finditer(r"unchecked\s*\{", f.body):
            block_end = _match(f.body, um.end() - 1, "{", "}")
            block = f.body[um.end():block_end]
            if re.search(r"\+=|-=|\*=", block) and any(
                    re.search(r"\b" + re.escape(pn) + r"\b", block)
                    for pn in param_names):
                add(("unchecked", c.name, f.name),
                    "deep-unchecked-arithmetic",
                    f"Deep audit: {f.name}() does unchecked arithmetic "
                    "on a parameter", "medium", "medium", ev,
                    "Structural check: arithmetic inside unchecked{} "
                    "uses a caller-supplied amount, so overflow wraps "
                    "silently instead of reverting.",
                    "// Drop unchecked{} here (0.8 checks by default), "
                    "or prove the bound first:\n"
                    "require(amount <= MAX_AMOUNT, \"too large\");",
                    f.line, f.end_line)
                break

        # -- guard that only runs after an external call: the callee
        # observes/exploits state before the check can revert
        if f.calls and f.guarded:
            guard_m = _SENDER_CHECK.search(f.body)
            if guard_m and f.calls[0][1] < guard_m.start() and not any(
                    m in guard_mods or (m not in c.modifiers
                                        and _GUARD_MOD.search(m))
                    for m in f.modifiers):
                add(("guardlate", c.name, f.name),
                    "deep-guard-after-call",
                    f"Deep audit: {f.name}() calls out before its "
                    "access check", "high", "medium", ev,
                    "Structural check: the external call happens before "
                    "the msg.sender check in the body. A revert later "
                    "rolls back state, but the callee already ran with "
                    "privileged context/callbacks.",
                    "// Move the access check to the first line, before "
                    "any external call.",
                    f.line, f.end_line)

        # -- delegatecall reachable from this entry: severity by
        # who controls target/data and whether a guard binds caller.
        _dc = _delegatecall_class(c, f)
        if _dc:
            _sev, _reason = _dc
            if _sev == "critical":
                add(("delegatecall", c.name, f.name),
                    "deep-unguarded-delegatecall",
                    f"Deep audit: {f.name}() reaches delegatecall "
                    "without access control", "critical", "medium",
                    ev,
                    "Structural check: " + _reason + ". delegatecall "
                    "runs foreign code in this contract's storage.",
                    "// Never delegatecall to a caller-chosen target "
                    "or with caller-supplied calldata. Fixed trusted "
                    "implementation only, guarded upgrade path "
                    "(proxy pattern).",
                    f.line, f.end_line)
            elif f.guarded:
                add(("delegatecall", c.name, f.name),
                    "deep-guarded-delegatecall",
                    f"Deep audit: {f.name}() delegatecall is guarded "
                    "(centralization risk)", "medium", "medium", ev,
                    "Structural check: " + _reason + ".",
                    "// Keep the guard; put that privileged caller "
                    "behind a multisig + timelock and document it. "
                    "Do not remove the guard.",
                    f.line, f.end_line)
            else:
                add(("delegatecall", c.name, f.name),
                    "deep-proxy-delegatecall",
                    f"Deep audit: {f.name}() delegatecalls a fixed "
                    "implementation (proxy pattern)", "medium",
                    "medium", ev,
                    "Structural check: " + _reason + ".",
                    "// Verify who can change the implementation "
                    "(multisig + timelock) and that implementation "
                    "functions guard their own callers.",
                    f.line, f.end_line)

        # -- inline-assembly sinks (call/selfdestruct/sstore/create/
        # log/staticcall) judged with caller() guard binding. The
        # asm finding is the precise one: drop the generic
        # withdraw/sensitive-write/upgrade finding for the same
        # function so one bug is not counted twice.
        if "assembly" in body_all:
            _asm = _asm_findings(c, f)
            if any(s[3] in ("critical", "high") for s in _asm):
                _generic = {"deep-unguarded-withdraw",
                            "deep-unguarded-sensitive-write",
                            "deep-paired-setter-unguarded",
                            "deep-unguarded-upgrade"}
                findings[:] = [
                    x for x in findings
                    if not (x["id"] in _generic
                            and x.get("line") == f.line)]
            for _key, _fid, _title, _sev, _conf, _ev, _why, _fix in \
                    _asm:
                add(_key, _fid, _title, _sev, _conf, _ev, _why,
                    _fix, f.line, f.end_line)

    # ---- bypass checks across functions / mechanisms ----
    def _param_names(f):
        return re.findall(r"\b(?:address|uint\d*|int\d*|bool|bytes32)"
                          r"(?:\s+(?:calldata|memory))?\s+(\w+)", f.params)

    def _balance_vars(f):
        body = f.body_all or f.body
        deb = set(re.findall(r"(\w+)\s*\[[^\]]+\]\s*(?:-=|=\s*0\b)", body))
        cred = set(re.findall(r"(\w+)\s*\[[^\]]+\]\s*\+=", body))
        return deb, cred

    def _pause_checked_vars(c, f):
        texts = [f.body_all or f.body] + [
            c.modifiers[m] for m in f.modifiers if m in c.modifiers]
        out = set()
        for text in texts:
            for m in re.finditer(
                    r"require\s*\(\s*!\s*([A-Za-z_]\w*)|"
                    r"if\s*\(\s*([A-Za-z_]\w*)\s*\)\s*"
                    r"(?:\{\s*)?(revert|throw)|"
                    r"require\s*\(\s*([A-Za-z_]\w*)\s*==\s*false",
                    text):
                var = m.group(1) or m.group(2) or m.group(4)
                if var and re.search(r"paus|frozen|halted|stopped",
                                     var, re.I):
                    out.add(var)
        return out

    def _pause_setter_vars(c):
        out = set()
        for g in c.functions:
            if re.match(r"pause|unpause|setPaused|togglePause|"
                        r"emergencyStop|halt|freeze", g.name):
                for var, _p, _cat in g.writes_all:
                    if re.search(r"paus|frozen|halted|stopped",
                                 var, re.I):
                        out.add(var)
        return out

    def _pause_checked(c, f):
        checked_vars = _pause_checked_vars(c, f)
        setter_vars = _pause_setter_vars(c)
        if checked_vars and setter_vars:
            # Checking a different variable than pause() sets is
            # checking nothing (audit-4 pause var mismatch).
            return bool(checked_vars & setter_vars)
        if checked_vars:
            return True
        if any(re.search(r"whenNotPaused|notPaused", m, re.I)
               for m in f.modifiers):
            return True
        body = f.body_all or f.body
        return bool(re.search(
            r"_requireNotPaused|requireNotPaused", body))

    for c, f in pairs:
        if not f.public or c.kind == "interface":
            continue
        body_all = _body_plus_helpers(c, f)
        ev = f.header

        # -- signature signer bypass: recovered signer never bound to
        # an expected identity (only != address(0), or not checked)
        rec = re.search(
            r"(?:address\s+)?(\w+)\s*=\s*(?:ecrecover|ECDSA\.recover|"
            r"tryRecover)\s*\(", body_all) if (
            "ecrecover" in body_all or "recover" in body_all) else None
        if not f.view and (rec or ("ecrecover" in body_all
                   and re.search(r"ecrecover\s*\(|ECDSA\.recover",
                                 body_all))):
            var = rec.group(1) if rec else None
            bound = False
            if var:
                v = re.escape(var)
                bound = bool(re.search(
                    r"\b" + v + r"\s*==\s*(?!address\s*\(\s*0)"
                    r"\w+|\w+\s*==\s*" + v + r"\b|"
                    r"\w+\s*\[\s*" + v + r"\s*\]|"
                    # if (signer != owner) revert ...; — the
                    # OpenZeppelin ERC20Permit shape binds the
                    # signer just as == does (address(0) excluded).
                    r"if\s*\(\s*" + v + r"\s*!=\s*"
                    r"(?!address\s*\(\s*0)[A-Za-z_]\w*\s*\)\s*"
                    r"(?:\{\s*)?(?:revert|throw)|"
                    r"if\s*\(\s*(?!address\s*\(\s*0)[A-Za-z_]\w*\s*!=\s*"
                    + v + r"\s*\)\s*(?:\{\s*)?(?:revert|throw)",
                    body_all))
            else:
                # Inline recovery compared either direction:
                # ecrecover(...) == holder AND holder == ecrecover(...)
                # (the DAI permit shape; phase-2 precision fix — the
                # reversed form was a critical FP on DAI).
                bound = bool(re.search(
                    r"(?:ecrecover|ECDSA\.recover|tryRecover)\s*"
                    r"\([^;]*\)\s*==\s*(?!address\s*\(\s*0)\w+|"
                    r"\b(?!address\s*\(\s*0)[A-Za-z_]\w*\s*==\s*"
                    r"(?:ecrecover|ECDSA\.recover|tryRecover)\s*\(",
                    body_all))
            if not bound:
                add(("bypass-sig", c.name, f.name),
                    "deep-signature-signer-bypass",
                    f"Deep audit: {f.name}() recovers a signer but "
                    "never checks who it is",
                    "critical", "high", ev,
                    "Bypass check: signature recovery runs, but the "
                    "recovered address is never compared to the "
                    "expected signer/owner/caller (a != address(0) "
                    "check is not identity), so any valid signature "
                    "from anyone is accepted.",
                    "address signer = ECDSA.recover(hash, signature);\n"
                    "require(signer != address(0) && signer == owner,\n"
                    "        \"bad signer\");",
                    f.line, f.end_line)

        # -- allowance bypass in transferFrom implementations
        if f.name == "transferFrom" and f.writes:
            names = _param_names(f)
            frm = names[0] if names else "from"
            amt = names[2] if len(names) > 2 else "amount"
            self_only = bool(re.search(
                re.escape(frm) + r"\s*==\s*msg\.sender|"
                r"msg\.sender\s*==\s*" + re.escape(frm), body_all))
            spent = bool(re.search(
                r"_spendAllowance|super\.transferFrom|"
                r"allowances?\s*\[[^\]]+\]\s*\[[^\]]+\]\s*"
                r"(-=|=\s*sub\s*\(|=[^;]*-\s*" + re.escape(amt) + r"\b)|"
                r"_decreaseAllowance", body_all))
            correct_key = bool(re.search(
                r"allowances?\s*\[\s*" + re.escape(frm) +
                r"\s*\]\s*\[\s*msg\.sender\s*\]|_spendAllowance|"
                r"super\.transferFrom", body_all))
            any_key = bool(re.search(
                r"allowances?\s*\[[^\]]+\]\s*\[[^\]]+\]", body_all))
            weak_check = bool(re.search(
                r"allowances?\s*\[[^\]]+\]\s*\[[^\]]+\]\s*"
                r"(>\s*0|!=\s*0|>=\s*1\b)", body_all)) and not re.search(
                r">=\s*" + re.escape(amt) + r"\b|<\s*" +
                re.escape(amt) + r"\b[^;]*revert", body_all)
            if not self_only and any_key and (
                    weak_check or not correct_key or not spent):
                why = ("only checks allowance > 0, not >= amount"
                       if weak_check else
                       "reads the wrong allowance key (not "
                       f"allowance[{frm}][msg.sender])"
                       if not correct_key else
                       "checks the allowance but never spends/"
                       "decrements it, so one approval can be reused "
                       "until the balance is empty")
                add(("bypass-allowance", c.name, f.name),
                    "deep-allowance-bypass",
                    f"Deep audit: transferFrom() allowance bypass — "
                    f"{why}",
                    "critical", "high", ev,
                    "Bypass check: this transferFrom " + why + ".",
                    "uint256 allowed = allowance[from][msg.sender];\n"
                    "require(allowed >= amount, \"allowance\");\n"
                    "if (allowed != type(uint256).max)\n"
                    "    allowance[from][msg.sender] = allowed - amount;",
                    f.line, f.end_line)

        # -- oracle fallback bypass: constant or spot price on failure
        if "latestRoundData" in body_all and re.search(
                r"latestRoundData\s*\(", body_all) and (
                re.search(r"catch[^{]*\{[^}]*return\s+\d", body_all)
                or re.search(r"getReserves\s*\(|\.slot0\s*\(",
                             body_all)):
            add(("bypass-oracle", c.name, f.name),
                "deep-oracle-fallback-bypass",
                f"Deep audit: {f.name}() falls back to a constant/spot "
                "price when the feed fails",
                "high", "high", ev,
                "Bypass check: when Chainlink reverts or is stale this "
                "function returns a hardcoded or spot-pool price "
                "instead of reverting, so valuation can be forced to "
                "a wrong price.",
                "// Revert on feed failure/staleness, or fall back to a\n"
                "// second checked feed — never a constant/spot price:\n"
                "require(updatedAt != 0 && block.timestamp - updatedAt\n"
                "        <= heartbeat, \"stale\");",
                f.line, f.end_line)

    # Paired-path bypasses: pause / blacklist / fee / reentrancy guard
    # applied on one balance-moving path, absent on an equivalent one.
    for c in contracts:
        if c.kind == "interface" or len(c.functions) > 1500:
            continue  # paired-path analysis is bounded (perf)
        pub = [f for f in c.functions if f.public and not f.view]
        movers = []
        for f in pub:
            deb, cred = _balance_vars(f)
            if deb and (cred or f.calls):
                movers.append((f, deb, cred))
        # pause var mismatch: mover checks a pause variable that
        # pause() never sets, so pausing changes nothing for it
        _setter_vars = _pause_setter_vars(c)
        if _setter_vars:
            for f, _deb, _cred in movers:
                if re.match(r"pause|unpause|set|update", f.name):
                    continue
                _checked = _pause_checked_vars(c, f)
                if _checked and not (_checked & _setter_vars):
                    add(("pause-mismatch", c.name, f.name),
                        "deep-pause-var-mismatch",
                        f"Deep audit: {f.name}() checks "
                        f"'{sorted(_checked)[0]}' but pause() sets "
                        f"'{sorted(_setter_vars)[0]}' — pause does "
                        "not stop this path",
                        "high", "high", f.header,
                        "Bypass check: the pause check reads a "
                        "different state variable than the one the "
                        "pause function writes, so the checked "
                        "variable stays false forever and funds move "
                        "while the contract is supposedly paused.",
                        "bool public paused;\n"
                        "function pause() external onlyOwner "
                        "{ paused = true; }\n"
                        "function withdraw() external { "
                        "require(!paused, \"paused\"); /* ... */ }\n"
                        "// one pause variable, checked on every "
                        "fund-moving path",
                        f.line, f.end_line)
        paused_paths = [(f, deb) for f, deb, _cr in movers
                        if _pause_checked(c, f)]
        blacklist_paths = [
            (f, deb) for f, deb, _cr in movers
            if re.search(r"blacklist|blocklist|denylist|banned",
                         f.body_all or f.body, re.I)
            and re.search(r"require\s*\(\s*!\s*\w*(blacklist|blocklist|"
                          r"denylist|banned)|if\s*\([^)]*(blacklist|"
                          r"blocklist|denylist)[^)]*\)\s*(revert|throw)",
                          f.body_all or f.body, re.I)]
        fee_paths = [
            (f, deb) for f, deb, _cr in movers
            if re.search(r"\*\s*\w*(fee|tax)\w*\s*/|"
                         r"(fee|tax)\w*\s*=\s*[^;]*\*",
                         f.body_all or f.body, re.I)]
        for f, deb, _cred in movers:
            if re.match(r"pause|unpause|set|update|grant|revoke",
                        f.name):
                continue
            for label, paths, checked, fid, sev, fix in (
                ("pause", paused_paths, _pause_checked(c, f),
                 "deep-pause-bypass", "high",
                 "function claim() external whenNotPaused { ... }\n"
                 "// apply the pause check to every fund-moving path"),
                ("blacklist", blacklist_paths, bool(re.search(
                    r"blacklist|blocklist|denylist|banned",
                    f.body_all or f.body, re.I)),
                 "deep-blacklist-bypass", "high",
                 "require(!blacklist[from], \"blacklisted\");\n"
                 "// check the debited account on every transfer path"),
                ("fee", fee_paths, bool(re.search(
                    r"fee|tax", f.body_all or f.body, re.I)),
                 "deep-fee-bypass", "medium",
                 "// Apply the same fee on every transfer path, or\n"
                 "// remove the fee-free equivalent function."),
            ):
                others = [g for g, gdeb in paths
                          if g is not f and (gdeb & deb)]
                if others and not checked:
                    add((fid, c.name, f.name), fid,
                        f"Deep audit: {f.name}() bypasses the {label} "
                        f"applied in {others[0].name}()",
                        sev, "high" if label != "fee" else "medium",
                        f.header,
                        f"Bypass check: {others[0].name}() enforces "
                        f"the {label} on the same balances, this "
                        "equivalent public path does not, so the "
                        f"{label} can be walked around.",
                        fix, f.line, f.end_line)
        # cross-function reentrancy-guard bypass
        nr_paths = [(f, {v for v, _p, _cat in f.writes})
                    for f in pub if f.non_reentrant and f.calls]
        for f in pub:
            if f.non_reentrant or not f.calls:
                continue
            fvars = {v for v, _p, _cat in f.writes}
            others = [g for g, gvars in nr_paths
                      if g is not f and (gvars & fvars)]
            if others:
                add(("bypass-xreentrancy", c.name, f.name),
                    "deep-reentrancy-guard-bypass",
                    f"Deep audit: {f.name}() has no reentrancy guard "
                    f"while {others[0].name}() does (shared state)",
                    "medium", "medium", f.header,
                    "Bypass check: both functions move funds against "
                    "the same state, but only one is nonReentrant — "
                    "a receiver can re-enter through the unguarded "
                    "path while the guarded one is mid-call.",
                    "function claim() external nonReentrant { ... }\n"
                    "// one shared guard for every fund-moving path",
                    f.line, f.end_line)

    # Access matrix + fund-flow summary (meta only, no score impact):
    # which public functions are sensitive / can move funds out, and
    # whether each is guarded (incl. via multi-level internal calls).
    access_matrix, fund_flow = [], []
    for c, f in pairs:
        if not f.public or f.view or c.kind == "interface":
            continue
        body_all = f.body_all or f.body
        actions = []
        if re.match(r"mint", f.name) or "_mint(" in body_all:
            actions.append("mint")
        if re.match(r"burn", f.name) or "_burn(" in body_all:
            actions.append("burn")
        if re.match(r"upgrade|setImplementation|_authorizeUpgrade", f.name):
            actions.append("upgrade")
        if re.match(r"initialize|reinitialize", f.name):
            actions.append("initialize")
        sens = sorted({cat[1] for _v, _p, cat in f.writes_all if cat})
        if sens:
            actions.append("sensitive-write:" + ",".join(sens))
        via = sorted({k for k, _p, _t in f.calls})
        outflow = bool(re.match(
            r"withdraw|sweep|rescue|recover|drain|claim", f.name)) or \
            any(k in ("transfer", "send") for k in via) or \
            bool(re.search(r"\.call\s*\{[^}]*value|safeTransfer\s*\(",
                           body_all))
        if outflow:
            actions.append("fund-outflow")
            fund_flow.append({"function": f.name, "contract": c.name,
                              "guarded": bool(f.guarded),
                              "via": via or ["name"]})
        if actions:
            access_matrix.append({"function": f.name, "contract": c.name,
                                  "guarded": bool(f.guarded),
                                  "actions": actions})
    meta = {
        "language": "solidity",
        "units_label": "contract(s)",
        "contracts": len(contracts),
        "functions_analyzed": len(pairs),
        "functions_total": _total_funcs,
        "functions_skipped": _skipped,
        "partial": bool(_skipped),
        "coverage": (f"partial ({_skipped} functions skipped)"
                     if _skipped else "full"),
        "state_variables": sum(len(c.state_vars) for c in contracts),
        "modifiers": sum(len(c.modifiers) for c in contracts),
        "guarded_functions": sum(1 for _c, f in pairs if f.guarded),
        "external_calls": sum(len(f.calls) for _c, f in pairs),
        "deep_findings": len(findings),
        "call_graph_edges": sum(len(f.reachable) for _c, f in pairs),
        "access_matrix": access_matrix[:30],
        "access_matrix_total": len(access_matrix),
        "fund_flow": fund_flow[:30],
        "fund_flow_total": len(fund_flow),
        "parser": "lightweight structural (not a compiler AST)",
        "_guarded_ranges": [[f.line, f.end_line] for _c, f in pairs
                             if f.guarded],
        "_nonreentrant_ranges": [[f.line, f.end_line]
                                  for _c, f in pairs if f.non_reentrant],
    }
    return findings, meta


# ======================================================================
# Deep Audit stage 2 — Rust / Move / TON structural analysis.
# Same contract as stage 1: returns (findings, meta) where findings use
# the scanner shape plus private _end (function end line) for dedupe,
# and meta carries _guarded_ranges for false-positive suppression.
# Lightweight parsers, NOT compiler ASTs, NOT an audit.
# ======================================================================

class _GFn:
    __slots__ = ("name", "public", "params", "body", "line", "end_line",
                 "header", "guarded", "actions", "writes", "reachable",
                 "body_all", "attrs", "_accounts")

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)
        self.guarded = False
        self.actions = set()
        self.writes = []          # sensitive field names written
        self.reachable = []
        self.body_all = ""
        self.attrs = getattr(self, "attrs", "")
        self._accounts = None


def _g_meta(language, units_label, units, fns, findings, extra=None):
    access, fund = [], []
    for f in fns:
        if not f.public:
            continue
        if f.actions:
            access.append({"function": f.name,
                           "guarded": bool(f.guarded),
                           "actions": sorted(f.actions)})
        if "fund-outflow" in f.actions or "withdraw" in f.actions:
            fund.append({"function": f.name,
                         "guarded": bool(f.guarded),
                         "via": sorted(f.actions)})
    meta = {
        "language": language,
        "units_label": units_label,
        "contracts": units,
        "functions_analyzed": len(fns),
        "guarded_functions": sum(1 for f in fns if f.guarded),
        "deep_findings": len(findings),
        "call_graph_edges": sum(len(f.reachable) for f in fns),
        "access_matrix": access[:30],
        "access_matrix_total": len(access),
        "fund_flow": fund[:30],
        "fund_flow_total": len(fund),
        "parser": "lightweight structural (not a compiler AST)",
        "_guarded_ranges": [[f.line, f.end_line] for f in fns if f.guarded],
        "_nonreentrant_ranges": [],
    }
    if extra:
        meta.update(extra)
    return meta


def _g_link(fns, guard_rx, guard_fn=None):
    """Resolve internal calls, propagate guards transitively only
    through unconditional call sites, build a bounded transitive
    body per function. guard_fn(f) replaces the regex when given
    (binding-aware guard evaluation per language)."""
    by_name = {}
    for f in fns:
        by_name.setdefault(f.name, []).append(f)
    for idx, f in enumerate(fns):
        if idx % 512 == 511:
            _check_deadline()
        called = set(re.findall(r"(?<![\w.])([A-Za-z_]\w*)\s*\(", f.body))
        called |= set(re.findall(r"\.\s*([A-Za-z_]\w*)\s*\(", f.body))
        called |= set(re.findall(r"::\s*([A-Za-z_]\w*)\s*\(", f.body))
        f.reachable = [g for nm in called if nm != f.name
                       for g in by_name.get(nm, [])]
        if guard_fn is not None:
            if guard_fn(f):
                f.guarded = True
        elif guard_rx.search(f.body):
            f.guarded = True
    uncond = {id(f): _unconditional_calls(f.body) for f in fns}
    changed = True
    while changed:
        _check_deadline()
        changed = False
        for f in fns:
            if f.guarded:
                continue
            for g in f.reachable:
                if g.guarded and g.name in uncond[id(f)]:
                    f.guarded = True
                    changed = True
                    break
    max_depth = 2 if len(fns) > 1500 else 6
    _body_cap = 8000 if len(fns) > 1500 else 160000
    for _idx, f in enumerate(fns):
        if _idx % 512 == 511:
            _check_deadline()
        seen, parts, frontier = {id(f)}, [f.body], list(f.reachable)
        depth = 0
        while frontier and depth < max_depth:
            nxt = []
            for g in frontier:
                if id(g) in seen:
                    continue
                seen.add(id(g))
                parts.append(g.body)
                nxt.extend(g.reachable)
            frontier, depth = nxt, depth + 1
        f.body_all = "\n".join(parts)[:_body_cap]
    return fns


def _cap_fns(fns):
    """(kept, total, skipped) under MAX_FUNCTIONS_ANALYZED."""
    total = len(fns)
    if total <= MAX_FUNCTIONS_ANALYZED:
        return fns, total, 0
    return fns[:MAX_FUNCTIONS_ANALYZED], total, \
        total - MAX_FUNCTIONS_ANALYZED


def _partial_meta_extra(total, skipped):
    if not skipped:
        return {"functions_total": total, "functions_skipped": 0,
                "partial": False, "coverage": "full"}
    return {"functions_total": total, "functions_skipped": skipped,
            "partial": True,
            "coverage": f"partial ({skipped} functions skipped)"}


_SENS_FIELD = re.compile(
    r"(authority|admin|owner|fee|tax|paused|pause|blacklist|supply|"
    r"treasury|recipient|oracle|upgrade|config|rate|limit)", re.I)


def _sens_writes(body):
    out = []
    for m in re.finditer(
            r"\.([A-Za-z_]\w*)\s*(\[[^\]]*\]\s*)?(\+\+|--|\+=|-=|\*=|/=|"
            r"=(?![=>]))", body):
        if _SENS_FIELD.search(m.group(1)):
            out.append(m.group(1))
    # Soroban/CosmWasm storage writes keyed by a sensitive key:
    # .set(&DataKey::Fee, &fee), .set(&ADMIN, &admin)
    for m in re.finditer(
            r"\.set\s*\(\s*&?\s*(?:\w+::)?([A-Za-z_]\w*)\s*,", body):
        if _SENS_FIELD.search(m.group(1)):
            out.append(m.group(1).lower())
    if re.search(r"CONFIG\.save|config\.save|\.save\s*\([^;]*"
                 r"(admin|owner|authority)", body, re.I):
        out.append("admin")
    # .set(&symbol_short!("fee"), &fee) — the string key is blanked
    # by comment/string stripping, but the stored value names it.
    for m in re.finditer(
            r"\.set\s*\([^;]*,\s*&?\s*([A-Za-z_]\w*)\s*\)", body):
        if _SENS_FIELD.search(m.group(1)):
            out.append(m.group(1).lower())
    return out


# ------------------------------------------------------- macro expansion
# Lightweight declarative-macro expansion shared by deep audit and
# the cockroach replay, so both read the same code. Definitions are
# blanked (an uninvoked macro generates nothing), invocations are
# expanded in place with capture substitution, line count preserved
# (expansion newlines become spaces; the invocation's own newlines
# stay). Bounded: depth, total size, cycle detection. This is NOT a
# Rust/Move compiler: proc macros are modelled semantically where
# known (derive(Accounts), access_control), repetition/arm choice
# is best-effort, and an unexpandable macro leaves its invocation
# text for coverage labelling rather than a guessed verdict.

_MACRO_MAX_DEPTH = 4
_MACRO_MAX_EXPANDED = 262144


def _blank_span(text, start, end):
    return "".join("\n" if ch == "\n" else " "
                   for ch in text[start:end])


def _split_top_sep(text, sep):
    """Split at top-level sep respecting ()[]{} nesting."""
    parts, depth, cur = [], 0, ""
    for ch in text or "":
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def _macro_substitute(body, bindings, counter):
    """Substitute $name captures; expand one level of repetition
    $( ... $var ... )* / + over list bindings; rename macro-local
    let bindings for hygiene."""
    # repetitions first
    def _rep(m):
        inner, _sep, _kind = m.group(1), m.group(2), m.group(3)
        names = [n for n in re.findall(r"\$([A-Za-z_]\w*)", inner)
                 if isinstance(bindings.get(n), list)]
        if not names:
            return inner
        count = max(len(bindings[n]) for n in names)
        pieces = []
        for idx in range(count):
            piece = inner
            for n in names:
                val = bindings[n][idx] if idx < len(bindings[n]) \
                    else ""
                piece = re.sub(r"\$" + re.escape(n) + r"\b",
                               lambda _m, v=val: "(" + v + ")", piece)
            pieces.append(piece)
        return (_sep or " ").join(pieces)
    body = re.sub(r"\$\((.*?)\)\s*([,;])?\s*([*+])", _rep, body,
                  flags=re.S)
    for name, val in bindings.items():
        if isinstance(val, list):
            val = val[0] if val else ""
        # simple ident/path/literal captures substitute bare so
        # generated item names (pub fn $n) stay parseable
        bare = bool(re.fullmatch(
            r"[A-Za-z_]\w*(::[A-Za-z_]\w*)*|\d+|&[A-Za-z_]\w*",
            val.strip()))
        body = re.sub(r"\$" + re.escape(name) + r"\b",
                      lambda _m, v=val, b=bare: v if b
                      else "(" + v + ")", body)
    body = body.replace("$$", "$")
    # hygiene: rename macro-local let bindings
    for var in set(re.findall(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)",
                              body)):
        renamed = f"__macro{counter}_{var}"
        body = re.sub(r"(?<![\w.])" + re.escape(var) + r"\b",
                      renamed, body)
    return body


def _rust_macro_defs(src):
    """{name: [(matcher, body)]} + definition spans."""
    defs, spans = {}, []
    for m in re.finditer(r"\bmacro_rules!\s*([A-Za-z_]\w*)\s*([\{\(\[])",
                         src):
        open_ch = m.group(2)
        close_ch = {"{": "}", "(": ")", "[": "]"}[open_ch]
        end = _match(src, m.end() - 1, open_ch, close_ch)
        inner = src[m.end():end]
        spans.append((m.start(), end + 1))
        arms = []
        for arm in _split_top_sep(inner, ";"):
            am = re.match(r"\s*([\(\{\[])(.*)\s*=>\s*([\(\{\[])(.*)$",
                           arm, re.S)
            if not am:
                continue
            matcher = am.group(2)
            # strip trailing close delimiter of matcher/body
            matcher = re.sub(r"[\)\}\]]\s*$", "", matcher.strip())
            body = re.sub(r"[\)\}\]]\s*$", "", am.group(4).strip())
            arms.append((matcher, body))
        if arms:
            defs[m.group(1)] = arms
    return defs, spans


def _expand_rust_macros(src):
    """Expand macro_rules! invocations; blank definitions.
    Returns (expanded_src, defined_names, unexpanded_names)."""
    src = src or ""
    defs, spans = _rust_macro_defs(src)
    if not defs:
        return src, set(), set()
    chars = list(src)
    for start, end in spans:
        for i in range(start, end):
            if chars[i] != "\n":
                chars[i] = " "
    text = "".join(chars)
    unexpanded = set()
    counter = [0]

    def expand_once(text, depth, stack):
        out, i, changed = [], 0, False
        pattern = re.compile(
            r"(?<![\w:.])(" + "|".join(
                re.escape(n) for n in defs) + r")!\s*([\(\{\[])")
        while True:
            m = pattern.search(text, i)
            if not m:
                out.append(text[i:])
                break
            name = m.group(1)
            if name in stack or depth >= _MACRO_MAX_DEPTH:
                unexpanded.add(name)
                out.append(text[i:m.end()])
                i = m.end()
                continue
            open_ch = m.group(2)
            close_ch = {"{": "}", "(": ")", "[": "]"}[open_ch]
            end = _match(text, m.end() - 1, open_ch, close_ch)
            args_text = text[m.end():end]
            args = _split_top(args_text) if args_text.strip() else []
            # choose arm: literal prefix match, else first
            chosen = None
            for matcher, body in defs[name]:
                literals = [t for t in re.findall(
                    r"(?<![\w$])([A-Za-z_]\w*)", matcher)
                    if t not in ("expr", "ident", "ty", "path",
                                 "stmt", "block", "literal", "tt",
                                 "meta", "vis", "pat", "item")]
                if literals and args and \
                        not args[0].strip().startswith(literals[0]):
                    continue
                chosen = (matcher, body)
                break
            if chosen is None:
                chosen = defs[name][0]
            matcher, body = chosen
            captures = re.findall(
                r"\$([A-Za-z_]\w*)\s*:\s*"
                r"(expr|ident|ty|path|stmt|block|literal|tt|meta|"
                r"vis|pat|item)", matcher)
            bindings = {}
            if re.search(r"\$\([^)]*\)\s*[,;]?\s*[*+]", matcher):
                # repetition matcher: captures bind per-arg lists
                for cap_name, _kind in captures:
                    bindings[cap_name] = args
            else:
                for idx, (cap_name, _kind) in enumerate(captures):
                    bindings[cap_name] = args[idx] \
                        if idx < len(args) else ""
            counter[0] += 1
            expanded = _macro_substitute(body, bindings, counter[0])
            expanded = expand_once(expanded, depth + 1,
                                   stack | {name})
            # preserve line count: expansion on one logical line
            expanded = " ".join(expanded.split("\n"))
            invocation = text[m.start():end + 1]
            expanded += "\n" * invocation.count("\n")
            if len(expanded) > _MACRO_MAX_EXPANDED:
                unexpanded.add(name)
                out.append(text[i:end + 1])
            else:
                out.append(text[i:m.start()])
                out.append(expanded)
                changed = True
            i = end + 1
            # swallow a trailing semicolon the macro body replaces
            if i < len(text) and text[i] == ";":
                out.append(";")
                i += 1
        return "".join(out)

    expanded = expand_once(text, 0, set())
    return expanded, set(defs), unexpanded


def _expand_move_macros(src):
    """Expand Move `macro fun` definitions/invocations.
    Returns (expanded_src, defined_names, unexpanded_names)."""
    src = src or ""
    defs, spans = {}, []
    rx = re.compile(
        r"(?:public\s+)?macro\s+fun\s+([A-Za-z_]\w*)\s*"
        r"(?:<[^>{;]*>)?\s*\(")
    for m in rx.finditer(src):
        pend = _match(src, m.end() - 1, "(", ")")
        params = src[m.end():pend]
        brace = src.find("{", pend)
        if brace < 0 or brace - pend > 200:
            continue
        bend = _match(src, brace, "{", "}")
        param_names = []
        for seg in _split_top(params):
            pm = re.match(r"\s*\$([A-Za-z_]\w*)\s*:", seg)
            if pm:
                param_names.append(pm.group(1))
        defs[m.group(1)] = (param_names, src[brace + 1:bend])
        spans.append((m.start(), bend + 1))
    if not defs:
        return src, set(), set()
    chars = list(src)
    for start, end in spans:
        for i in range(start, end):
            if chars[i] != "\n":
                chars[i] = " "
    text = "".join(chars)
    unexpanded = set()

    def expand_once(text, depth, stack):
        pattern = re.compile(
            r"(?<![\w:.])(" + "|".join(
                re.escape(n) for n in defs) +
            r")\s*(?:<[^>{;]*>)?\s*!\s*\(")
        out, i = [], 0
        while True:
            m = pattern.search(text, i)
            if not m:
                out.append(text[i:])
                break
            name = m.group(1)
            if name in stack or depth >= _MACRO_MAX_DEPTH:
                unexpanded.add(name)
                out.append(text[i:m.end()])
                i = m.end()
                continue
            end = _match(text, m.end() - 1, "(", ")")
            args = _split_top(text[m.end():end])
            param_names, body = defs[name]
            expanded = body
            for idx, pname in enumerate(param_names):
                arg = args[idx] if idx < len(args) else ""
                # lambda capture invoked as $f(args): inline body
                lam = re.match(
                    r"\s*\|([^|]*)\|\s*(?:->\s*[^{]+)?\{(.*)\}\s*$",
                    arg, re.S)
                if lam:
                    lam_params = [p.strip().split(":")[0].strip()
                                  for p in _split_top(lam.group(1))
                                  if p.strip()]

                    def _lam_call(cm, lam=lam,
                                  lam_params=lam_params):
                        call_args = _split_top(cm.group(1))
                        piece = lam.group(2)
                        for li, lp in enumerate(lam_params):
                            if li < len(call_args):
                                piece = re.sub(
                                    r"(?<![\w.])" + re.escape(lp) +
                                    r"\b",
                                    "(" + call_args[li] + ")", piece)
                        return "(" + piece + ")"
                    expanded = re.sub(
                        r"\$" + re.escape(pname) +
                        r"\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)",
                        _lam_call, expanded)
                _bare = bool(re.fullmatch(
                    r"&?(?:mut\s+)?[A-Za-z_]\w*"
                    r"(?:\.[A-Za-z_]\w*)*|\d+|@[A-Za-z_]\w*",
                    arg.strip()))
                expanded = re.sub(
                    r"\$" + re.escape(pname) + r"\b",
                    lambda _m, v=arg, b=_bare: v if b
                    else "(" + v + ")", expanded)
            expanded = expand_once(expanded, depth + 1,
                                   stack | {name})
            expanded = " ".join(expanded.split("\n"))
            invocation = text[m.start():end + 1]
            expanded += "\n" * invocation.count("\n")
            out.append(text[i:m.start()])
            out.append(expanded)
            i = end + 1
        return "".join(out)

    return expand_once(text, 0, set()), set(defs), unexpanded


# ------------------------------------------------------------------ Rust

_RUST_GUARD = re.compile(
    r"require_keys_eq!|assert_keys_eq!|require_keys_neq!|"
    r"only_owner|only_admin|ensure_admin|assert_admin|check_admin|"
    r"require_admin|assert_owner|check_owner|is_admin\s*\(|"
    r"\.key\(\)\s*==|==\s*[\w\.]*\.key\(\)|"
    r"(authority|admin|owner)\s*==|==\s*[\w\.]*\b(authority|admin|owner)\b|"
    r"predecessor_account_id\(\)\s*==|==\s*env::predecessor_account_id|"
    r"require_auth\s*\(|"
    r"info\.sender\s*(!=|==)|sender\s*!=\s*[\w\.]*\b(admin|owner)\b|"
    r"assert_eq!\s*\([^;]*(sender|predecessor|authority|admin|owner)|"
    r"access_control|has_one\s*=|constraint\s*=[^]]*(authority|admin|owner)")


def _rust_param_names(params):
    names = []
    for seg in _split_top(params):
        m = re.match(r"\s*(?:mut\s+)?([A-Za-z_]\w*)\s*:", seg)
        if m and m.group(1) not in ("self",):
            names.append(m.group(1))
    return names


def _rust_guarded(f, local_names=()):
    """Binding-aware Rust guard: an authenticated identity
    (info.sender, predecessor, a Signer key, or a parameter that
    called require_auth) must be compared to a STORED identity
    (config/state field, storage-loaded admin, admin constant).
    `admin.require_auth()` on a bare parameter and
    `info.sender != admin` against a parameter bind nobody: the
    caller simply passes their own address (audit-4)."""
    body = f.body or ""
    params = set(_rust_param_names(f.params))
    spans = _conditional_spans(body)
    _act = re.search(r"mint_to|token::transfer|transfer_checked|"
                     r"\binvoke(_signed)?\s*\(|::burn\s*\(", body)
    _act_pos = _act.start() if _act else None

    def ok(pos):
        # a guard after the action guards nothing
        if _act_pos is not None and pos > _act_pos:
            return False
        return not _occurrence_conditional(body, pos, spans)

    # locals loaded from storage/config/state
    stored_vars, config_vars, param_alias = set(), set(), set()
    authed_alias = set()
    for m in re.finditer(
            r"let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
            r"(?:env::)?predecessor_account_id\s*\(\s*\)", body):
        authed_alias.add(m.group(1))
    for m in re.finditer(
            r"let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
            r"info\.sender\b", body):
        authed_alias.add(m.group(1))
    for m in re.finditer(
            r"let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*([^;]+);",
            body):
        var, expr = m.group(1), m.group(2)
        if expr.strip() in params:
            param_alias.add(var)
        if re.search(r"storage|CONFIG|load\s*\(|try_load|state_exists",
                     expr):
            config_vars.add(var)
            if re.search(r"admin|owner|authority", expr, re.I) \
                    or re.search(r"admin|owner|authority", var, re.I):
                stored_vars.add(var)
        elif re.search(r"\.(admin|owner|authority|governor)\b", expr):
            root = re.split(r"[\.\(:]", expr.strip())[0]
            if root not in params or root in ("ctx", "deps", "env",
                                              "info"):
                stored_vars.add(var)
    # require_auth receivers
    authed = set()
    for m in re.finditer(
            r"([A-Za-z_][\w\.]*)\.require_auth\s*\(", body):
        recv = m.group(1)
        root = recv.split(".")[0]
        if recv in stored_vars or (
                re.search(r"\.(admin|owner|authority)$", recv)
                and root in config_vars | {"self", "cfg", "config",
                                           "state"}):
            if ok(m.start()):
                return True
        if root in params or root in param_alias:
            authed.add(root)
            authed.add(recv)
    # External helper functions by name (local helpers propagate
    # instead). A guard MACRO invocation (only_admin!()) with no
    # definition in source proves nothing: defined macros are
    # expanded before this runs, so a remaining invocation is
    # undefined/external and its body cannot be verified.
    for m in re.finditer(
            r"\b(only_owner|only_admin|ensure_admin|assert_admin|"
            r"check_admin|require_admin|assert_owner|check_owner|"
            r"access_control)\b(\s*!)?", body):
        if m.group(2):
            continue
        if m.group(1) not in local_names and ok(m.start()):
            return True
    for m in re.finditer(r"\bis_admin\s*\(([^)]*)\)", body):
        arg = m.group(1)
        if re.search(r"info\.sender|predecessor", arg) or \
                arg.strip().lstrip("&") in authed:
            if ok(m.start()):
                return True

    def classify(expr):
        expr = expr.strip().lstrip("&").strip()
        root = re.split(r"[\.\(:]", expr)[0]
        if expr in ("info.sender",) or "predecessor_account_id" in expr \
                or expr.endswith(".key()") or expr in authed \
                or expr in authed_alias \
                or root in authed and "." not in expr:
            return "authed"
        if expr in stored_vars:
            return "stored"
        if re.fullmatch(r"[A-Z][A-Z0-9_]*(ADMIN|OWNER|AUTHORITY)"
                        r"[A-Z0-9_]*", expr):
            return "stored"
        if re.search(r"\.(admin|owner|authority|governor)$", expr):
            if root in config_vars or root in (
                    "self", "cfg", "config", "state", "ctx"):
                return "stored"
            if root in params:
                return "param"
            return "stored"
        if root in params or root in param_alias:
            return "param"
        return "other"

    # require_keys_eq!(signer.key(), state.authority)
    for m in re.finditer(
            r"(?:require_keys_eq!|assert_keys_eq!)\s*\(([^;]*?)\)\s*;",
            body):
        sides = _split_top(m.group(1))
        kinds = {classify(s) for s in sides}
        if "stored" in kinds and kinds & {"authed", "other"} \
                and ok(m.start()):
            return True
    # assert_eq!(env::predecessor_account_id(), self.owner, "only
    # owner") — NEAR's canonical guard. The authenticated identity
    # must equal a STORED identity: predecessor compared to a
    # caller-supplied parameter (assert_eq!(predecessor, owner)
    # where owner is a parameter) binds nobody and stays unguarded.
    for m in re.finditer(r"\b(?:assert_eq!|ensure_eq!)\s*\(", body):
        pend = _match(body, m.end() - 1, "(", ")")
        sides = _split_top(body[m.end():pend])
        if len(sides) >= 2 and \
                {classify(sides[0]), classify(sides[1])} == \
                {"authed", "stored"} and ok(m.start()):
            return True
    # comparisons authenticated vs stored
    for m in re.finditer(
            r"([A-Za-z_][\w\.]*(?:\([^)]*\))?)\s*(==|!=)\s*"
            r"(&?[A-Za-z_][\w\.]*(?:\([^)]*\))?)", body):
        left, op, right = m.group(1), m.group(2), m.group(3)
        kinds = {classify(left), classify(right)}
        if kinds != {"authed", "stored"} or not ok(m.start()):
            continue
        if op == "==":
            return True
        # != only guards as an early-exit branch
        tail = body[m.start():m.start() + 220]
        if re.match(r"\s*(?:if|else\s+if)\b",
                    body[max(0, m.start() - 40):m.start() + 1]) or \
                re.search(r"\bif\b[^;{]*$", body[max(
                    0, m.start() - 80):m.start()]):
            if re.search(r"return|panic!|Err\s*\(|throw|bail!",
                         tail):
                return True
    return False


def _rust_accounts_structs(src):
    """Anchor #[derive(Accounts)] structs: name -> guard/init facts.

    Field/attr parsing respects nested []/() so seeds=[...] before
    init/close/constraint no longer truncates the attribute, and a
    field type no longer eats the next field. Constraint binding is
    order-insensitive and rejects self-equality, != and ||-weakened
    expressions. has_one = <signer> on a state account is the
    canonical Anchor guard and counts as bound (whether that state
    account is a singleton PDA cannot be proven from one struct;
    that remainder is documented, not guessed either way)."""
    structs = {}
    for m in re.finditer(r"struct\s+([A-Za-z_]\w*)\s*(?:<[^>{]*>)?\s*\{",
                         src):
        name = m.group(1)
        start = m.end() - 1
        end = _match(src, start, "{", "}")
        body = src[start + 1:end]
        before = src[max(0, m.start() - 300):m.start()]
        is_accounts = "Accounts" in before or "Context" in src
        # --- fields with balanced #[account(...)] attributes
        fields, close_targets = {}, []
        i = 0
        while i < len(body):
            attr = ""
            am = re.search(r"#\[account\s*\(", body[i:])
            fm = re.search(r"(?:pub\s+)?([A-Za-z_]\w*)\s*:\s*",
                           body[i:])
            if am and (not fm or am.start() < fm.start()):
                astart = i + am.end() - 1
                aend = _match(body, astart, "(", ")")
                attr = body[astart + 1:aend]
                i = aend + 1
                fm = re.search(r"(?:pub\s+)?([A-Za-z_]\w*)\s*:\s*",
                               body[i:])
                if not fm:
                    break
            if not fm:
                break
            fname = fm.group(1)
            tstart = i + fm.end()
            # type runs to top-level comma
            j, depth = tstart, 0
            while j < len(body):
                ch = body[j]
                if ch in "<([{":
                    depth += 1
                elif ch in ">)]}":
                    depth -= 1
                elif ch == "," and depth == 0:
                    break
                j += 1
            ftype = body[tstart:j].strip()
            if fname not in ("pub",):
                fields[fname] = {"type": ftype, "attr": attr}
                cm = re.search(r"close\s*=\s*(\w+)", attr)
                if cm:
                    close_targets.append((fname, cm.group(1), attr))
            i = j + 1
        signer_fields = [n for n, fi in fields.items()
                         if re.search(r"\bSigner\b", fi["type"])]
        bound_fields = set()
        own_asset = False
        for fname, fi in fields.items():
            attr = fi["attr"]
            for sf in signer_fields:
                if re.search(r"has_one\s*=\s*" + re.escape(sf) +
                             r"\b", attr):
                    bound_fields.add(sf)
                if re.search(r"(?:token::authority|mint::authority)"
                             r"\s*=\s*" + re.escape(sf) + r"\b",
                             attr):
                    own_asset = True
            for cm in re.finditer(r"constraint\s*=\s*([^@]+?)(?:@|$)",
                                  attr):
                expr = cm.group(1).strip().rstrip(",")
                if "||" in expr or "!=" in expr or "==" not in expr:
                    continue
                sides = [s.strip() for s in expr.split("==", 1)]
                if len(sides) != 2 or sides[0] == sides[1]:
                    continue
                def _is_signer(side):
                    return any(re.search(
                        r"\b" + re.escape(sf) + r"\b", side)
                        for sf in signer_fields)
                def _is_stored(side):
                    sm = re.search(
                        r"\b([A-Za-z_]\w*)\."
                        r"(authority|admin|owner)\b", side)
                    return bool(sm and sm.group(1) in fields
                                and "Account" in
                                fields[sm.group(1)]["type"])
                if (_is_signer(sides[0]) and _is_stored(sides[1])) or \
                        (_is_signer(sides[1]) and _is_stored(sides[0])):
                    for sf in signer_fields:
                        if re.search(r"\b" + re.escape(sf) + r"\b",
                                     expr):
                            bound_fields.add(sf)
        structs[name] = {
            "is_accounts": is_accounts,
            "signer_fields": signer_fields,
            "bound_signer": bool(bound_fields),
            "bound_fields": bound_fields,
            "own_asset": own_asset,
            "fields": fields,
            "close_targets": close_targets,
            "init": any(re.search(r"(?<![\w])init(?![_\w])",
                                  fi["attr"])
                        for fi in fields.values()),
            "init_if_needed": any("init_if_needed" in fi["attr"]
                                  for fi in fields.values()),
            "close": bool(close_targets),
        }
    return structs

def _rust_functions(src, lines):
    fns = []
    rx = re.compile(
        r"(?P<attrs>(?:#\[[^\]]*\]\s*)*)"
        r"(?P<pub>pub(?:\s*\([^)]*\))?\s+)?"
        r"(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?"
        r"fn\s+(?P<name>[A-Za-z_]\w*)\s*(?:<[^>{;]*>)?\s*\(")
    for m in rx.finditer(src):
        pstart = m.end() - 1
        pend = _match(src, pstart, "(", ")")
        params = src[pstart + 1:pend]
        # find body brace (skip return type / where clause); ';' = decl
        j = pend + 1
        brace = None
        while j < len(src) and j < pend + 600:
            if src[j] == "{":
                brace = j
                break
            if src[j] == ";":
                break
            j += 1
        if brace is None:
            continue
        bend = _match(src, brace, "{", "}")
        header = " ".join(src[m.start():brace].split())[:200]
        fns.append(_GFn(
            name=m.group("name"), public=bool(m.group("pub")),
            params=params, body=src[brace + 1:bend],
            line=lines.no(m.start()), end_line=lines.no(bend),
            header=header, attrs=m.group("attrs") or ""))
    return fns


def _rust_attr_guarded(f, by_name):
    """Guard attributes: #[access_control(check(&ctx))] is only a
    guard when the named local function actually checks a bound
    identity — an empty local check() returning Ok(()) guards
    nothing. Unresolved external access_control is not trusted
    either (its body cannot be verified from this source)."""
    attrs = f.attrs or ""
    m = re.search(r"access_control\s*\(\s*([A-Za-z_]\w*)\s*\(", attrs)
    if m:
        target = by_name.get(m.group(1))
        if target is None:
            return False
        return _rust_guarded(target, set(by_name))
    return bool(_RUST_GUARD.search(attrs))


def _rust_phase7(stripped, fns, add, lines):
    """Phase-7 non-EVM accounting/crypto detectors (Rust family:
    Solana/CosmWasm/Soroban/NEAR share this pass): field/scalar
    equality on raw unreduced representation, oracle EMA blended
    from a spot/leftover price with no deviation bound, share
    minting priced off the live vault balance with no virtual
    offset, oracle price consumed in borrow/liquidate with no
    freshness check, reward-per-share claim with no entry
    checkpoint. General shapes only."""
    # ---- field/scalar equality without modular reduction.
    # A field element stored as raw U256/bytes/limbs has many
    # representatives (x and x+r); derived/manual Eq on the raw
    # representation makes equal field elements compare unequal
    # (and non-canonical encodings pass as distinct), breaking
    # every equality/hash/dedup check built on it.
    _reduced = bool(re.search(
        r"reduce|canonical|%\s*(?:MODULUS|ORDER|R\b|modulus|"
        r"order)|rem\s*\(|is_canonical|from_repr|"
        r"from_canonical|from_bytes[^;]{0,200}"
        r"(?:<|>=)\s*(?:MODULUS|ORDER|modulus|order)",
        stripped))
    if not _reduced:
        for m in re.finditer(
                r"#\[derive\(([^)]*)\)\]\s*"
                r"(?:pub(?:\([^)]*\))?\s+)?struct\s+"
                r"(Fr|Fp|Fq|Scalar|FieldElement|Field|G1\w*|G2\w*|"
                r"\w*(?:Scalar|FieldElement))\b[^{;]*\{([^}]*)\}",
                stripped):
            derives, name, fields = m.group(1), m.group(2), \
                m.group(3)
            if re.search(r"PartialEq|\bEq\b|Hash", derives) and \
                    re.search(r"U256|u256|\[u8|\[u64|limbs|"
                              r"Bytes|bytes", fields):
                add(("rust-field-eq", name),
                    "deep-rust-field-eq-no-reduction",
                    f"Deep audit: {name} derives equality/hash "
                    "on its raw unreduced representation — "
                    "x and x+modulus compare unequal",
                    "high", "medium",
                    " ".join(stripped[m.start():m.start() + 160]
                             .split()),
                    "Phase-7 check: this field/scalar type "
                    "stores a raw U256/byte/limb representation "
                    "and derives PartialEq/Eq/Hash on it, with "
                    "no modular reduction or canonical-range "
                    "check anywhere in the source. Field "
                    "elements have many representatives "
                    "(x, x+r, x+2r...), so equal values "
                    "compare unequal and non-canonical "
                    "encodings are accepted as distinct — "
                    "breaking proof verification, dedup and "
                    "any equality-based authorization built "
                    "on the type.",
                    "// Reduce on construction and compare "
                    "canonical forms:\n"
                    "impl PartialEq for Fr { fn eq(&self, "
                    "o: &Self) -> bool {\n"
                    "  self.reduce() == o.reduce() } }  // "
                    "or reject >= modulus in from_bytes",
                    lines.no(m.start()), lines.no(m.start()))
        for m in re.finditer(
                r"impl\s+(?:PartialEq|Eq)\s+for\s+"
                r"(Fr|Fp|Fq|Scalar|FieldElement|Field|"
                r"\w*Scalar)\b"
                r"[^{]*\{", stripped):
            end = _match(stripped, m.end() - 1, "{", "}")
            impl_body = stripped[m.end():end]
            if re.search(r"self\.\w+\s*==|==\s*other\.|"
                         r"to_bytes\(\)\s*==|limbs\s*==",
                         impl_body) and not re.search(
                    r"reduce|canonical|%", impl_body):
                add(("rust-field-eq-impl", m.group(1)),
                    "deep-rust-field-eq-no-reduction",
                    f"Deep audit: {m.group(1)} equality "
                    "compares the raw representation without "
                    "modular reduction",
                    "high", "medium",
                    " ".join(stripped[m.start():m.start() + 160]
                             .split()),
                    "Phase-7 check: the manual PartialEq/Eq "
                    "impl compares raw limbs/bytes/U256 "
                    "directly. Representatives differing by "
                    "the field modulus are the same field "
                    "element but compare unequal here, and "
                    "non-canonical encodings pass as distinct "
                    "values.",
                    "// Compare reduced/canonical forms: "
                    "self.reduce() == other.reduce(), and "
                    "reject non-canonical encodings at "
                    "construction.",
                    lines.no(m.start()), lines.no(end))

    for f in fns:
        if not f.public:
            continue
        body = f.body_all
        # ---- oracle EMA / last_price from spot or leftover ratio,
        # blended with no deviation/clamp bound.
        _ema_write = re.search(
            r"(\w*(?:ema|oracle_price|last_price|price_ema|"
            r"twap)\w*)\s*(?:=|\+=)", body, re.I)
        _spot_src = bool(re.search(
            r"spot|leftover|reserve|balance|pool_price|"
            r"last_price|current_price", body, re.I))
        _bounded = bool(re.search(
            r"clamp|deviation|max_change|min\(|max\(|"
            r"\.min\(|\.max\(|saturating|price_cap|"
            r"cap_price|deviation_guard|"
            r"assert!?\s*\([^)]*(?:price|ema|deviation)|"
            r"if\s+[^\n{]*(?:price|ema)[^\n{]*(?:>|<)",
            body, re.I))
        if _ema_write and _spot_src and not _bounded \
                and not f.guarded and (
                re.search(r"ema|oracle|twap|update_price|"
                          r"provide_liquidity|add_liquidity|"
                          r"deposit|swap", f.name, re.I)
                or "ema" in _ema_write.group(1).lower()):
            add(("rust-oracle-ema", f.name),
                "deep-rust-oracle-ema-unbounded",
                f"Deep audit: {f.name}() writes "
                f"'{_ema_write.group(1)}' from a spot/"
                "leftover-balance price with no deviation "
                "bound — planted price blends into the oracle",
                "high", "medium", f.header,
                "Phase-7 check: an oracle EMA/last-price is "
                "updated from a spot price or a ratio of "
                "live/leftover balances, with no clamp, "
                "deviation limit or sanity bound. An attacker "
                "plants an extreme spot/leftover ratio (tiny "
                "or skewed deposit, donation, flash swap) "
                "and the unbounded blend drags the oracle "
                "price that borrows/swaps/liquidations "
                "trust (oracle-EMA poisoning class).",
                "// Bound every oracle update:\n"
                "let dev = spot.abs_diff(ema) * 10_000 / ema;\n"
                "assert!(dev <= MAX_DEVIATION_BPS);\n"
                "// and never derive last_price from deposit "
                "leftovers — use executed trade prices only.",
                f.line, f.end_line)
        # ---- shares minted off live vault balance, no offset.
        if re.match(r"deposit|mint|stake|provide_liquidity|"
                    r"add_liquidity|supply|buy", f.name) and \
                re.search(r"shares?\w*\s*=[^;]*(?:\*|checked_mul)"
                          r"[^;]*/|shares?\w*\s*=[^;]*"
                          r"checked_div", body, re.I) and \
                re.search(r"balance_of|token_balance|"
                          r"pool_balance|vault_balance|"
                          r"reserve_balance|total_balance|"
                          r"token_account\.amount|"
                          r"vault_token\w*\.amount",
                          body, re.I) and \
                re.search(r"total_shares|total_supply|"
                          r"share_supply|lp_supply", body, re.I) \
                and not re.search(
                    r"virtual|offset|dead_shares|min(?:imum)?_"
                    r"(?:liquidity|shares|deposit)|"
                    r"INITIAL_SHARES|seed_liquidity", body, re.I):
            add(("rust-share-live", f.name),
                "deep-rust-share-price-live-balance",
                f"Deep audit: {f.name}() mints shares priced "
                "off the live vault balance with no virtual "
                "offset/dead shares — first-depositor "
                "share inflation",
                "high", "medium", f.header,
                "Phase-7 check: shares = amount * "
                "total_shares / live_vault_balance, with no "
                "virtual shares/assets offset, dead-share "
                "burn or minimum-liquidity seed. The first "
                "depositor donates to the vault, inflates "
                "the share price, and later depositors mint "
                "zero/rounded-down shares whose value the "
                "attacker redeems (share-inflation class).",
                "// ERC-4626 virtual offset: shares = amount "
                "* (total_shares + 10**offset) / "
                "(vault_balance + 1); or burn dead shares "
                "on first deposit.",
                f.line, f.end_line)
        # ---- oracle price in borrow/liquidate, no freshness.
        if re.match(r"borrow|liquidate|seize|leverage|mint|"
                    r"withdraw|redeem", f.name) and re.search(
                r"get_price|price_feed|oracle|pyth|"
                r"switchboard|latest_price|price_update",
                body, re.I) and not re.search(
                r"timestamp|publish_time|updated_at|"
                r"observed|fresh|stale|age|"
                r"confidence|expo|block_time|ledger\(\)|"
                r"env::block_timestamp|clock", body, re.I):
            add(("rust-oracle-stale", f.name),
                "deep-rust-oracle-price-no-freshness",
                f"Deep audit: {f.name}() consumes an oracle "
                "price in a borrow/liquidate path with no "
                "freshness/confidence check",
                "high", "medium", f.header,
                "Phase-7 check: the price feeding this "
                "borrow/liquidation decision is read from an "
                "oracle with no publish-time/staleness or "
                "confidence-interval validation in the "
                "function. A stale or wide-confidence price "
                "(halted feed, sequencer outage) values "
                "collateral at a rate the market left behind.",
                "// Check publish_time age <= heartbeat and "
                "confidence/price <= max ratio before using "
                "the price for borrow/liquidate decisions.",
                f.line, f.end_line)
        # ---- reward-per-share claim, no entry checkpoint (Rust).
        if re.match(r"claim|harvest|get_reward|collect", f.name) \
                and re.search(
                    r"(?:acc\w*per_share|reward_per_token|"
                    r"accumulated\w*)\b[^;]*\*", body, re.I) \
                and re.search(r"reward_debt|user_debt|"
                              r"checkpoint", body, re.I):
            _entries = [g for g in fns if g is not f
                        and g.public and re.match(
                            r"deposit|stake|supply|mint|"
                            r"transfer|enter|join", g.name)]
            _ckpt = any(re.search(
                r"reward_debt|user_debt|checkpoint",
                g.body_all, re.I) for g in _entries)
            if _entries and not _ckpt:
                add(("rust-reward-ckpt", f.name),
                    "deep-rust-reward-checkpoint-missing",
                    f"Deep audit: {f.name}() pays "
                    "acc-per-share rewards minus per-account "
                    "debt, but entry never checkpoints it — "
                    "fresh accounts re-claim historical "
                    "rewards",
                    "high", "medium", f.header,
                    "Phase-7 check: pending = acc_per_share "
                    "* balance - reward_debt, yet no deposit/"
                    "stake/transfer entry path sets the debt/"
                    "checkpoint. Moving shares to a fresh "
                    "account (debt = 0) re-claims the full "
                    "historical reward stream.",
                    "// Set reward_debt = acc_per_share * "
                    "amount on every deposit/withdraw/transfer "
                    "before the balance changes.",
                    f.line, f.end_line)


def _deep_audit_rust_impl(src):
    stripped = strip_comments_strings(src or "")
    stripped, _macro_defs, _macro_unexp = _expand_rust_macros(stripped)
    lines = _Lines(stripped)
    structs = _rust_accounts_structs(stripped)
    fns = _rust_functions(stripped, lines)
    fns, _total, _skipped = _cap_fns(fns)
    _by_name = {g.name: g for g in fns}
    for f in fns:
        if _rust_attr_guarded(f, _by_name):
            f.guarded = True
        # Anchor Context<AccountsStruct> binding: a Signer bound to the
        # stored authority via has_one/constraint is a real guard.
        cm = re.search(r"Context\s*<[^>]*?([A-Z]\w*)\s*(?:<[^>]*>)?\s*>",
                       f.params)
        if cm and cm.group(1) in structs:
            st = structs[cm.group(1)]
            f._accounts = st
            if st["bound_signer"]:
                f.guarded = True
        else:
            f._accounts = None
    _local_names = {f.name for f in fns}
    _g_link(fns, _RUST_GUARD,
            guard_fn=lambda f: _rust_guarded(f, _local_names))
    # CosmWasm migrate is a chain-admin-only entry point: only the
    # contract admin recorded on-chain can trigger it (and with no
    # admin it is unreachable), so its sensitive writes are not an
    # unguarded surface. Execute handlers get no such pass — they
    # must check info.sender themselves. Marked after _g_link so a
    # public execute handler calling migrate() cannot inherit it.
    _is_cosmwasm = bool(re.search(
        r"cosmwasm_std|cosmwasm_schema|DepsMut|MessageInfo|"
        r"#\[entry_point\]", stripped))
    if _is_cosmwasm:
        for f in fns:
            if f.name == "migrate" and "DepsMut" in f.params:
                f.guarded = True
    findings, seen = [], set()
    if _skipped:
        findings.append(_partial_finding(
            f"{_skipped} of {_total} functions skipped "
            f"(cap {MAX_FUNCTIONS_ANALYZED})"))

    def add(key, *args, **kw):
        if key not in seen:
            seen.add(key)
            findings.append(_finding(*args, **kw))

    # sensitive-field writers for paired-asymmetry analysis
    for f in fns:
        f.writes = _sens_writes(f.body_all)
    writers = {}
    for f in fns:
        # Chain-admin migrate is not a paired-setter counterpart:
        # an unguarded execute writer is a plain sensitive write.
        if f.public and not (_is_cosmwasm and f.name == "migrate"):
            for var in sorted(set(f.writes)):  # deterministic order
                writers.setdefault(var, []).append(f)

    _rust_phase7(stripped, fns, add, lines)

    for f in fns:
        if not f.public:
            continue
        body = f.body_all
        is_mint = bool(re.search(
            r"mint_to|MintTo|\.mint\s*\(|::mint\s*\(|"
            r"instruction::mint_to|ix::mint_to", body)) or \
            "mint" in f.name
        is_burn = bool(re.search(r"burn_checked|::burn\s*\(|\.burn\s*\(",
                                 body)) or bool(re.match(r"burn", f.name))
        outflow = bool(re.search(
            r"token::transfer|transfer_checked|invoke_signed|"
            r"lamports\(\)\.borrow_mut|try_borrow_mut_lamports|"
            r"bank_msg|BankMsg::Send|cosmos_msg|Promise::new|"
            r"transfer\s*\([^)]*\)\.invoke|"
            # plain invoke() of a known token instruction builder
            # (incl. aliased ix::transfer) and unqualified Anchor
            # CPI helpers with a CpiContext / Transfer struct
            r"invoke\s*\(\s*&?\s*(?:[\w:]+::)?"
            r"(transfer|mint_to|burn)\s*\(|"
            r"\btransfer\s*\(\s*\w*[Cc]pi|"
            r"CpiContext::new(?:_with_signer)?\s*\([^;]*"
            r"\b(Transfer|MintTo|Burn)\s*\{", body))
        is_withdraw = bool(re.match(
            r"withdraw|sweep|drain|rescue|claim_fees|execute_withdraw",
            f.name)) or (outflow and bool(re.search(
                r"vault|treasury|pool|reserve", body, re.I)))
        is_init = bool(re.match(r"initialize|init\b|init_|instantiate",
                                f.name))
        is_upgrade = bool(re.search(
            r"set_upgrade_authority|upgrade_authority\s*=|"
            r"update_current_contract_wasm|BpfLoaderUpgradeable|"
            r"migrate\s*\(", body)) and bool(re.match(
            r"upgrade|migrate|set_upgrade", f.name))
        cpi = bool(re.search(r"\binvoke(_signed)?\s*\(|CpiContext",
                             body))
        if is_mint:
            f.actions.add("mint")
        if is_burn:
            f.actions.add("burn")
        if is_withdraw:
            f.actions.add("withdraw")
            f.actions.add("fund-outflow")
        elif outflow:
            f.actions.add("fund-outflow")
        if is_init:
            f.actions.add("initialize")
        if is_upgrade:
            f.actions.add("upgrade")
        if cpi:
            f.actions.add("cpi")
        if f.writes:
            f.actions.add("sensitive-write:" + ",".join(sorted(set(
                f.writes))[:4]))
        # wrapping arithmetic on financial state wraps silently
        for wm in re.finditer(
                r"([\w\.]+)\.wrapping_(add|sub|mul)\s*\(([^)]*)\)",
                body):
            ctx_text = wm.group(1) + " " + wm.group(3)
            if re.search(r"amount|balance|total|supply|fee|lamport|"
                         r"share|reserve|vault|price", ctx_text, re.I) \
                    or "." in wm.group(1):
                add(("rust-wrapping", f.name),
                    "deep-rust-wrapping-arithmetic",
                    f"Deep audit: {f.name}() uses wrapping_"
                    f"{wm.group(2)} on financial state — overflow "
                    "wraps instead of reverting",
                    "high", "medium", f.header,
                    "Structural check: wrapping arithmetic on a "
                    "balance/total/amount silently wraps past the "
                    "integer bound, corrupting accounting instead of "
                    "failing the instruction.",
                    "state.total = state.total.checked_add(amount)"
                    ".ok_or(ErrorCode::Overflow)?;",
                    f.line, f.end_line)
                break
        # ---- Phase 8: deep Anchor/Solana detectors. These fire
        # regardless of f.guarded: a bound signer does not fix an
        # arbitrary CPI target, a confused account, or a PDA seeded
        # by an unchecked user. Each names its suppressing evidence.
        _st8 = getattr(f, "_accounts", None)
        _fields8 = (_st8 or {}).get("fields", {})
        # authority bound via has_one but NOT a Signer: anyone can
        # pass the victim's authority account; has_one compares keys,
        # it does not authenticate. The fake-guard of Anchor.
        for _fname, _fi in _fields8.items():
            for _hm in re.finditer(r"has_one\s*=\s*(\w+)", _fi["attr"]):
                _target = _fields8.get(_hm.group(1))
                if _target and not re.search(
                        r"\bSigner\b", _target["type"]) and not re.search(
                        r"is_signer", body) and not re.search(
                        r"seeds\s*=", _target["attr"]):
                    add(("rust-auth-nonsigner", f.name, _hm.group(1)),
                        "deep-rust-authority-not-signer",
                        f"Deep audit: {f.name}() binds has_one = "
                        f"{_hm.group(1)} but '{_hm.group(1)}' is not a "
                        "Signer — anyone can pass the victim's "
                        "authority account",
                        "critical", "high", f.header,
                        "Structural check: has_one only compares the "
                        "stored key with the supplied account's key; "
                        "without Signer (or an is_signer check) the "
                        "caller never proves they hold that key, so "
                        "the binding authenticates nobody.",
                        f"pub {_hm.group(1)}: Signer<'info>,  // was "
                        f"{_target['type']}",
                        f.line, f.end_line)
        # arbitrary CPI: invoke/invoke_signed of an instruction
        # whose program_id comes from a caller-supplied account,
        # with no program-id equality check in the body. Typed
        # Program<'info, T> + CpiContext never matches (no invoke
        # of a hand-built Instruction with a variable program).
        if re.search(r"\binvoke(_signed)?\s*\(", body):
            _pm = re.search(
                r"program_id\s*:\s*(?:\*)?\s*(?:ctx\.accounts\.)?"
                r"(\w+)\.key\s*\(\)", body) or re.search(
                r"Instruction\s*\{[^}]*program_id\s*:\s*(\w+)\b",
                body, re.S)
            _checked = bool(re.search(
                r"address\s*=", "".join(
                    x["attr"] for x in _fields8.values()))) or bool(re.search(
                r"require_keys_eq!|assert_keys_eq!|"
                r"\.key\s*\(\)\s*==|==\s*&?\w+::id\s*\(\)|"
                r"program_id\s*==|check_id|"
                r"if\s+[^\n{]*\.key[^\n{]*!=", body))
            if _pm and not _checked and _pm.group(1) not in (
                    "system_program", "token_program",
                    "associated_token_program"):
                add(("rust-cpi-arb", f.name),
                    "deep-rust-cpi-arbitrary-program",
                    f"Deep audit: {f.name}() CPIs into a "
                    f"caller-supplied program ('{_pm.group(1)}') "
                    "with no program-id check",
                    "critical", "medium", f.header,
                    "Structural check: the invoked instruction's "
                    "program_id is taken from an account the caller "
                    "supplies and never compared to the expected "
                    "program; a fake program can return success "
                    "while moving nothing — or worse, be handed "
                    "signer seeds via invoke_signed.",
                    "require_keys_eq!(program.key(), expected::ID);"
                    "\n// or typed: pub program: Program<'info, "
                    "Token>, + CpiContext",
                    f.line, f.end_line)
        # account confusion: two fields of the same Account<T>
        # type where at least one is not distinguished by
        # seeds/has_one/constraint/address — caller swaps them.
        _by_type = {}
        for _fname, _fi in _fields8.items():
            _tm = re.search(r"Account(?:Loader)?\s*<'info,\s*(\w+)>",
                            _fi["type"])
            if _tm:
                _by_type.setdefault(_tm.group(1), []).append(
                    (_fname, _fi))
        for _tname, _group in _by_type.items():
            if len(_group) < 2:
                continue
            _bare = [n for n, fi in _group if not re.search(
                r"seeds|has_one|constraint|address\s*=|token::|mint::",
                fi["attr"])]
            if _bare:
                add(("rust-confusion", f.name, _tname),
                    "deep-rust-account-confusion",
                    f"Deep audit: {f.name}() takes multiple "
                    f"Account<{_tname}> fields and "
                    f"'{_bare[0]}' has no seeds/has_one/constraint "
                    "distinguishing it — accounts can be swapped",
                    "high", "medium", f.header,
                    "Structural check: Anchor's discriminator proves "
                    "the account type, not its role; two same-type "
                    "accounts without distinguishing constraints "
                    "can be passed in each other's place (classic "
                    "vault/user-vault confusion).",
                    "#[account(seeds = [b\"vault\", authority.key()"
                    ".as_ref()], bump, has_one = authority)]",
                    f.line, f.end_line)
        # PDA seeded by an unchecked user / bump from instruction
        # arg: seeds bind the PDA to whoever the caller names.
        for _fname, _fi in _fields8.items():
            _sm = re.search(r"seeds\s*=\s*\[([^\]]*)\]", _fi["attr"])
            if _sm:
                for _seed_ref in re.finditer(
                        r"(\w+)\.key\s*\(\)", _sm.group(1)):
                    _sf = _fields8.get(_seed_ref.group(1))
                    if _sf and not re.search(
                            r"\bSigner\b", _sf["type"]) and not re.search(
                            r"has_one\s*=\s*" +
                            re.escape(_seed_ref.group(1)) + r"\b",
                            "".join(x["attr"]
                                    for x in _fields8.values())):
                        add(("rust-pda-seed", f.name, _fname),
                            "deep-rust-pda-seed-unchecked-user",
                            f"Deep audit: {f.name}() PDA "
                            f"'{_fname}' is seeded by unchecked "
                            f"account '{_seed_ref.group(1)}' (not a "
                            "Signer, not has_one-bound)",
                            "high", "medium", f.header,
                            "Structural check: the PDA derivation "
                            "binds to a key the caller merely names; "
                            "anyone can derive and act on another "
                            "user's PDA. Seed by the Signer's key or "
                            "bind the account with has_one.",
                            "seeds = [b\"vault\", authority.key()"
                            ".as_ref()], bump\n"
                            "pub authority: Signer<'info>,",
                            f.line, f.end_line)
            _bm = re.search(r"\bbump\s*=\s*(\w+)", _fi["attr"])
            if _bm and _bm.group(1) not in _fields8 and not re.search(
                    r"\.\s*" + re.escape(_bm.group(1)) + r"\b",
                    _fi["attr"]):
                # bump = <ident> that is neither a field nor a
                # stored field access (state.bump) = instruction arg
                add(("rust-bump-arg", f.name, _fname),
                    "deep-rust-pda-bump-from-arg",
                    f"Deep audit: {f.name}() PDA '{_fname}' takes "
                    f"its bump from instruction argument "
                    f"'{_bm.group(1)}' instead of the stored/"
                    "canonical bump",
                    "high", "medium", f.header,
                    "Structural check: a caller-supplied bump lets "
                    "the caller pick a non-canonical PDA for the "
                    "same seeds, splitting state across duplicate "
                    "accounts. Use bare `bump` (canonical, Anchor "
                    "finds it) or the stored bump field.",
                    "#[account(seeds = [...], bump = vault.bump)]"
                    "  // stored, or bare `bump`",
                    f.line, f.end_line)
        # close + init_if_needed in one instruction = revive:
        # closed account re-created in the same ix, lamports and
        # fresh state in one step (Anchor close discriminator
        # bypass pattern).
        if _st8 and _st8.get("close_targets") and \
                _st8.get("init_if_needed"):
            add(("rust-close-revive", f.name),
                "deep-rust-close-revive",
                f"Deep audit: {f.name}() combines close with "
                "init_if_needed in one instruction — closed "
                "account can be revived in the same transaction",
                "high", "medium", f.header,
                "Structural check: close drains lamports and marks "
                "the discriminator closed; init_if_needed in the "
                "same instruction can re-create the account "
                "immediately, defeating close semantics and "
                "reinitializing state under caller control.",
                "// Split close and init into separate "
                "instructions; prefer plain init.",
                f.line, f.end_line)
        # manual lamport drain without zeroing data / reassigning
        # owner: account stays revivable with stale data.
        if re.search(r"lamports\(\)\.borrow_mut\(\)\s*=\s*0|"
                     r"try_borrow_mut_lamports\(\)\?\s*=\s*0|"
                     r"\*\*[\w\.]+\.lamports\.borrow_mut\(\)\s*=\s*0",
                     body) and not re.search(
                r"fill\s*\(\s*0\s*\)|assign\s*\(|realloc\s*\(\s*0",
                body):
            add(("rust-drain-nozero", f.name),
                "deep-rust-close-no-zero",
                f"Deep audit: {f.name}() drains lamports to zero "
                "without zeroing data or reassigning the account",
                "high", "medium", f.header,
                "Structural check: zeroing lamports alone does not "
                "close an account safely — if lamports are topped "
                "back up in the same transaction the account "
                "revives with its old data intact. Zero the data "
                "and assign to the system program (or use Anchor "
                "close).",
                "account.data.borrow_mut().fill(0);\n"
                "account.assign(&system_program::ID);",
                f.line, f.end_line)
        # native (non-Anchor) missing owner check per account:
        # data deserialized from an AccountInfo whose owner is
        # never compared in this function.
        if not _fields8:
            for _dm in re.finditer(
                    r"(\w+)\.data\.borrow\(\)|"
                    r"try_from_slice\s*\(\s*&?\s*(\w+)|"
                    r"(\w+)::unpack\s*\(", body):
                _acct = next(g for g in _dm.groups() if g)
                if _acct in ("ctx", "self"):
                    continue
                if not re.search(re.escape(_acct) +
                                 r"\.owner\b", body):
                    add(("rust-owner", f.name, _acct),
                        "deep-rust-missing-owner-check",
                        f"Deep audit: {f.name}() deserializes "
                        f"'{_acct}' data with no owner check on "
                        "that account",
                        "high", "medium", f.header,
                        "Structural check: without "
                        f"`{_acct}.owner == program_id`, an "
                        "attacker-owned account with forged bytes "
                        "is parsed as genuine program state.",
                        f"if {_acct}.owner != program_id {{ "
                        "return Err(ProgramError::"
                        "IncorrectProgramId); }",
                        f.line, f.end_line)
                break
        # division before multiplication on value math loses
        # precision to zero for small inputs (share/price math).
        if re.search(r"\b(amount|balance|total|shares?|lamports?|"
                     r"price|reserve|supply)\b[^;]{0,60}/[^;]{0,60}\*",
                     body) and not re.search(
                r"checked_div|checked_mul", body):
            add(("rust-div-mul", f.name),
                "deep-rust-division-before-multiplication",
                f"Deep audit: {f.name}() divides before "
                "multiplying in value math without checked_*",
                "medium", "medium", f.header,
                "Structural check: integer division truncates; "
                "(a / b) * c can round to zero or underpay versus "
                "(a * c) / b. Reorder with checked_mul/checked_div "
                "and explicit rounding direction.",
                "amount.checked_mul(rate).ok_or(Overflow)?"
                ".checked_div(scale).ok_or(Overflow)?",
                f.line, f.end_line)
        # Rate-limited fixed-amount faucet: claim gated by a
        # last-claim timestamp + cooldown, amount not caller-chosen.
        _faucet = bool(re.search(
            r"(last_claim|lastClaim|cooldown)[^;]{0,200}"
            r"(>=|>|<|<=)|"
            r"(unix_timestamp|block_time|timestamp)[^;]{0,120}-"
            r"[^;]{0,80}(last_claim|cooldown)", body, re.I)) and \
            not re.search(r"amount\s*:\s*u(64|128)", f.params)
        if _faucet and is_withdraw:
            is_withdraw = False
            f.actions.discard("withdraw")
        # Own-asset CPI: token::authority / mint::authority bound
        # to the Signer means SPL itself enforces the signer owns
        # the debited account / is the mint authority. That is
        # own-asset movement (or mint-authority centralization),
        # not an arbitrary-caller drain/mint.
        _st_own = getattr(f, "_accounts", None)
        if _st_own and _st_own.get("own_asset") and re.search(
                r"token::transfer|transfer_checked|mint_to|MintTo|"
                r"\btransfer\s*\(", body):
            is_mint = False
            is_withdraw = False
            f.actions.discard("mint")
            f.actions.discard("withdraw")
        # Soroban debit-auth (phase-B): transfer(&from, ...) with
        # from.require_auth() before it is the debited account
        # consenting to its own debit -- self-service, not an
        # unguarded withdraw. require_auth on a DIFFERENT party
        # (recipient/admin param) does not suppress: the debited
        # account never consented (debit-auth mismatch stays).
        if is_withdraw:
            _debit = re.search(r"\.transfer\s*\(\s*&(\w+)\s*,", body)
            if _debit and re.search(
                    rf"\b{_debit.group(1)}\.require_auth"
                    r"(?:_for_args)?\s*\(", body[:_debit.start()]):
                is_withdraw = False
                f.actions.discard("withdraw")
        if f.guarded:
            continue
        ev = f.header
        # Anchor close = <arbitrary recipient>: lamports go to an
        # account the caller chooses, with no bound authority.
        st = getattr(f, "_accounts", None)
        if st and st.get("close_targets"):
            for acct_field, target, attr in st["close_targets"]:
                tinfo = st["fields"].get(target, {})
                # A recipient merely NAMED authority/admin/owner
                # who is a Signer proves nothing: anyone signs for
                # themselves. Binding needs has_one/constraint.
                bound_target = target in st.get("bound_fields", set()) \
                    or bool(re.search(
                        r"has_one\s*=\s*" + re.escape(target) + r"\b",
                        attr))
                if not bound_target:
                    f.actions.add("fund-outflow")
                    add(("rust-close", f.name, acct_field),
                        "deep-rust-close-recipient",
                        f"Deep audit: {f.name}() closes "
                        f"'{acct_field}' to caller-chosen recipient "
                        f"'{target}' with no bound authority",
                        "high", "high", ev,
                        "Structural check: the Anchor close constraint "
                        f"sends the account's lamports to '{target}', "
                        "an unchecked account the caller supplies, and "
                        "no bound authority signer gates the "
                        "instruction — anyone can close the account "
                        "to themselves.",
                        "#[account(mut, close = authority, "
                        "has_one = authority)]\n"
                        "pub vault: Account<'info, Vault>,\n"
                        "pub authority: Signer<'info>,",
                        f.line, f.end_line)
        if is_init:
            st = getattr(f, "_accounts", None)
            already = bool(re.search(
                r"already|initialized|is_initialized|require!\s*\(\s*!|"
                r"\.has\s*\(|contains_key|state_exists|"
                r"\.get\s*\([^)]*\)\s*\.is_some|"
                r"try_load|load\s*\([^)]*\)\s*\.is_ok",
                body, re.I))
            creates = bool(st and st["init"] and not st["init_if_needed"])
            if not creates and not already and (
                    f.writes or re.search(r"authority|admin|owner", body)):
                add(("rust-init", f.name), "deep-rust-reinitialize",
                    f"Deep audit: {f.name}() can re-run initialization "
                    "without an init/already-initialized guard",
                    "critical", "medium", ev,
                    "Structural check: this public initializer writes "
                    "authority/state, its accounts struct has no plain "
                    "`init` constraint, and no already-initialized check "
                    "is visible — it may be re-run to seize the program "
                    "state.",
                    "#[account(init, payer = authority, space = 8 + 32)]\n"
                    "// or: require!(!state.initialized, AlreadyInit);",
                    f.line, f.end_line)
            continue
        if is_mint:
            add(("rust-mint", f.name), "deep-rust-unguarded-mint",
                f"Deep audit: {f.name}() mints without a signer/owner "
                "check", "critical", "high", ev,
                "Structural check: a public instruction reaches a mint "
                "CPI/helper and neither its accounts struct (bound "
                "Signer) nor its body verifies the caller is the "
                "authority.",
                "#[account(has_one = authority)]\npub state: Account<'info, State>,\n"
                "pub authority: Signer<'info>,",
                f.line, f.end_line)
        if is_withdraw:
            add(("rust-withdraw", f.name), "deep-rust-unguarded-withdraw",
                f"Deep audit: {f.name}() moves funds out without a "
                "signer/owner check", "critical", "medium", ev,
                "Structural check: a public instruction transfers "
                "tokens/lamports out of a vault/treasury/pool and no "
                "bound Signer or authority comparison guards it.",
                "#[account(mut, has_one = authority)]\npub vault: Account<'info, Vault>,\n"
                "pub authority: Signer<'info>,",
                f.line, f.end_line)
        if is_upgrade:
            add(("rust-upgrade", f.name),
                "deep-rust-unguarded-upgrade-authority",
                f"Deep audit: {f.name}() touches upgrade authority "
                "without a signer/owner check", "critical", "medium", ev,
                "Structural check: upgrade-authority / wasm-upgrade "
                "path is public and unguarded; whoever calls it may "
                "replace the program logic.",
                "// Gate behind the stored admin signer (has_one / "
                "require_keys_eq!) or a multisig.",
                f.line, f.end_line)
        if not is_mint and not is_withdraw:
            for var in sorted(set(f.writes)):
                paired = [g for g in writers.get(var, [])
                          if g.guarded and g is not f]
                if paired:
                    add(("rust-paired", f.name, var),
                        "deep-rust-paired-unguarded",
                        f"Deep audit: {f.name}() writes '{var}' "
                        f"unguarded while {paired[0].name}() is guarded",
                        "high", "high", ev,
                        "Cross-function check: one path changing "
                        f"'{var}' verifies the authority, this public "
                        "path does not.",
                        f"// Add the same authority check as "
                        f"{paired[0].name}() (has_one / require_keys_eq!).",
                        f.line, f.end_line)
                else:
                    add(("rust-sens", f.name, var),
                        "deep-rust-unguarded-sensitive-write",
                        f"Deep audit: {f.name}() writes sensitive state "
                        f"'{var}' without a signer/owner check",
                        "high", "medium", ev,
                        "Structural check: this public instruction "
                        f"writes '{var}' and no bound Signer, constraint "
                        "or authority comparison guards it.",
                        "#[account(has_one = authority)] + Signer, or "
                        "require_keys_eq!(authority.key(), state.authority);",
                        f.line, f.end_line)
                break
    meta = _g_meta("rust", "struct(s)/module(s)",
                   len(structs) or len(re.findall(r"\bmod\s+\w+", stripped)),
                   fns, findings,
                   dict(_partial_meta_extra(_total, _skipped),
                        accounts_structs=sum(
                            1 for s in structs.values()
                            if s["is_accounts"]),
                        # Crypto-primitive library shape (field/
                        # curve/pairing code, no contract entry):
                        # contract detectors do not cover crypto
                        # correctness, so coverage is partial even
                        # with zero findings (false-reassurance
                        # floor, phase 7).
                        crypto_primitive=bool(
                            re.search(
                                r"\b(?:Fr|Fp|G1|G2|pairing|"
                                r"MODULUS|modulus|Scalar|"
                                r"FieldElement)\b", stripped)
                            and not re.search(
                                r"#\[contractimpl\]|#\[program\]|"
                                r"entry_point|near_bindgen",
                                stripped))))
    return findings, meta


# ------------------------------------------------------------------ Move

_MOVE_GUARD = re.compile(
    r"assert_admin|only_admin|assert_owner|check_admin|"
    r"signer::address_of\s*\([^)]*\)\s*==|"
    r"assert!\s*\([^;]*(sender|signer::address_of)[^;]*==|"
    r"tx_context::sender\s*\([^)]*\)\s*==")


def _move_param_types(f):
    out = {}
    for seg in _split_top(f.params):
        m = re.match(r"\s*([A-Za-z_]\w*)\s*:\s*(.+)$", seg, re.S)
        if m:
            out[m.group(1)] = m.group(2).strip()
    return out


def _move_guarded(f, local_names=()):
    """Binding-aware Move guard: signer/sender compared to a stored
    or constant address, or an Aptos capability resource proven to
    exist at the signer's address. Comparison to a caller-supplied
    address parameter binds nobody."""
    body = f.body or ""
    spans = _conditional_spans(body)
    params = set(_move_param_types(f))
    _act = re.search(r"coin::mint|::mint\s*\(|coin::burn|"
                     r"transfer::(public_)?transfer|public_transfer|"
                     r"coin::extract|balance::(split|take)", body)
    _act_pos = _act.start() if _act else None

    def ok(pos):
        if _act_pos is not None and pos > _act_pos:
            return False
        return not _occurrence_conditional(body, pos, spans)

    # Aptos: cap resource at signer address (exists must be asserted;
    # borrow_global aborts when absent)
    for m in re.finditer(
            r"assert!\s*\([^;]*exists\s*<\s*\w*Cap[^>]*>\s*\(\s*"
            r"signer::address_of|"
            r"borrow_global(?:_mut)?\s*<\s*\w*Cap[^>]*>\s*\(\s*"
            r"signer::address_of|"
            r"move_from\s*<\s*\w*Cap[^>]*>\s*\(\s*"
            r"signer::address_of", body):
        if ok(m.start()):
            return True
    for m in re.finditer(
            r"\b(assert_admin|only_admin|assert_owner|check_admin)\b"
            r"(\s*!)?",
            body):
        # defined macro funs are expanded before this runs; a
        # remaining assert_admin!() is undefined and proves nothing
        if m.group(2):
            continue
        if m.group(1) not in local_names and ok(m.start()):
            return True
    # signer/sender == stored-or-constant identity
    for m in re.finditer(
            r"(?:signer::address_of\s*\([^)]*\)|"
            r"tx_context::sender\s*\([^)]*\)|"
            r"sender\s*\([^)]*\))\s*==\s*"
            r"(@[0-9a-zA-Z_]+|[A-Z][A-Z0-9_]+|"
            r"[A-Za-z_]\w*\.(?:admin|owner|authority)|"
            r"[A-Za-z_]\w*)", body):
        other = m.group(1)
        if other.startswith("@") or re.fullmatch(
                r"[A-Z][A-Z0-9_]+", other) or "." in other:
            if ok(m.start()):
                return True
        elif other not in params and re.search(
                r"admin|owner|authority", other, re.I):
            # module-level stored/constant identity by name
            if ok(m.start()):
                return True
    return False


def _move_cap_hands_out(f, cap=None):
    """True when f hands a capability to its caller: returns it,
    transfers it to the sender / a caller-supplied recipient, or
    (Aptos) move_to() publishes it under a signer/account
    parameter. Transfer/move_to to a hardcoded module/admin
    address hands it to nobody calling — not a factory."""
    param_names = set(_move_param_types(f))
    if cap and cap in f.header.split(")", 1)[-1]:
        return True
    if not cap and re.search(r"\)\s*:\s*\w*Cap\b", f.header):
        return True
    for m in re.finditer(r"\bmove_to\s*\(\s*&?\s*([A-Za-z_]\w*)\s*,",
                         f.body):
        if m.group(1) in param_names:
            return True
    for m in re.finditer(r"transfer::(public_)?transfer\s*\(|"
                         r"public_transfer\s*\(", f.body):
        pend = _match(f.body, m.end() - 1, "(", ")")
        args = _split_top(f.body[m.end():pend])
        recipient = args[-1] if len(args) >= 2 else ""
        if re.search(r"tx_context::sender\s*\(|\bsender\b",
                     recipient) or any(
                re.search(r"\b" + re.escape(p) + r"\b", recipient)
                for p in param_names):
            return True
    return False


def _move_phase7(fns, add):
    """Phase-7 Move accounting detectors: shares priced off the
    live pool balance with no offset, oracle price in a borrow/
    liquidate path with no freshness check, reward-per-share
    claim with no entry checkpoint."""
    for f in fns:
        if not f.public:
            continue
        body = f.body_all
        if re.match(r"deposit|mint|stake|provide_liquidity|"
                    r"add_liquidity|supply|buy", f.name) and \
                re.search(r"shares?\w*\s*=[^;]*\*[^;]*/",
                          body, re.I) and \
                re.search(r"balance::value|coin::value",
                          body, re.I) and \
                re.search(r"total_shares|total_supply|"
                          r"share_supply|lp_supply", body, re.I) \
                and not re.search(
                    r"virtual|offset|dead_shares|min(?:imum)?_"
                    r"(?:liquidity|shares|deposit)|"
                    r"INITIAL_SHARES", body, re.I):
            add(("move-share-live", f.name),
                "deep-move-share-price-live-balance",
                f"Deep audit: {f.name}() mints shares priced "
                "off the live pool balance with no virtual "
                "offset/dead shares — first-depositor share "
                "inflation",
                "high", "medium", f.header,
                "Phase-7 check: shares = amount * "
                "total_shares / live balance, no virtual "
                "offset, dead-share burn or minimum seed. "
                "First depositor donates, inflates share "
                "price, later depositors round to zero "
                "shares (share-inflation class).",
                "// Virtual offset: shares = amount * "
                "(total_shares + OFFSET) / (balance + 1); "
                "or burn dead shares on first deposit.",
                f.line, f.end_line)
        if re.match(r"borrow|liquidate|seize|leverage|mint|"
                    r"withdraw|redeem", f.name) and re.search(
                r"get_price|price_feed|oracle|pyth|"
                r"latest_price", body, re.I) and not re.search(
                r"timestamp|updated_at|observed|fresh|"
                r"stale|age|confidence|"
                r"clock::|now_ms|publish_time", body, re.I):
            add(("move-oracle-stale", f.name),
                "deep-move-oracle-price-no-freshness",
                f"Deep audit: {f.name}() consumes an oracle "
                "price in a borrow/liquidate path with no "
                "freshness check",
                "high", "medium", f.header,
                "Phase-7 check: oracle price feeds this "
                "borrow/liquidation with no timestamp/"
                "staleness or confidence validation; a "
                "halted feed values collateral at a stale "
                "rate.",
                "// assert!(now - publish_time <= heartbeat) "
                "and bound confidence/price before use.",
                f.line, f.end_line)
        if re.match(r"claim|harvest|get_reward|collect", f.name) \
                and re.search(
                    r"(?:acc\w*per_share|reward_per_token|"
                    r"accumulated\w*)\b[^;]*\*", body, re.I) \
                and re.search(r"reward_debt|user_debt|"
                              r"checkpoint", body, re.I):
            _entries = [g for g in fns if g is not f
                        and g.public and re.match(
                            r"deposit|stake|supply|mint|"
                            r"transfer|enter|join", g.name)]
            _ckpt = any(re.search(
                r"reward_debt|user_debt|checkpoint",
                g.body_all, re.I) for g in _entries)
            if _entries and not _ckpt:
                add(("move-reward-ckpt", f.name),
                    "deep-move-reward-checkpoint-missing",
                    f"Deep audit: {f.name}() pays "
                    "acc-per-share rewards minus per-account "
                    "debt, but entry never checkpoints it — "
                    "fresh accounts re-claim historical "
                    "rewards",
                    "high", "medium", f.header,
                    "Phase-7 check: pending = acc_per_share "
                    "* balance - reward_debt, yet no entry "
                    "path sets the debt/checkpoint; shares "
                    "moved to a fresh account re-claim the "
                    "full historical stream.",
                    "// Set reward_debt = acc_per_share * "
                    "amount on every balance change.",
                    f.line, f.end_line)


def _deep_audit_move_impl(src, aptos=False):
    stripped = strip_comments_strings(src or "")
    stripped, _macro_defs, _macro_unexp = _expand_move_macros(stripped)
    lines = _Lines(stripped)
    # capability structs: *Cap without copy/drop abilities
    cap_types = {"TreasuryCap", "AdminCap", "UpgradeCap", "MintCap",
                 "BurnCap", "PauseCap"}
    for m in re.finditer(
            r"struct\s+([A-Za-z_]\w*)\s*(?:<[^>{]*>)?\s*(?:has\s+([^{;]+))?",
            stripped):
        name, abilities = m.group(1), m.group(2) or ""
        if name.endswith("Cap"):
            if re.search(r"\bcopy\b", abilities):
                # copyable "cap" can be duplicated by anyone —
                # not a capability. Drop-only still guards
                # (destroyable is not forgeable, phase 10 bench).
                cap_types.discard(name)
            else:
                cap_types.add(name)
    fns = []
    rx = re.compile(
        r"(?P<vis>public(?:\s*\(\s*(?:entry|package|friend)\s*\))?\s+)?"
        r"(?P<entry>entry\s+)?fun\s+(?P<name>[A-Za-z_]\w*)\s*"
        r"(?:<[^>{;]*>)?\s*\(")
    for m in rx.finditer(stripped):
        pstart = m.end() - 1
        pend = _match(stripped, pstart, "(", ")")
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
        bend = _match(stripped, brace, "{", "}")
        vis = m.group("vis") or ""
        public = bool(m.group("entry")) or (
            bool(vis) and "package" not in vis and "friend" not in vis)
        f = _GFn(name=m.group("name"), public=public, params=params,
                 body=stripped[brace + 1:bend],
                 line=lines.no(m.start()), end_line=lines.no(bend),
                 header=" ".join(stripped[m.start():brace].split())[:200])
        fns.append(f)
    fns, _total, _skipped = _cap_fns(fns)
    _local_names = {f.name for f in fns}
    # Public cap factory: anyone can obtain the cap, so taking it
    # as a parameter proves nothing. A factory gated by another cap
    # or a sender check is a legitimate sub-cap issuer.
    factory_fns = set()
    for f in fns:
        if not f.public:
            continue
        param_types = re.findall(r"\b([A-Z]\w*)\b", f.params)
        if any(t in cap_types for t in param_types):
            continue
        if _move_guarded(f, _local_names):
            continue
        for cap in list(cap_types):
            constructs = re.search(
                r"\b" + re.escape(cap) + r"\s*(\{|\()", f.body)
            hands_out = _move_cap_hands_out(f, cap)
            if constructs and hands_out:
                cap_types.discard(cap)
                factory_fns.add(id(f))
    for f in fns:
        param_types = re.findall(r"\b([A-Z]\w*)\b", f.params)
        if any(t in cap_types for t in param_types):
            f.guarded = True
    _g_link(fns, _MOVE_GUARD,
            guard_fn=lambda f: _move_guarded(f, _local_names))
    findings, seen = [], set()
    if _skipped:
        findings.append(_partial_finding(
            f"{_skipped} of {_total} functions skipped "
            f"(cap {MAX_FUNCTIONS_ANALYZED})"))

    def add(key, *args, **kw):
        if key not in seen:
            seen.add(key)
            findings.append(_finding(*args, **kw))

    for f in fns:
        f.writes = _sens_writes(f.body_all)
    writers = {}
    for f in fns:
        if f.public:
            for var in sorted(set(f.writes)):  # deterministic order
                writers.setdefault(var, []).append(f)

    _move_phase7(fns, add)

    for f in fns:
        if not f.public:
            continue
        body = f.body_all
        is_mint = bool(re.search(
            r"coin::mint|mint_with_cap|::mint\s*\(|create_coin", body)) \
            or bool(re.match(r"mint|create_coin", f.name))
        is_burn = bool(re.search(r"coin::burn|::burn\s*\(", body)) \
            or bool(re.match(r"burn", f.name))
        transfer_out = bool(re.search(
            r"transfer::(public_)?transfer|coin::extract|"
            r"balance::(split|take)|coin::split|coin::take|"
            r"coin::from_balance", body))
        shared = bool(re.search(
            r"&\s*mut\s+\w*(Pool|Vault|Treasury(?!Cap)|Config|State|Registry)",
            f.params))
        # own-coin withdraw: splitting a Coin/Balance the caller
        # owns (passed by value / &mut owned object) is not pooled
        # funds; extracting from a shared Pool/Vault field is.
        _ptypes = _move_param_types(f)
        _sources = re.findall(
            r"(?:coin::split|coin::extract|balance::split|"
            r"balance::take)\s*\(\s*&?\s*(?:mut\s+)?"
            r"([A-Za-z_]\w*)", body)
        _own_source = bool(_sources) and all(
            re.search(r"Coin|Balance", _ptypes.get(src_name, ""))
            for src_name in _sources)
        if re.search(r"coin::withdraw\s*\(\s*[A-Za-z_]\w*\s*,",
                     body) and not shared:
            _own_source = True
        # Aptos global resource: borrow_global_mut<Vault>(@addr)
        # at a constant/module address + extract/deposit to signer
        # is pooled funds; at the signer's own address it is own.
        _signer_alias = set(re.findall(
            r"let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*"
            r"signer::address_of\s*\(", body))
        _global_pooled = False
        _global_own = False
        for _gm in re.finditer(
                r"borrow_global(?:_mut)?\s*<[^>]+>\s*\(\s*"
                r"([^)]+)\)", body):
            _addr = _gm.group(1).strip()
            if "signer::address_of" in _addr or _addr in _signer_alias:
                _global_own = True
            elif _addr.startswith("@") or re.search(
                    r"admin|owner|vault|module|treasury", _addr, re.I):
                _global_pooled = True
        if _global_own and not _global_pooled:
            _own_source = True
        # Sui owned object passed by value: caller must own it to
        # pass it, so withdrawing its balance is own-balance.
        _by_value_obj = any(
            re.search(r"^[A-Z]\w*(<[^>]+>)?$", t.strip())
            and not re.search(r"TxContext|Coin|Balance", t)
            for t in _ptypes.values())
        if _by_value_obj and re.search(
                r"coin::from_balance|balance::|object::delete", body):
            _own_source = True
        is_withdraw = (bool(re.match(
            r"withdraw|sweep|drain|rescue|claim|take_all|take",
            f.name))
                       or (transfer_out and shared)
                       or (_global_pooled and transfer_out)
                       or (transfer_out and re.search(
                           r"&\s*mut\s+\w*(Vault|Pool|Treasury|Bank)",
                           f.params))) \
            and not _own_source
        if is_mint:
            f.actions.add("mint")
        if is_burn:
            f.actions.add("burn")
        if is_withdraw:
            f.actions.add("withdraw")
            f.actions.add("fund-outflow")
        elif transfer_out:
            f.actions.add("fund-outflow")
        if f.name == "init":
            f.actions.add("initialize")
        if f.writes:
            f.actions.add("sensitive-write:" + ",".join(sorted(set(
                f.writes))[:4]))
        if f.guarded:
            continue
        ev = f.header
        if id(f) in factory_fns or (
                re.match(r"setup|initialize|init_module|bootstrap",
                         f.name)
                and re.search(r"\w*Cap\s*(\{|\()|transfer::"
                              r"(public_)?transfer[^;]*Cap", body)
                and _move_cap_hands_out(f)):
            add(("move-setup", f.name), "deep-move-public-init",
                f"Deep audit: {f.name}() is a public capability "
                "factory/setup — anyone can obtain the admin cap",
                "critical", "high", ev,
                "Structural check: this public entry function "
                "creates and hands out a capability (or transfers "
                "it to the caller) with no existing cap or sender "
                "check, so the capability gates nothing. Capability "
                "creation belongs in private init, transferred once "
                "to the publisher.",
                "fun init(ctx: &mut TxContext) {\n"
                "    transfer::transfer(AdminCap { id: "
                "object::new(ctx) }, tx_context::sender(ctx)); }",
                f.line, f.end_line)
            continue
        if f.name == "init":
            add(("move-init", f.name), "deep-move-public-init",
                "Deep audit: init() is public/entry and can be "
                "re-called", "high", "high", ev,
                "Structural check: module init is externally callable; "
                "re-running it can re-create capabilities/state. Move "
                "init must be private and run once at publish.",
                "fun init(ctx: &mut TxContext) { /* private */ }",
                f.line, f.end_line)
            continue
        if is_mint:
            add(("move-mint", f.name), "deep-move-unguarded-mint",
                f"Deep audit: {f.name}() mints without a capability "
                "parameter", "critical", "high", ev,
                "Structural check: this public entry function reaches "
                "a mint call and takes no TreasuryCap/AdminCap (or "
                "checked signer), so anyone can mint.",
                "public entry fun mint(cap: &mut TreasuryCap<T>, "
                "amount: u64, recipient: address, "
                "ctx: &mut TxContext) { /* cap check + supply cap */ }",
                f.line, f.end_line)
        if is_withdraw:
            add(("move-withdraw", f.name),
                "deep-move-unguarded-withdraw",
                f"Deep audit: {f.name}() moves pooled funds without a "
                "capability parameter", "critical", "medium", ev,
                "Structural check: this public entry function "
                "transfers/splits coins or balances from shared state "
                "and takes no capability (or checked signer).",
                "public entry fun withdraw(_: &AdminCap, "
                "pool: &mut Pool, amount: u64, ctx: &mut TxContext) "
                "{ /* ... */ }",
                f.line, f.end_line)
        if not is_mint and not is_withdraw:
            for var in sorted(set(f.writes)):
                paired = [g for g in writers.get(var, [])
                          if g.guarded and g is not f]
                if paired:
                    add(("move-paired", f.name, var),
                        "deep-move-paired-unguarded",
                        f"Deep audit: {f.name}() writes '{var}' "
                        f"unguarded while {paired[0].name}() requires "
                        "a capability", "high", "high", ev,
                        "Cross-function check: one path changing "
                        f"'{var}' is capability-gated, this public "
                        "entry path is not.",
                        f"public entry fun {f.name}(_: &AdminCap, "
                        "/* ... */) { /* ... */ }",
                        f.line, f.end_line)
                else:
                    add(("move-sens", f.name, var),
                        "deep-move-unguarded-sensitive-write",
                        f"Deep audit: {f.name}() writes sensitive "
                        f"state '{var}' without a capability",
                        "high", "medium", ev,
                        "Structural check: this public entry function "
                        f"writes '{var}' and takes no capability "
                        "parameter or checked signer.",
                        f"public entry fun {f.name}(_: &AdminCap, "
                        "/* ... */) { /* ... */ }",
                        f.line, f.end_line)
                break

    # ---- Phase 10 deep Move: capability/witness/hot-potato/shared/
    # upgrade/signer classes. Each requires the dangerous shape,
    # with the safe idiom as suppressor.
    _structs = {}
    for _m in re.finditer(
            r"struct\s+([A-Za-z_]\w*)\s*(?:<[^>{]*>)?\s*"
            r"(?:has\s+([^{;]+))?(?:\{([^}]*)\})?", stripped):
        _structs[_m.group(1)] = ((_m.group(2) or "").strip(),
                                 _m.group(3) or "", _m.start())
    for _name, (_abil, _fields, _pos) in _structs.items():
        _ln = lines.no(_pos)
        if _name.endswith("Cap") and re.search(r"\bcopy\b", _abil):
            add(("move-cap-abil", _name), "deep-move-cap-copy-drop",
                f"Deep audit: {_name} has copy — a duplicable "
                "capability", "critical", "high", _name,
                "A capability with copy can be duplicated and with "
                "drop discarded/recreated by generic code; it "
                "authorizes whoever constructs it, so cap-gated "
                "functions gate nothing.",
                f"struct {_name} has key {{ id: UID }}  // no copy/drop",
                _ln, _ln)
        if re.search(r"Receipt|Promise|HotPotato|FlashLoan", _name) \
                and re.search(r"\b(drop|store|key)\b", _abil) \
                and re.search(r"flash|borrow|balance::split|"
                              r"coin::take|withdraw", stripped, re.I):
            add(("move-hotpotato", _name), "deep-move-hot-potato-drop",
                f"Deep audit: {_name} has drop/store/key — hot "
                "potato can be discarded", "high", "high", _name,
                "Hot-potato receipts must have NO abilities so the "
                "borrower is forced to repay/settle in the same "
                "transaction; drop/store lets them walk away.",
                f"struct {_name} {{ amount: u64 }}  // no abilities",
                _ln, _ln)
        if re.search(r"SignerCapability", _fields) and \
                re.search(r"\bstore\b", _abil):
            add(("move-signer-cap-store", _name),
                "deep-move-signer-capability-stored",
                f"Deep audit: {_name} stores a SignerCapability "
                "with store ability", "high", "medium", _name,
                "A stored, transferable signer capability is a "
                "standing impersonation key for the resource "
                "account; anyone obtaining the object signs as it.",
                "// Keep SignerCapability in a key-only resource "
                "with no public extraction path.", _ln, _ln)
    for f in fns:
        body = f.body_all
        _pt = _move_param_types(f)
        # amount/coin unbound: public entry takes an amount and
        # splits/transfers/mints from shared/global state with no
        # assert binding amount to a recorded balance/entitlement
        # and no capability (Move amount-validation miss class).
        if f.public and not f.guarded:
            _amt = [n for n, ty in _pt.items()
                    if re.search(r"amount|value|qty|quantity", n, re.I)
                    and re.search(r"u64|u128|u256", ty)]
            _shared_src = bool(re.search(
                r"&\s*mut\s+\w*(Pool|Vault|State|Registry|Treasury"
                r"(?!Cap)|Bank|Reserve)", f.params)) or bool(
                re.search(r"borrow_global_mut|move_from", body))
            _value_out = bool(re.search(
                r"coin::(split|take|extract|mint|transfer)|"
                r"balance::(split|take)|transfer::(public_)?transfer",
                body))
            _bound = bool(re.search(
                r"assert!\s*\([^)]*(?:amount|value|qty)[^)]*"
                r"(?:<=|<|==)[^)]*(?:balance|value\s*\(|shares|"
                r"entitlement|claimable|owed|deposited|recorded)|"
                r"assert!\s*\([^)]*(?:balance|shares|entitlement|"
                r"claimable|owed|deposited)[^)]*(?:>=|>)",
                body, re.I))
            _own_coin_src = bool(re.search(
                r"coin::split\s*\(\s*&?\s*(?:mut\s+)?(\w+)",
                body)) and not _shared_src
            # Aptos own-vault: borrow_global_mut at the signer's
            # own address is the caller's own balance, not pooled.
            _signer_alias2 = set(re.findall(
                r"let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*"
                r"(?::[^=]+)?=\s*signer::address_of\s*\(", body))
            if re.search(r"borrow_global(?:_mut)?\s*<[^>]+>\s*"
                         r"\(\s*signer::address_of", body) or any(
                    re.search(r"borrow_global(?:_mut)?\s*<[^>]+>"
                              r"\s*\(\s*" + re.escape(_a) + r"\b",
                              body) for _a in _signer_alias2):
                _own_coin_src = True
            if _amt and _shared_src and _value_out and not _bound \
                    and not _own_coin_src:
                add(("move-amount-unbound", f.name),
                    "deep-move-amount-unbound",
                    f"Deep audit: {f.name}() moves caller-chosen "
                    f"amount '{_amt[0]}' from shared/global state "
                    "with no balance/entitlement bound",
                    "high", "medium", f.header,
                    "Structural check: a public entry function "
                    "takes the amount as a parameter and "
                    "splits/transfers/mints it out of shared or "
                    "global state, with no capability and no "
                    "assert binding the amount to the caller's "
                    "recorded balance/share/entitlement — the "
                    "caller names their own payout (Move "
                    "amount/coin input-validation class).",
                    "assert!(amount <= recorded_balance(sender), "
                    "EInsufficient);\n// decrement the recorded "
                    "balance before splitting/transferring, or "
                    "require a capability parameter.")
        # witness by reference / create_currency outside init
        if re.search(r"coin::create_currency|create_currency\s*<", body) \
                and f.name != "init":
            add(("move-witness", f.name), "deep-move-witness-reuse",
                f"Deep audit: {f.name}() creates currency outside "
                "init — witness not one-time", "critical", "high",
                f.header,
                "One-time-witness currency creation belongs in "
                "private init with the OTW type; a callable "
                "create_currency lets anyone re-issue the coin type "
                "and seize TreasuryCap.",
                "fun init(witness: COIN, ctx: &mut TxContext) { "
                "coin::create_currency(witness, ...) }",
                f.line, f.end_line)
        _wit_ref = [n for n, t in _pt.items()
                    if re.fullmatch(r"&\s*(?:mut\s+)?[A-Z][A-Z0-9_]+",
                                    t.strip())]
        if f.public and _wit_ref and re.search(
                r"coin::mint|create_currency|TreasuryCap", body):
            add(("move-witness-ref", f.name), "deep-move-witness-reuse",
                f"Deep audit: {f.name}() takes witness by reference "
                "and mints — witness reusable", "critical", "medium",
                f.header,
                "A witness passed by &reference is not consumed; "
                "the same witness authorizes minting repeatedly.",
                "// Take the witness by value so it is consumed once.",
                f.line, f.end_line)
        # upgrade authorization without cap
        if f.public and not f.guarded and re.search(
                r"package::authorize_upgrade|authorize_upgrade\s*\(|"
                r"commit_upgrade\s*\(", body) and not any(
                "UpgradeCap" in t for t in _pt.values()):
            add(("move-upgrade", f.name),
                "deep-move-upgrade-cap-exposed",
                f"Deep audit: {f.name}() authorizes upgrade without "
                "UpgradeCap", "critical", "high", f.header,
                "Upgrade authorization reachable without presenting "
                "the UpgradeCap lets anyone replace package code.",
                "public entry fun upgrade(cap: &mut UpgradeCap, "
                "...) { package::authorize_upgrade(cap, ...) }",
                f.line, f.end_line)
        # cap handed to caller-chosen recipient by value
        if f.public and not f.guarded:
            for _n, _t in _pt.items():
                if re.search(r"\b\w*Cap\b", _t) and not _t.strip(
                        ).startswith("&") and re.search(
                        r"transfer::(public_)?transfer\s*\(\s*"
                        + re.escape(_n) + r"\b", body):
                    add(("move-cap-leak", f.name),
                        "deep-move-cap-transfer-unchecked",
                        f"Deep audit: {f.name}() transfers a "
                        "capability by value to a caller-chosen "
                        "recipient", "high", "medium", f.header,
                        "Moving a cap to an address parameter in an "
                        "unguarded entry function is a cap giveaway "
                        "path if the cap can be sourced from shared/"
                        "pooled state.",
                        "// Gate cap transfers behind an existing cap "
                        "or hardcode the multisig recipient.",
                        f.line, f.end_line)
                    break
        # dynamic field borrow_mut with caller key moving value
        if f.public and not f.guarded and re.search(
                r"dynamic_(field|object_field)::borrow_mut", body) \
                and re.search(r"coin|balance|transfer", body, re.I) \
                and any(re.search(r"vector<u8>|String|address", t)
                        for t in _pt.values()):
            add(("move-dynfield", f.name),
                "deep-move-dynamic-field-unchecked",
                f"Deep audit: {f.name}() borrow_mut dynamic field "
                "by caller-supplied key and moves value",
                "high", "medium", f.header,
                "Caller-chosen dynamic-field keys reach other "
                "users' entries; without a cap/owner check this "
                "is cross-account value access.",
                "// Derive the key from tx_context::sender(ctx) or "
                "require a capability.", f.line, f.end_line)
        # Aptos signer present but never checked, privileged action
        if aptos and f.public and re.search(r"\bsigner\b", f.params) \
                and not re.search(r"signer::address_of", body) \
                and re.search(r"borrow_global_mut|move_from|"
                              r"coin::transfer|::mint\s*\(", body) \
                and not f.guarded:
            add(("move-signer-unchecked", f.name),
                "deep-move-signer-unchecked",
                f"Deep audit: {f.name}() takes signer but never "
                "checks its address while acting on global state",
                "high", "high", f.header,
                "Any signer passes; borrow_global_mut/move_from at "
                "module state then acts for an arbitrary caller.",
                "assert!(signer::address_of(s) == @admin, ENotAdmin);",
                f.line, f.end_line)
        # shared object with pooled balance, no version/access field
        if re.search(r"transfer::(public_)?share_object\s*\(", body):
            for _sn, (_sa, _sf, _sp) in _structs.items():
                if re.search(r"Balance|Coin", _sf) and _sn in body \
                        and not re.search(r"version|admin|owner|cap",
                                          _sf, re.I):
                    add(("move-shared-pool", _sn),
                        "deep-move-shared-object-unguarded",
                        f"Deep audit: shared {_sn} holds pooled "
                        "balance with no version/access field",
                        "medium", "medium", f.header,
                        "A shared pooled object without version or "
                        "access fields cannot be safely upgraded or "
                        "paused; every entry function is the only "
                        "line of defense.",
                        "// Add version: u64 + admin cap checks on "
                        "every mutating entry function.",
                        f.line, f.end_line)
                    break


    for f in fns:
        body = f.body_all
        _m = re.search(r"transfer::(public_)?(share|freeze)_object\s*\("
                       r"[^;]{0,200}?(\w*Cap)\b", body, re.S)
        if _m and _m.group(3) != "UpgradeCap":
            add(("move-cap-shared", f.name, _m.group(3)),
                "deep-move-cap-shared-frozen",
                f"Deep audit: {_m.group(3)} is "
                f"{'shared' if _m.group(2)=='share' else 'frozen'} "
                "— anyone can present it", "critical", "high",
                f.header,
                "A shared/frozen capability can be passed by any "
                "caller, so every cap-gated function is "
                "permissionless. (Frozen UpgradeCap is immutable, "
                "excluded.)",
                "// Keep caps address-owned, ideally multisig.",
                f.line, f.end_line)
        if aptos and f.public and re.search(
                r"create_signer_with_capability|MintRef|BurnRef|"
                r"TransferRef|ExtendRef", body) and not f.guarded:
            add(("move-signer-cap-leak", f.name),
                "deep-aptos-signer-cap-leak",
                f"Deep audit: {f.name}() uses signer/object "
                "capability refs without a signer check",
                "critical", "high", f.header,
                "Anyone can act as the module/object through the "
                "stored capability.",
                "assert!(signer::address_of(s) == @admin, ENotAdmin);",
                f.line, f.end_line)
        if aptos and f.public:
            _pt2 = _move_param_types(f)
            _addr_params = [n for n, t in _pt2.items()
                            if t.strip() == "address"]
            for _ap in _addr_params:
                if re.search(r"signer::address_of\s*\([^)]*\)\s*==\s*"
                             + re.escape(_ap) + r"\b", body):
                    add(("move-signer-tautology", f.name),
                        "deep-aptos-signer-tautology",
                        f"Deep audit: {f.name}() compares signer to "
                        "caller-supplied address parameter",
                        "high", "high", f.header,
                        "The caller chooses the address, so the check "
                        "binds nobody — a false guard.",
                        "assert!(signer::address_of(s) == @admin, "
                        "ENotAdmin);", f.line, f.end_line)
                    break

    units = len(re.findall(r"\bmodule\b", stripped))
    meta = _g_meta("aptos-move" if aptos else "sui-move", "module(s)",
                   units, fns, findings,
                   dict(_partial_meta_extra(_total, _skipped),
                        capability_types=sorted(cap_types)[:20]))
    return findings, meta


# ------------------------------------------------------------------- TON

_TON_GUARD = re.compile(
    r"ctx\.sender\s*==|sender\s*==|==\s*ctx\.sender|"
    r"sender\s*\(\s*\)\s*==|context\(\)\.sender\s*==|"
    r"require\s*\([^)]*sender|nativeThrowUnless\s*\([^)]*sender|"
    r"throw_unless\s*\([^;]*(sender|equal_slices)|"
    r"equal_slices\s*\([^)]*sender|sender_address\s*\(\s*\)\s*==|"
    r"assert_sender|only_owner|check_sender")


def _ton_body_guarded(body, params="", local_names=()):
    """Real-sender guard only: ctx.sender / context().sender /
    sender() / FunC sender_address parsed from the message header.
    A message FIELD named sender (msg.sender) is attacker-chosen
    data, not the sender (audit-4)."""
    body = body or ""
    spans = _conditional_spans(body)
    _act = re.search(r"nativeSendMessage|send_raw_message|"
                     r"\bsend\s*\(|set_code|nativeSetCode|"
                     r"self\.\w+\s*(?:\+=|-=)", body)
    _act_pos = _act.start() if _act else None

    def ok(pos):
        if _act_pos is not None and pos > _act_pos:
            return False
        return not _occurrence_conditional(body, pos, spans)

    real_alias, fake_alias = set(), set()
    for m in re.finditer(
            r"(?:let\s+)?\b([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*([^;]+);",
            body):
        var, expr = m.group(1), m.group(2).strip()
        if re.fullmatch(r"ctx\.sender|context\(\)\.sender|"
                        r"sender\(\s*\)|sender_address", expr) \
                or expr in real_alias:
            real_alias.add(var)
        elif re.search(r"\b(?!ctx\b)\w+\.sender\b", expr) \
                or expr in fake_alias:
            fake_alias.add(var)
    # sender_address loaded from the message body is not the header
    # sender; parsed from in_msg_full it is.
    if re.search(r"sender_address\s*=\s*[^;]*load", body):
        fake_alias.add("sender_address")
    cleaned = re.sub(r"\b(?!ctx\b)[A-Za-z_]\w*\.sender\b",
                     "FAKE_SENDER", body)
    # sender compared to a message field (msg.admin/owner) binds
    # nobody: the attacker chooses the field value.
    cleaned = re.sub(
        r"((?:ctx\.sender|sender\s*\(\s*\))\s*==\s*)"
        r"(?!self\.)[A-Za-z_]\w*\.(?:admin|owner|authority)\b",
        r"\1FAKE_IDENTITY", cleaned)
    cleaned = re.sub(
        r"(?!self\.)[A-Za-z_]\w*\.(?:admin|owner|authority)\b"
        r"(\s*==\s*(?:ctx\.sender|sender\s*\(\s*\)))",
        r"FAKE_IDENTITY\1", cleaned)
    patterns = [
        r"ctx\.sender\s*==(?!\s*FAKE)|(?<!FAKE_IDENTITY\s)==\s*ctx\.sender",
        r"context\(\)\.sender\s*==(?!\s*FAKE)|==\s*context\(\)\.sender",
        r"\bsender\s*\(\s*\)\s*==(?!\s*FAKE)|(?<!FAKE_IDENTITY\s)==\s*sender\s*\(\s*\)",
        r"sender_address\s*==|==\s*sender_address",
        # throw_unless(equal_slices(sender, admin)) guards;
        # throw_if(equal_slices(sender, admin)) is the opposite
        # (blocks only the admin) and must never count.
        r"throw_unless\s*\([^;]*equal_slices\s*\([^)]*"
        r"sender_address",
        r"nativeThrowUnless\s*\([^)]*(?:ctx\.sender|sender\s*\(\s*\))"
        r"\s*==\s*self\.(?:admin|owner|authority)",
        r"nativeThrowUnless\s*\([^)]*self\.(?:admin|owner|authority)"
        r"\s*==\s*(?:ctx\.sender|sender\s*\(\s*\))",
        r"require\s*\([^)]*ctx\.sender\s*==",
        r"if\s*\(\s*(?:ctx\.sender|sender\s*\(\s*\))\s*!="
        r"\s*self\.(?:admin|owner|authority)\s*\)\s*\{?\s*"
        r"(?:throw|nativeThrow)",
        r"require\s*\(\s*(?:ctx\.sender|sender\s*\(\s*\))"
        r"\s*==\s*self\.(?:admin|owner|authority)",
    ]
    if "sender_address" in fake_alias:
        patterns = [p for p in patterns if "sender_address" not in p]
    for pat in patterns:
        for m in re.finditer(pat, cleaned):
            if ok(m.start()):
                return True
    for var in real_alias:
        if var in fake_alias:
            continue
        for m in re.finditer(
                r"\b" + re.escape(var) + r"\s*==|==\s*" +
                re.escape(var) + r"\b", cleaned):
            if ok(m.start()):
                return True
    # bare `sender` identity parameter of an internal helper
    param_names = set(re.findall(r"([A-Za-z_]\w*)\s*:", params or ""))
    if "sender" in param_names and "sender" not in fake_alias:
        for m in re.finditer(r"\bsender\s*==|==\s*sender\b",
                             cleaned):
            if ok(m.start()):
                return True
    for m in re.finditer(r"\b(assert_sender|only_owner|check_sender)\b",
                         cleaned):
        if m.group(1) not in local_names and ok(m.start()):
            return True
    # Tact Ownable trait: self.onlyOwner() call guards; the trait
    # declaration alone (with Ownable) does not. A locally defined
    # onlyOwner is evaluated through helper propagation instead.
    if "onlyOwner" not in local_names:
        for m in re.finditer(r"\bself\.onlyOwner\s*\(\s*\)",
                             cleaned):
            if ok(m.start()):
                return True
    return False


def _ton_guarded(f, local_names=()):
    return _ton_body_guarded(f.body, f.params, local_names)


def _deep_audit_ton_impl(src):
    raw = src or ""
    is_tact = bool(re.search(r"contract\s+\w+\s*(with|{)|import\s+\"@stdlib",
                             raw))
    stripped = strip_comments_strings(raw)
    if not is_tact:
        # FunC ;; comments only: a single ";" terminates a statement,
        # stripping from it deleted the rest of the line (one-line /
        # minified recv_internal lost its later op branches, e.g. an
        # unguarded op::upgrade set_code after a guarded branch).
        stripped = re.sub(r";;[^\n]*", "", stripped)
    lines = _Lines(stripped)
    fns = []
    if is_tact:
        # receive handlers + plain functions inside the contract
        for m in re.finditer(
                r"\b(receive|fun)\s*\(\s*([^)]*)\)\s*"
                r"(?::\s*[^{]+)?\{", stripped):
            brace = m.end() - 1
            bend = _match(stripped, brace, "{", "}")
            kind = m.group(1)
            # arg from RAW source (same offsets): stripped blanks the
            # string in receive("mint"), which names the handler
            arg = raw[m.start(2):m.end(2)].strip()
            if kind == "receive":
                name = "receive(" + (arg.split(":")[-1].strip()
                                     .strip('"') or "msg") + ")"
                public = True
            else:
                # Tact fun name precedes the paren: handled below
                continue
            fns.append(_GFn(
                name=name, public=public, params=arg,
                body=stripped[brace + 1:bend],
                line=lines.no(m.start()), end_line=lines.no(bend),
                header=" ".join(stripped[m.start():brace].split())[:200]))
        for m in re.finditer(
                r"\bfun\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*"
                r"(?::\s*[^{]+)?\{", stripped):
            brace = m.end() - 1
            bend = _match(stripped, brace, "{", "}")
            fns.append(_GFn(
                name=m.group(1), public=False, params=m.group(2),
                body=stripped[brace + 1:bend],
                line=lines.no(m.start()), end_line=lines.no(bend),
                header=" ".join(stripped[m.start():brace].split())[:200]))
    else:
        # FunC: split recv_internal into per-op handler segments; a
        # sender check before the first branch guards every segment.
        m = re.search(r"\brecv_internal\s*\([^)]*\)\s*(?:impure\s*)?\{",
                      stripped)
        if m:
            brace = m.end() - 1
            bend = _match(stripped, brace, "{", "}")
            body = stripped[brace + 1:bend]
            base = brace + 1
            branches = list(re.finditer(
                r"if\s*\(\s*op\s*==\s*(?:op::)?([A-Za-z_]\w*|0x[0-9a-fA-F]+)",
                body))
            if not branches:
                fns.append(_GFn(
                    name="recv_internal", public=True, params="",
                    body=body, line=lines.no(m.start()),
                    end_line=lines.no(bend),
                    header="recv_internal(...)"))
            else:
                prelude = body[:branches[0].start()]
                prelude_guarded = _ton_body_guarded(prelude)
                for idx, b in enumerate(branches):
                    seg_end = (branches[idx + 1].start()
                               if idx + 1 < len(branches) else len(body))
                    seg = body[b.start():seg_end]
                    f = _GFn(
                        name="recv_internal:" + b.group(1), public=True,
                        params="", body=seg,
                        line=lines.no(base + b.start()),
                        end_line=lines.no(base + seg_end),
                        header=" ".join(seg[:120].split())[:200])
                    if prelude_guarded:
                        f.guarded = True
                    else:
                        # The op dispatch `if (op == ...) { ... }`
                        # is not an optional guard: a sender check
                        # inside the branch block runs on every
                        # entry to this segment. Evaluate the block
                        # contents (with the prelude, for sender
                        # aliases); nested conditionals inside the
                        # block still count as conditional. A
                        # privileged fallthrough after the block is
                        # reachable without the branch guard, so it
                        # keeps the segment unguarded.
                        brace = seg.find("{")
                        if brace != -1 and re.fullmatch(
                                r"if\s*\(\s*op\s*==\s*(?:op::)?"
                                r"(?:[A-Za-z_]\w*|0x[0-9a-fA-F]+)\s*\)\s*",
                                seg[:brace]):
                            bend = _match(seg, brace, "{", "}")
                            inner, rest = seg[brace + 1:bend], \
                                seg[bend + 1:]
                            if _ton_body_guarded(prelude + "\n" + inner) \
                                    and not re.search(
                                        r"set_code|set_data|"
                                        r"send_raw_message|nativeSetCode",
                                        rest):
                                f.guarded = True
                    fns.append(f)
        # FunC asm functions: opcode facts from the raw asm string
        # (SENDRAWMSG = drain path, SETCODE/SETDATA = upgrade path).
        # Unknown asm helpers prove nothing by name.
        for m in re.finditer(
                r"(?:\(\)|int|slice|cell|builder|tuple)\s+"
                r"([A-Za-z_]\w*)\s*\(([^)]*)\)\s*"
                r"(?:impure\s*)?asm\s*(?:\([^)]*\)\s*)?"
                r"\"([^\"]*)\"\s*;", raw):
            asm_text = m.group(3).upper()
            markers = []
            if "SENDRAWMSG" in asm_text:
                markers.append("send_raw_message(msg, 128);")
            if "SETCODE" in asm_text:
                markers.append("set_code(x);")
            if "SETDATA" in asm_text:
                markers.append("set_data(x);")
            fns.append(_GFn(
                name=m.group(1), public=False, params=m.group(2),
                body=" ".join(markers) or "asm_opaque();",
                line=lines.no(m.start()), end_line=lines.no(m.end()),
                header=" ".join(raw[m.start():m.end()].split())[:200]))
        # other FunC functions as helpers
        for m in re.finditer(
                r"(?:^|\n)\s*(?:\(\)|int|slice|cell|builder|tuple)\s+"
                r"([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:impure\s*)?\{",
                stripped):
            if m.group(1) in ("recv_internal", "recv_external"):
                continue
            brace = m.end() - 1
            bend = _match(stripped, brace, "{", "}")
            fns.append(_GFn(
                name=m.group(1), public=False, params=m.group(2),
                body=stripped[brace + 1:bend],
                line=lines.no(m.start()), end_line=lines.no(bend),
                header=" ".join(stripped[m.start():brace].split())[:200]))
    fns, _total, _skipped = _cap_fns(fns)
    _local_names = {f.name for f in fns}
    _g_link(fns, _TON_GUARD,
            guard_fn=lambda f: _ton_guarded(f, _local_names))
    findings, seen = [], set()
    if _skipped:
        findings.append(_partial_finding(
            f"{_skipped} of {_total} functions skipped "
            f"(cap {MAX_FUNCTIONS_ANALYZED})"))

    def add(key, *args, **kw):
        if key not in seen:
            seen.add(key)
            findings.append(_finding(*args, **kw))

    for f in fns:
        f.writes = _sens_writes(f.body_all) + [
            m.group(1) for m in re.finditer(
                r"self\.([A-Za-z_]\w*)\s*(?:\+=|-=|=(?![=>]))",
                f.body_all)
            if _SENS_FIELD.search(m.group(1))
            or re.search(r"total|supply|minted|balance",
                         m.group(1), re.I)]
    writers = {}
    for f in fns:
        if f.public:
            for var in sorted(set(f.writes)):  # deterministic order
                writers.setdefault(var, []).append(f)

    for f in fns:
        if not f.public:
            continue
        body = f.body_all
        lname = f.name.lower()
        is_mint = "mint" in lname or bool(re.search(
            r"jetton.*mint|mint.*jetton|op::mint|Mint\s*\{", body, re.I))
        is_burn = "burn" in lname
        is_upgrade = bool(re.search(r"set_code\s*\(|nativeSetCode\s*\(",
                                    body))
        is_withdraw = any(k in lname for k in
                          ("withdraw", "sweep", "drain", "rescue")) \
            or bool(re.search(
                r"SendRemainingBalance|SendRemainingValue|"
                r"myBalance\s*\(\s*\)|mode\s*[:=]\s*128\b|"
                r"send_raw_message\s*\([^)]*,\s*128\s*\)", body))
        sends = bool(re.search(
            r"send_raw_message|nativeSendMessage|\bsend\s*\(", body))
        if is_mint:
            f.actions.add("mint")
        if is_burn:
            f.actions.add("burn")
        if is_upgrade:
            f.actions.add("upgrade")
        if is_withdraw:
            f.actions.add("withdraw")
            f.actions.add("fund-outflow")
        elif sends:
            f.actions.add("fund-outflow")
        if f.writes:
            f.actions.add("sensitive-write:" + ",".join(sorted(set(
                f.writes))[:4]))
        if f.guarded:
            continue
        ev = f.header
        privileged = is_mint or is_burn or is_withdraw or is_upgrade \
            or bool(f.writes)
        if not privileged:
            continue
        if is_upgrade:
            add(("ton-upgrade", f.name), "deep-ton-unguarded-upgrade",
                f"Deep audit: handler {f.name} replaces contract code "
                "without a sender check", "critical", "high", ev,
                "Structural check: this receive handler reaches "
                "set_code and never verifies ctx.sender/sender_address "
                "is the admin — anyone may replace the logic.",
                "require(ctx.sender == self.owner, \"not owner\");\n"
                "// FunC: throw_unless(401, equal_slices(sender_address, admin_address));",
                f.line, f.end_line)
        elif is_mint or is_withdraw or is_burn:
            what = "mints" if is_mint else (
                "burns" if is_burn else "withdraws funds")
            add(("ton-handler", f.name), "deep-ton-unguarded-handler",
                f"Deep audit: handler {f.name} {what} without a "
                "sender check", "critical" if is_mint else "high",
                "high", ev,
                "Structural check: this receive handler performs a "
                "privileged action and never verifies the sender is "
                "the owner/admin.",
                "require(ctx.sender == self.owner, \"not owner\");\n"
                "// FunC: throw_unless(401, equal_slices(sender_address, admin_address));",
                f.line, f.end_line)
        else:
            for var in sorted(set(f.writes)):
                paired = [g for g in writers.get(var, [])
                          if g.guarded and g is not f]
                if paired:
                    add(("ton-paired", f.name, var),
                        "deep-ton-paired-unguarded",
                        f"Deep audit: handler {f.name} writes '{var}' "
                        f"unguarded while {paired[0].name} checks the "
                        "sender", "high", "high", ev,
                        "Cross-handler check: one handler changing "
                        f"'{var}' verifies the sender, this one does "
                        "not.",
                        "require(ctx.sender == self.owner, \"not owner\");",
                        f.line, f.end_line)
                else:
                    add(("ton-sens", f.name, var),
                        "deep-ton-unguarded-sensitive-write",
                        f"Deep audit: handler {f.name} writes "
                        f"sensitive state '{var}' without a sender "
                        "check", "high", "medium", ev,
                        "Structural check: this receive handler writes "
                        f"'{var}' and never verifies the sender.",
                        "require(ctx.sender == self.owner, \"not owner\");",
                        f.line, f.end_line)
                break
    # ---- phase 11: deep TON classes (sender/bounce/seqno/jetton) ----
    _src_line = lambda pos: lines.no(pos)  # noqa: E731
    # fake sender guard: real sender compared to a message field, or
    # a message field named sender compared to stored admin. The
    # attacker chooses message fields, so this binds nobody.
    _fake = re.search(
        r"(?:ctx\.sender|sender\s*\(\s*\))\s*==\s*"
        r"(?!self\.)[A-Za-z_]\w*\.(?:admin|owner|authority)\b|"
        r"\b(?!ctx\b)[A-Za-z_]\w*\.sender\s*==\s*self\.\w+|"
        r"equal_slices\s*\(\s*(?!sender)[A-Za-z_]\w*"
        r"(?:_address)?\s*,\s*(?:admin|owner)\w*\s*\)",
        stripped)
    if _fake and re.search(r"send|set_code|set_data|mint|withdraw|"
                           r"self\.\w+\s*(?:\+=|-=|=)",
                           stripped[_fake.start():_fake.start() + 800],
                           re.I):
        add(("ton-fake-sender",), "deep-ton-fake-sender-guard",
            "Deep audit: sender check compares against a "
            "message-supplied field (fake guard)", "critical", "high",
            " ".join(stripped[_fake.start():_fake.start() + 120].split()),
            "The compared identity comes from the message itself, "
            "which the attacker chooses — this is not a sender "
            "check at all.",
            "require(ctx.sender == self.owner, \"not owner\");\n"
            "// FunC: throw_unless(401, equal_slices(sender_address, admin_address));",
            _src_line(_fake.start()), _src_line(_fake.start()))
    # bounced messages credited as fresh jetton deposits
    _notif = re.search(r"transfer_notification|TransferNotification|"
                       r"excesses|Excesses", stripped)
    if _notif and not re.search(
            r"bounced|flags\s*&\s*1|msg_flags|is_bounced", stripped) \
            and re.search(r"self\.\w+\s*(?:\+=|=)|balance|credit|deposit",
                          stripped[_notif.start():_notif.start() + 900],
                          re.I):
        add(("ton-bounce-credit",),
            "deep-ton-bounced-credit-unchecked",
            "Deep audit: jetton notification credited without a "
            "bounced-flag check", "high", "medium",
            " ".join(stripped[_notif.start():_notif.start() + 120].split()),
            "Bounced messages re-enter the handler; crediting a "
            "transfer_notification without checking the bounced "
            "flag lets a failed transfer mint balance.",
            "if (flags & 1) { return (); }  ;; FunC: ignore bounced\n"
            "// Tact: handle bounced(msg) separately, never credit it",
            _src_line(_notif.start()), _src_line(_notif.start()))
    # external messages: signature + seqno/replay
    _ext = re.search(r"recv_external|receive\s*\(\s*msg:\s*Slice|"
                     r"external\s*\(", stripped)
    if _ext:
        _ext_body = stripped[_ext.start():_ext.start() + 2500]
        _sig = bool(re.search(r"check_signature|check_data_signature|"
                              r"verify.*sign|signature.*valid",
                              _ext_body, re.I))
        _seqno = bool(re.search(r"seqno|valid_until|expiry|nonce",
                                _ext_body, re.I))
        if not _sig and re.search(r"accept_message|send|set_data|"
                                  r"self\.\w+\s*(?:\+=|-=|=)",
                                  _ext_body):
            add(("ton-ext-unsigned",), "deep-ton-external-unsigned",
                "Deep audit: recv_external acts without signature "
                "verification", "critical", "high",
                " ".join(stripped[_ext.start():_ext.start() + 120].split()),
                "External messages have no sender; without "
                "check_signature anyone can forge the command.",
                "throw_unless(401, check_signature(hash, signature, public_key));\n"
                "accept_message();",
                _src_line(_ext.start()), _src_line(_ext.start()))
        elif _sig and not _seqno:
            add(("ton-ext-replay",), "deep-ton-external-no-seqno",
                "Deep audit: signed external message has no "
                "seqno/expiry (replayable)", "high", "high",
                " ".join(stripped[_ext.start():_ext.start() + 120].split()),
                "A valid signed external message can be replayed "
                "forever without a stored seqno or valid_until "
                "check.",
                "throw_unless(402, msg_seqno == stored_seqno);\n"
                ";; store seqno + 1 and check valid_until > now()",
                _src_line(_ext.start()), _src_line(_ext.start()))
    # jetton admin change / mint cap / forward amount
    for f in fns:
        if not f.public:
            continue
        _ln = f.name.lower()
        if ("changeadmin" in _ln.replace("_", "")
                or "change_admin" in _ln) and not f.guarded:
            add(("ton-jetton-admin-change", f.name),
                "deep-ton-jetton-admin-change-unguarded",
                f"Deep audit: handler {f.name} changes jetton admin "
                "without a sender check", "critical", "high",
                f.header,
                "Anyone can replace the jetton admin, then mint "
                "without limit.",
                "require(ctx.sender == self.admin, \"not admin\");",
                f.line, f.end_line)
        if "mint" in _ln and f.guarded and not re.search(
                r"max_supply|supply_cap|total_supply\s*[<+]|cap\s*[:=]",
                stripped, re.I):
            add(("ton-jetton-mint-nocap", f.name),
                "deep-ton-jetton-mint-no-cap",
                f"Deep audit: guarded mint {f.name} has no supply "
                "cap check", "medium", "medium", f.header,
                "Admin mint is sender-checked but unbounded; a "
                "compromised admin key inflates supply without limit.",
                "require(self.total_supply + amount <= self.max_supply, \"cap\");",
                f.line, f.end_line)
    _fwd = re.search(r"forward_ton_amount|forwardAmount", stripped)
    if _fwd and not re.search(
            r"msg_value\s*[<>]=?|ctx\.value\s*[<>]=?|value\s*>=\s*"
            r"forward|require\s*\([^)]*value", stripped):
        add(("ton-forward-unchecked",),
            "deep-ton-forward-amount-unchecked",
            "Deep audit: jetton forward amount sent without "
            "checking attached value covers it", "medium", "medium",
            " ".join(stripped[_fwd.start():_fwd.start() + 120].split()),
            "Forwarding more TON than the message carried (plus "
            "fees/storage) drains the wallet contract balance on "
            "every transfer.",
            "require(ctx.value >= forward_ton_amount + fees, \"value\");",
            _src_line(_fwd.start()), _src_line(_fwd.start()))
    # sender/amount unbound: value handler credits/swaps/pays on a
    # parsed amount/op without binding the sender to the expected
    # jetton wallet/pool or the amount to value actually received
    # (TON sender/amount miss class).
    for f in fns:
        if not f.public or f.guarded:
            continue
        _b = f.body_all
        if not re.search(r"send_raw_message|nativeSendMessage|"
                         r"\bsend\s*\(", _b):
            continue
        if not re.search(r"swap|transfer|claim|withdraw|pool|"
                         r"liquidity|jetton|exchange", f.name + _b,
                         re.I):
            continue
        if not re.search(r"amount|jetton_amount|amount_in|"
                         r"msg_value|ctx\.value", _b, re.I):
            continue
        if re.search(r"(?:msg_value|ctx\.value|amount\w*)\s*"
                     r"(?:>=|<=|>|<)\s*\w|throw_unless\s*\([^;]*"
                     r"amount|require\s*\([^)]*amount|"
                     r"equal_slices\s*\([^)]*sender|"
                     r"throw_unless\s*\([^;]*(?:balance|reserve)|"
                     r"require\s*\([^)]*(?:balance|reserve)", _b,
                     re.I):
            continue
        add(("ton-sender-amount", f.name),
            "deep-ton-sender-amount-unbound",
            f"Deep audit: handler {f.name} sends value on a "
            "parsed amount/op with no sender or amount binding",
            "high", "medium", f.header,
            "Structural check: this handler moves TON/jettons "
            "based on amount/op fields parsed from the incoming "
            "message, but never binds the sender to the expected "
            "jetton wallet/pool address nor the credited amount "
            "to value actually received — a forged transfer "
            "notification from any sender can claim/swap against "
            "the pool (TON sender/amount input-validation class).",
            ";; verify sender == expected jetton wallet (derived "
            "from master + owner) and amount <= value received "
            "before crediting/swapping:\n"
            "throw_unless(401, equal_slices(sender_address, "
            "jetton_wallet));")
        break
    # async class (bench phase 11): state updated after an outbound
    # send in the same handler — TON messages are asynchronous, a
    # bounced/queued reply can re-enter before the update is the
    # state other handlers observe. Flag only value handlers.
    for f in fns:
        if not f.public:
            continue
        _send = re.search(r"send_raw_message|nativeSendMessage|"
                          r"\bsend\s*\(", f.body_all)
        if not _send:
            continue
        _after = f.body_all[_send.end():]
        if re.search(r"self\.\w+\s*(?:\+=|-=|=(?![=>]))", _after) \
                and not re.search(r"bounced|flags\s*&\s*1",
                                  stripped):
            add(("ton-async-after-send", f.name),
                "deep-ton-async-state-after-send",
                f"Deep audit: handler {f.name} updates state after "
                "sending a message (async re-entry surface)",
                "medium", "medium", f.header,
                "TON execution is asynchronous: update accounting "
                "before sending, or a bounced/queued message can "
                "re-enter against stale state.",
                "// update self.* accounting first, then send();\n"
                "// handle bounced(msg) to roll back on failure",
                f.line, f.end_line)
            break
    # signature domain separation: signed external without binding
    # to this contract / subwallet id replays across deployments.
    if _ext and re.search(r"check_signature|check_data_signature",
                          stripped[_ext.start():_ext.start() + 2500]) \
            and not re.search(r"my_address|contract_address|subwallet|"
                              r"domain|wallet_id",
                              stripped[_ext.start():_ext.start() + 2500],
                              re.I):
        add(("ton-sig-domain",), "deep-ton-signature-no-domain",
            "Deep audit: signed external message not bound to this "
            "contract (cross-deployment replay)", "medium", "medium",
            " ".join(stripped[_ext.start():_ext.start() + 120].split()),
            "Without the contract address/subwallet id inside the "
            "signed hash, the same signature replays on another "
            "deployment or workchain.",
            ";; include my_address() + subwallet_id in the signed hash",
            _src_line(_ext.start()), _src_line(_ext.start()))
    units = len(re.findall(r"\bcontract\s+\w+", stripped)) or 1
    meta = _g_meta("ton-tact" if is_tact else "ton-func", "contract(s)",
                   units, fns, findings,
                   _partial_meta_extra(_total, _skipped))
    return findings, meta


def deep_audit_near(src, deadline=None):
    return _run_deep(_deep_audit_near_impl, src, deadline, "near")


def _deep_audit_near_impl(src):
    """Phase 12: deep near-sdk detectors. Binding-aware: a
    predecessor check against a caller-supplied parameter binds
    nobody; ft_on_transfer/callback trust is checked against
    stored identities, not parameter names."""
    stripped = strip_comments_strings(src or "")
    stripped, _macro_defs, _macro_unexp = _expand_rust_macros(stripped)
    lines = _Lines(stripped)
    fns = _rust_functions(stripped, lines)
    fns, _total, _skipped = _cap_fns(fns)
    _local_names = {f.name for f in fns}
    _g_link(fns, _RUST_GUARD,
            guard_fn=lambda f: _rust_guarded(f, _local_names))
    for f in fns:
        if re.search(r"#\[private\]|#\[init\]", f.attrs or ""):
            f.guarded = True
        f.writes = _sens_writes(f.body_all)
        if re.search(r"Promise::new|\.transfer\s*\(|function_call",
                     f.body_all):
            f.actions.add("fund-outflow")
        if f.writes:
            f.actions.add("sensitive-write:" + ",".join(
                sorted(set(f.writes))[:4]))
    findings, seen = [], set()
    if _skipped:
        findings.append(_partial_finding(
            f"{_skipped} of {_total} functions skipped "
            f"(cap {MAX_FUNCTIONS_ANALYZED})"))

    def add(key, *args, **kw):
        if key not in seen:
            seen.add(key)
            findings.append(_finding(*args, **kw))

    for f in fns:
        if not f.public:
            continue
        body = f.body_all
        params = set(_rust_param_names(f.params))
        attrs = f.attrs or ""
        # 1. fake predecessor guard: predecessor compared only to a
        # caller-supplied parameter — attacker passes their own id.
        fake = None
        for m in re.finditer(
                r"predecessor_account_id\(\)\s*==\s*(?:&)?(\w+)|"
                r"assert_eq!\s*\(\s*(?:env::)?predecessor_account_id"
                r"\(\)\s*,\s*(?:&)?(\w+)|"
                r"assert_eq!\s*\(\s*(?:&)?(\w+)\s*,\s*(?:env::)?"
                r"predecessor_account_id\(\)", body):
            var = next(g for g in m.groups() if g)
            if var in params:
                fake = var
        stored_cmp = bool(re.search(
            r"predecessor_account_id\(\)\s*==\s*self\.|"
            r"assert_eq!\s*\([^;]*predecessor[^;]*self\.|"
            r"assert_eq!\s*\(\s*self\.\w+\s*,\s*(?:env::)?"
            r"predecessor|assert_owner|only_owner|assert_self",
            body))
        # self-service is legitimate: predecessor == account_id
        # where state is keyed by that same param (own balance)
        self_service = bool(fake) and fake not in (
            "admin", "owner", "authority") and bool(re.search(
            r"(?:get|insert|remove|contains_key)\s*\(\s*&?"
            + re.escape(fake or "") + r"\b", body))
        if fake and not stored_cmp and not self_service:
            add(("near-fake-guard", f.name),
                "deep-near-fake-predecessor-guard",
                f"Deep audit: {f.name}() checks predecessor against "
                f"caller-supplied parameter '{fake}' — anyone passes "
                "their own account id",
                "critical", "high", f.header,
                "Structural check: predecessor_account_id is "
                "authenticated, but comparing it to a parameter "
                "authenticates nobody; the caller simply passes "
                "their own id. NEAR's fake-guard.",
                "assert_eq!(env::predecessor_account_id(), "
                "self.owner, \"only owner\");",
                f.line, f.end_line)
        # 2. promise callback not #[private]
        is_callback = bool(re.search(
            r"callback", f.name, re.I) or re.match(r"on_\w+", f.name)
            or "callback_result" in f.params
            or "#[callback" in attrs)
        if is_callback and "#[private]" not in attrs and \
                not re.search(r"assert_self|predecessor_account_id"
                              r"\(\)\s*==\s*env::current_account_id",
                              body):
            add(("near-callback-private", f.name),
                "deep-near-callback-not-private",
                f"Deep audit: callback {f.name}() is not #[private] "
                "— anyone can call it directly with forged args",
                "critical", "high", f.header,
                "Structural check: NEAR callbacks are ordinary "
                "public methods unless #[private] restricts the "
                "predecessor to the contract itself; direct calls "
                "skip the cross-contract call being awaited.",
                "#[private]\npub fn on_done(&mut self, "
                "#[callback_result] result: Result<U128, "
                "PromiseError>) { /* ... */ }",
                f.line, f.end_line)
        # 3. ft_on_transfer credits without token-contract check
        if f.name == "ft_on_transfer":
            credits = bool(re.search(
                r"insert|\+=|balance|deposit|credit", body, re.I))
            token_checked = bool(re.search(
                r"predecessor_account_id\(\)\s*==\s*self\.|"
                r"assert_eq!\s*\([^;]*predecessor[^;]*self\.|"
                r"assert_eq!\s*\(\s*self\.\w+\s*,\s*(?:env::)?"
                r"predecessor", body))
            if credits and not token_checked:
                add(("near-ft-on-transfer", f.name),
                    "deep-near-ft-on-transfer-unchecked",
                    "Deep audit: ft_on_transfer credits sender_id "
                    "without verifying predecessor is the token "
                    "contract",
                    "critical", "high", f.header,
                    "Structural check: anyone can call "
                    "ft_on_transfer directly naming any sender_id "
                    "and amount; only the real token contract as "
                    "predecessor proves tokens actually moved.",
                    "assert_eq!(env::predecessor_account_id(), "
                    "self.token_id, \"only token contract\");",
                    f.line, f.end_line)
        # 4. callback ignores promise result before crediting
        if is_callback and re.search(
                r"insert|\+=|balance|refund|unlock|credit", body,
                re.I) and not re.search(
                r"is_err|is_ok|Err\s*\(|Ok\s*\(|match\s+\w*result|"
                r"promise_result|is_promise_success", body):
            add(("near-callback-result", f.name),
                "deep-near-callback-result-ignored",
                f"Deep audit: callback {f.name}() credits/unlocks "
                "without inspecting the promise result",
                "high", "medium", f.header,
                "Structural check: NEAR promises fail "
                "independently; crediting in the callback without "
                "branching on success/failure creates funds from "
                "failed transfers.",
                "match result { Ok(amount) => { /* credit */ } "
                "Err(_) => { /* refund / revert state */ } }",
                f.line, f.end_line)
        # 5. migrate/upgrade unguarded
        if re.match(r"migrate|upgrade", f.name) and not f.guarded:
            add(("near-migrate", f.name),
                "deep-near-migrate-unguarded",
                f"Deep audit: {f.name}() is public with no "
                "#[private]/assert_self/owner guard",
                "critical", "high", f.header,
                "Structural check: state migration runs with full "
                "authority over stored state; an unguarded migrate "
                "lets anyone reshape ownership/balances after an "
                "upgrade.",
                "#[private]\npub fn migrate() -> Self { /* read "
                "old state, return new state */ }",
                f.line, f.end_line)
        # 6. 1-yocto deposit requirement unchecked on token moves
        if re.search(r"ft_transfer(_call)?\s*\(|nft_transfer|"
                     r"storage_unregister", body) and \
                f.name not in ("ft_on_transfer",) and \
                not re.search(r"attached_deposit\(\)\s*==\s*1|"
                              r"assert_one_yocto|one_yocto", body):
            # only when this contract itself initiates the move
            if re.search(r"Promise::new|ext_contract|::ext\s*\(|"
                         r"fungible_token|non_fungible_token", body):
                add(("near-yocto", f.name),
                    "deep-near-yocto-deposit-unchecked",
                    f"Deep audit: {f.name}() initiates a token "
                    "transfer without the 1-yocto attached-deposit "
                    "check",
                    "medium", "medium", f.header,
                    "Structural check: NEP-141/171 require exactly "
                    "1 yoctoNEAR attached to prove the caller "
                    "controls a full-access key; skipping the check "
                    "lets function-call keys move tokens.",
                    "assert_one_yocto();  // near_sdk helper, or "
                    "assert_eq!(env::attached_deposit(), 1);",
                    f.line, f.end_line)
        # 7. state debit after promise, no callback: async assume
        pm = re.search(r"Promise::new\((?:[^()]|\([^()]*\))*\)\s*\.\s*"
                       r"(transfer|function_call)\s*\(", body)
        if pm and ".then(" not in body and \
                "callback" not in body:
            after = body[pm.end():]
            if re.search(r"self\.\w+\s*[-+]?=|insert|remove",
                         after):
                add(("near-async-state", f.name),
                    "deep-near-async-state-after-promise",
                    f"Deep audit: {f.name}() mutates state after "
                    "creating a transfer promise with no callback",
                    "high", "medium", f.header,
                    "Structural check: NEAR promises settle in a "
                    "later receipt and can fail; mutating accounting "
                    "as if the transfer succeeded (with no callback "
                    "to reconcile) diverges state from funds.",
                    "Debit before the promise and chain a "
                    "#[private] callback that refunds on Err.",
                    f.line, f.end_line)
        # 8. storage unregister/withdraw without refund transfer
        if re.match(r"storage_(unregister|withdraw)", f.name) and \
                not re.search(r"\.transfer\s*\(|Promise::new", body):
            add(("near-storage-refund", f.name),
                "deep-near-storage-refund-missing",
                f"Deep audit: {f.name}() releases storage without "
                "refunding the storage deposit",
                "medium", "medium", f.header,
                "Structural check: NEP-145 deposits are the "
                "user's NEAR held against state bytes; unregister "
                "without a refund transfer keeps their deposit.",
                "Promise::new(env::predecessor_account_id())"
                ".transfer(refund_amount)",
                f.line, f.end_line)
    units = len(re.findall(r"#\[near_bindgen\]|#\[near\(",
                           stripped)) or 1
    meta = _g_meta("near-sdk", "contract(s)", units, fns, findings,
                   _partial_meta_extra(_total, _skipped))
    return findings, meta


def deep_audit_soroban(src, deadline=None):
    return _run_deep(_deep_audit_soroban_impl, src, deadline, "soroban")


def _deep_audit_soroban_impl(src):
    """Phase 13: deep soroban-sdk detectors. Binding-aware:
    require_auth on a caller-supplied Address authenticates the
    caller's own choice, not the stored admin."""
    stripped = strip_comments_strings(src or "")
    stripped, _macro_defs, _macro_unexp = _expand_rust_macros(stripped)
    lines = _Lines(stripped)
    fns = _rust_functions(stripped, lines)
    fns, _total, _skipped = _cap_fns(fns)
    _g_link(fns, _RUST_GUARD)
    findings, seen = [], set()
    if _skipped:
        findings.append(_partial_finding(
            f"{_skipped} of {_total} functions skipped "
            f"(cap {MAX_FUNCTIONS_ANALYZED})"))

    def add(key, *args, **kw):
        if key not in seen:
            seen.add(key)
            findings.append(_finding(*args, **kw))

    for f in fns:
        if not f.public:
            continue
        body = f.body_all
        params = set(_rust_param_names(f.params))
        addr_params = set(re.findall(r"(\w+)\s*:\s*Address", f.params))
        # 1. fake require_auth on parameter
        for p in sorted(addr_params):
            if re.search(rf"\b{p}\.require_auth(?:_for_args)?\s*\(",
                         body) and not re.search(
                    rf"==\s*{p}\b|\b{p}\s*==|assert_eq!\s*\([^;]*\b{p}\b",
                    body):
                # self-service: param is the account being acted
                # on and value flows only to/from that param
                self_service = p in ("from", "user", "caller", "spender",
                                     "account", "owner_of") and \
                    not re.search(r"admin|upgrade|mint|clawback|"
                                  r"pause|set_\w+", f.name, re.I)
                # Bounded own-claim (phase-B): recipient.require_auth
                # + amount asserted <= stored balance keyed by that
                # same recipient + transfer TO that recipient is
                # genuine self-service, not a fake admin guard. The
                # unbounded variant still fires (and amount-unbound).
                if not self_service and p in ("recipient", "to",
                                              "claimer", "beneficiary"):
                    _bounded = bool(re.search(
                        rf"get\s*\(\s*&{p}\b", body)) and bool(
                        re.search(r"assert!?\s*\([^;]*amount\s*<=",
                                  body)) and bool(re.search(
                        rf"\.transfer\s*\([^;]*&{p}\s*,", body))
                    self_service = _bounded and not re.search(
                        r"admin|upgrade|mint|clawback|pause|set_\w+",
                        f.name, re.I)
                if not self_service:
                    add(("soroban-fake-auth", f.name),
                        "deep-soroban-fake-require-auth",
                        f"Deep audit: {f.name}() calls require_auth "
                        f"on caller-supplied parameter '{p}' — "
                        "anyone passes their own address",
                        "critical", "high", f.header,
                        "Structural check: Soroban require_auth "
                        "authenticates the address it is called on; "
                        "on a parameter that is the caller's own "
                        "choice, binding nobody. Soroban's "
                        "fake-guard.",
                        "let admin: Address = env.storage()"
                        ".instance().get(&DataKey::Admin)"
                        ".expect(\"not initialized\");\n"
                        "admin.require_auth();",
                        f.line, f.end_line)
                break
        # 2. token transfer from param without its require_auth
        tm = re.search(r"\.transfer\s*\(\s*&(\w+)\s*,", body)
        if tm and tm.group(1) in params and \
                f"{tm.group(1)}.require_auth" not in body and \
                "require_auth" not in body:
            add(("soroban-transfer-from", f.name),
                "deep-soroban-transfer-from-unauthenticated",
                f"Deep audit: {f.name}() transfers from "
                f"parameter '{tm.group(1)}' with no require_auth",
                "critical", "high", f.header,
                "Structural check: moving tokens out of a "
                "caller-named account without that account's "
                "require_auth lets anyone drain any holder who "
                "approved/uses this contract path.",
                f"{tm.group(1)}.require_auth();  // before transfer",
                f.line, f.end_line)
        # 2b. debit-auth mismatch: tokens debited from a parameter
        # account, but require_auth binds a DIFFERENT party
        # (recipient/caller) — the debited account never consented.
        _dm = re.search(
            r"\.transfer\s*\(\s*&(\w+)\s*,",
            body)
        if _dm and _dm.group(1) in addr_params and \
                f"{_dm.group(1)}.require_auth" not in body and \
                "require_auth" in body and \
                _dm.group(1) not in ("env",) and not re.search(
                    r"current_contract_address\s*\(\s*\)\s*==\s*"
                    + re.escape(_dm.group(1)) + r"\b|"
                    + re.escape(_dm.group(1)) +
                    r"\s*==\s*env\.current_contract_address",
                    body):
            add(("soroban-debit-auth", f.name),
                "deep-soroban-debit-auth-mismatch",
                f"Deep audit: {f.name}() debits parameter "
                f"'{_dm.group(1)}' but require_auth binds a "
                "different party — debited account never "
                "consented",
                "critical", "medium", f.header,
                "Phase-7 check: value is transferred/burned "
                "FROM a caller-named address parameter, while "
                "the only require_auth in the function binds "
                "someone else (recipient/caller/admin). Auth "
                "on the beneficiary does not consent the "
                "debited account; anyone naming a victim as "
                "the source drains them through this path "
                "(auth-binding mismatch class).",
                f"{_dm.group(1)}.require_auth();  // the "
                "debited account itself must authorize",
                f.line, f.end_line)
        # 3. re-initialize: initialize sets admin, no has-check
        if re.match(r"initialize|init$", f.name) and \
                re.search(r"storage\(\)\.(instance|persistent)\(\)"
                          r"\.set\([^)]*(Admin|Owner)", body) and \
                not re.search(r"\.has\s*\(|already|initialized",
                              body, re.I):
            add(("soroban-reinit", f.name),
                "deep-soroban-reinitialize",
                f"Deep audit: {f.name}() sets admin with no "
                "already-initialized check — callable again",
                "critical", "high", f.header,
                "Structural check: Soroban initialize is an "
                "ordinary public function; without a has() guard "
                "anyone re-initializes and becomes admin.",
                "if env.storage().instance().has(&DataKey::Admin) "
                "{ panic!(\"already initialized\"); }",
                f.line, f.end_line)
        # 4. upgrade/deploy unguarded
        if re.search(r"update_current_contract_wasm|"
                     r"deploy_v2|upload_contract_wasm", body) and \
                "require_auth" not in body:
            add(("soroban-upgrade", f.name),
                "deep-soroban-unguarded-upgrade",
                f"Deep audit: {f.name}() upgrades/deploys wasm "
                "with no require_auth in the function",
                "critical", "high", f.header,
                "Structural check: unguarded wasm upgrade is "
                "full takeover of state and funds.",
                "admin.require_auth();\nenv.deployer()"
                ".update_current_contract_wasm(new_hash);",
                f.line, f.end_line)
        # 5. arbitrary invoke_contract target/fn from params
        im = re.search(r"invoke_contract\s*(?:::<?[^>]*>)?\s*\(\s*&?(\w+)|"
                       r"Client::new\s*\(\s*&?\w+\s*,\s*&?(\w+)",
                       body)
        if im:
            im = type("M", (), {"group": lambda self, i=1, _m=im:
                                _m.group(1) or _m.group(2)})()
        if im and im.group(1) in params and \
                not re.search(r"==|allowlist|whitelist|assert",
                              body):
            add(("soroban-invoke", f.name),
                "deep-soroban-arbitrary-invoke",
                f"Deep audit: {f.name}() invoke_contract to "
                f"caller-supplied address '{im.group(1)}'",
                "high", "medium", f.header,
                "Structural check: the contract lends its "
                "identity/auth context to an arbitrary callee; "
                "sub-invocation auth can be abused against "
                "tokens/admin paths that trust this contract.",
                "// pin callee to stored/allowlisted address; "
                "never invoke a parameter address",
                f.line, f.end_line)
        # 6. persistent storage without TTL extension (archival)
        if re.search(r"storage\(\)\.persistent\(\)\.set\s*\(",
                     body) and "extend_ttl" not in stripped:
            add(("soroban-ttl", f.name),
                "deep-soroban-persistent-no-ttl",
                f"Deep audit: {f.name}() writes persistent "
                "storage, no extend_ttl anywhere in source",
                "medium", "medium", f.header,
                "Structural check: Soroban persistent entries "
                "archive when TTL lapses; balances/admin state "
                "can vanish (restorable at cost, but reads fail "
                "until restored).",
                "env.storage().persistent().extend_ttl(&key, "
                "threshold, extend_to);",
                f.line, f.end_line)
        # 7. negative amount: i128 amount mint/transfer no >0 check
        if re.search(r"\bamount\s*:\s*i128", f.params) and \
                re.search(r"mint|transfer|withdraw|deposit",
                          f.name, re.I) and \
                not re.search(r"amount\s*(?:<=?\s*0|>\s*0)|"
                              r"assert!?\s*\([^)]*amount|"
                              r"checked|positive", body):
            # Stored-admin require_auth: only the admin can pass a
            # negative amount, so this is accounting hygiene
            # (medium), not an attacker-reachable high.
            _stored_admin_auth = bool(re.search(
                r"let\s+(\w+)\s*(?::[^=]+)?=[^;]*storage\(\)"
                r"[^;]*\.get\b[^;]*;\s*\1\.require_auth\s*\(",
                body, re.S))
            add(("soroban-negative", f.name),
                "deep-soroban-negative-amount",
                f"Deep audit: {f.name}() takes i128 amount with "
                "no positivity check",
                "medium" if _stored_admin_auth else "high",
                "medium", f.header,
                "Structural check: Soroban token amounts are "
                "i128; negative mint/transfer reverses flow in "
                "custom accounting that assumes amount >= 0.",
                "if amount <= 0 { panic!(\"amount must be "
                "positive\"); }",
                f.line, f.end_line)
        # 7b. claim/withdraw amount unbound: amount parameter paid
        # out with auth only on the recipient/self and no recorded
        # balance/entitlement bound (host auth-binding class).
        if re.match(r"claim|withdraw|redeem|distribute", f.name) \
                and re.search(r"\bamount\s*:\s*i128", f.params) \
                and re.search(r"\.transfer\s*\(|\.mint\s*\(",
                              body) and not re.search(
                    r"amount\s*(?:<=|<)\s*\w|balance|entitlement|"
                    r"claimable|storage\(\)[^;]*\.get", body, re.I):
            _stored_admin = bool(re.search(
                r"let\s+(\w+)\s*(?::[^=]+)?=[^;]*storage\(\)"
                r"[^;]*\.get\b[^;]*;\s*\1\.require_auth\s*\(",
                body, re.S))
            if not _stored_admin:
                add(("soroban-amount-unbound", f.name),
                    "deep-soroban-amount-unbound",
                    f"Deep audit: {f.name}() pays caller-chosen "
                    "amount with no recorded-balance bound and no "
                    "stored-admin auth",
                    "high", "medium", f.header,
                    "Structural check: the payout amount is a "
                    "parameter, authorization (if any) binds only "
                    "the recipient/caller, and nothing checks the "
                    "amount against a recorded balance/entitlement "
                    "— the caller names their own payout (Soroban "
                    "auth/amount binding class).",
                    "let bal: i128 = env.storage().persistent()"
                    ".get(&DataKey::Balance(user.clone()))"
                    ".unwrap_or(0);\n"
                    "assert!(amount > 0 && amount <= bal);\n"
                    "// decrement recorded balance before transfer")
        # 8. __check_auth without nonce/domain (custom account)
        if f.name == "__check_auth" and \
                not re.search(r"nonce|domain|contract_address|"
                              r"current_contract|expiry|ledger",
                              body, re.I):
            add(("soroban-check-auth", f.name),
                "deep-soroban-check-auth-no-nonce",
                "Deep audit: __check_auth payload not bound to "
                "auth context/expiry visible",
                "high", "medium", f.header,
                "Structural check: host consumes the nonce, but "
                "a signed payload not bound to the auth-context "
                "tree + expiration ledger re-authorizes across "
                "contexts while unexpired.",
                "// bind signed payload to auth contexts + "
                "signature_expiration_ledger; host handles nonce",
                f.line, f.end_line)
    units = len(re.findall(r"#\[contract\]", stripped)) or 1
    meta = _g_meta("soroban-sdk", "contract(s)", units, fns,
                   findings, _partial_meta_extra(_total, _skipped))
    return findings, meta


def deep_audit_tron(src, deadline=None):
    return _run_deep(_deep_audit_tron_impl, src, deadline, "tron")


def _deep_audit_tron_impl(src):
    """Phase 14: deep Tron/TVM detectors. TVM is Solidity-like but
    authority is a secp256k1 account key with Tron account
    permissions; TRC10/TRC20, freeze/vote and ecrecover replay
    across EVM chains are Tron-specific surfaces generic Solidity
    checks miss."""
    stripped = strip_comments_strings(src or "")
    contracts, lines = parse(stripped)
    _check_deadline()
    pairs = _analyse_functions(contracts)
    findings, seen = [], set()

    def add(key, *args, **kw):
        if key not in seen:
            seen.add(key)
            findings.append(_finding(*args, **kw))

    for c, f in pairs:
        if not f.public or f.view:
            continue
        body = f.body_all or f.body
        params = set(_sol_param_names(f.params))
        guarded = f.guarded
        _orig_add = add
        def add(key, *args, _c=c, **kw):  # noqa: F811
            _orig_add((_c.name,) + key, *args, **kw)
        # 1. tx.origin auth (phishing intermediary drains)
        if re.search(r"tx\.origin\s*(==|!=)|require\s*\([^)]*tx\.origin",
                     body) and not re.search(
                r"tx\.origin\s*==\s*msg\.sender|"
                r"msg\.sender\s*==\s*tx\.origin", body):
            add(("tron-tx-origin", f.name),
                "deep-tron-tx-origin-auth",
                f"Deep audit: {f.name}() authorizes via tx.origin",
                "critical", "high", f.header,
                "tx.origin is the signing account, not the caller: "
                "any contract the owner is tricked into calling can "
                "relay into this function and pass the check.",
                "require(msg.sender == owner, \"not owner\");",
                f.line, f.end_line)
        # 2. ecrecover without chain/domain/nonce binding: same
        # secp256k1 key signs on Tron and every EVM chain.
        if "ecrecover" in body and not re.search(
                r"chainid|block\.chainid|DOMAIN|domainSeparator|"
                r"nonce|used\[|deadline|expiry", body, re.I):
            add(("tron-ecrecover", f.name),
                "deep-tron-ecrecover-no-domain",
                f"Deep audit: {f.name}() ecrecover with no chain/"
                "domain/nonce binding visible",
                "high", "medium", f.header,
                "Tron and EVM share secp256k1: an unbound signature "
                "replays across Tron/Ethereum/BSC and across calls "
                "of this contract.",
                "// bind digest to block.chainid + address(this) + "
                "nonce + deadline (EIP-712 style)",
                f.line, f.end_line)
        # 3. unguarded TRC20 issuer controls
        if re.search(r"^(addBlackList|addBlacklist|removeBlackList|removeBlacklist|"
                     r"destroyBlackFunds|setFee\w*|issue|mint\w*|pause\w*|"
                     r"unpause|blacklist|setBlacklist|seize|setMinter|"
                     r"burnFrom)$",
                     f.name) and not guarded:
            add(("tron-issuer", f.name),
                "deep-tron-unguarded-issuer-control",
                f"Deep audit: {f.name}() issuer control with no "
                "owner guard",
                "critical", "high", f.header,
                "TRC20 blacklist/fee/mint/pause controls move or "
                "freeze holder funds; unguarded means anyone calls "
                "them today.",
                "function " + f.name + "(...) external onlyOwner { }",
                f.line, f.end_line)
        # 4. freeze/vote/resource authority unguarded
        if re.search(r"\bfreezebalancev2\s*\(|\bunfreezebalancev2\s*\(|"
                     r"\bcancelallunfreezev2\s*\(|"
                     r"\bwithdrawexpireunfreeze\s*\(|\bvote\s*\(|"
                     r"\bwithdrawreward\s*\(|"
                     r"\.delegateResource\s*\(|\.unDelegateResource\s*\(|"
                     r"\bfreezeBalance\s*\(|\bunfreezeBalance\s*\(",
                     body) and not guarded:
            add(("tron-freeze", f.name),
                "deep-tron-unguarded-freeze-vote",
                f"Deep audit: {f.name}() freeze/vote/resource call "
                "with no owner guard",
                "high", "high", f.header,
                "TVM freeze/vote/delegate calls spend the contract "
                "account's TRX, energy and votes; unguarded anyone "
                "locks or redirects them.",
                "// onlyOwner-guard every freeze/vote/delegate path",
                f.line, f.end_line)
        # 5. TRC10 transferToken to caller-named recipient/token
        tm = re.search(r"(\w+)\.transferToken\s*\(\s*([^,]+),\s*([\w\.]+)",
                       body)
        if tm and (tm.group(1) in params or
                   tm.group(3).strip() in params) and not guarded:
            add(("tron-trc10", f.name),
                "deep-tron-trc10-transfer-unguarded",
                f"Deep audit: {f.name}() transferToken with caller-"
                "supplied recipient/tokenId, no guard",
                "critical", "high", f.header,
                "TRC10 balances held by the contract can be sent to "
                "any caller-chosen address/token without authority.",
                "// onlyOwner + pin tokenId; never transferToken to "
                "a parameter unchecked",
                f.line, f.end_line)
        # 5b. accepts TRC10 (msg.tokenvalue) without tokenid check
        if "msg.tokenvalue" in body and "msg.tokenid" not in body:
            add(("tron-tokenid", f.name),
                "deep-tron-trc10-tokenid-unchecked",
                f"Deep audit: {f.name}() uses msg.tokenvalue with "
                "no msg.tokenid check",
                "high", "high", f.header,
                "Anyone can pay with a worthless TRC10 token and "
                "be credited as if they paid the real one.",
                "require(msg.tokenid == EXPECTED_TOKEN_ID);",
                f.line, f.end_line)
        # 6. blockhash/timestamp randomness for value
        if re.search(r"blockhash\s*\(|block\.timestamp|now\b", body) \
                and re.search(r"random|winner|prize|reward|lottery|"
                              r"keccak256", body, re.I) and re.search(
                r"transfer|send|call\{|withdraw|mint", body):
            add(("tron-random", f.name),
                "deep-tron-block-randomness",
                f"Deep audit: {f.name}() value outcome from block "
                "hash/timestamp",
                "high", "medium", f.header,
                "SRs/producers influence block hash and timestamp; "
                "predictable randomness for prizes is exploitable "
                "on TVM like EVM.",
                "// commit-reveal or a verifiable randomness oracle",
                f.line, f.end_line)
        # 7. selfdestruct/suicide unguarded
        if re.search(r"selfdestruct\s*\(|suicide\s*\(", body) \
                and not guarded:
            add(("tron-destruct", f.name),
                "deep-tron-unguarded-selfdestruct",
                f"Deep audit: {f.name}() selfdestruct with no guard",
                "critical", "high", f.header,
                "Unguarded selfdestruct sends all TRX to a chosen "
                "address and bricks the contract.",
                "// remove selfdestruct, or onlyOwner + timelock",
                f.line, f.end_line)
        # 8. approve race / infinite approve to param spender
        am = re.search(r"\.(?:approve|safeApprove|forceApprove|"
                       r"increaseAllowance)\s*\(\s*(\w+)\s*,\s*(.+?)\)\s*;",
                       body, re.S)
        if am and am.group(1) in params and not guarded and (
                re.search(r"type\(uint\d*\)\.max|2\*\*256|~uint256\(0\)|"
                          r"0xffffffffffffffff", am.group(2), re.I)
                or am.group(2).strip() in params):
            add(("tron-approve", f.name),
                "deep-tron-infinite-approve-param",
                f"Deep audit: {f.name}() infinite approve to "
                "caller-supplied spender",
                "high", "high", f.header,
                "Unlimited TRC20 allowance to a parameter spender "
                "lets that spender drain the contract forever.",
                "// approve exact amount to a pinned spender; "
                "reset to 0 first",
                f.line, f.end_line)
    meta = {"language": "tron", "units_label": "contract(s)",
            "contracts": len(contracts),
            "functions_analyzed": len(pairs),
            "guarded_functions": sum(1 for _c, f in pairs if f.guarded),
            "deep_findings": len(findings),
            "parser": "lightweight structural (not a compiler AST)",
            "_guarded_ranges": [(f.line, f.end_line)
                                for _c, f in pairs if f.guarded],
            "_nonreentrant_ranges": []}
    return findings, meta
