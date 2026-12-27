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


def _match(src, pos, open_ch, close_ch):
    depth = 0
    for i in range(pos, len(src)):
        if src[i] == open_ch:
            depth += 1
        elif src[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return len(src) - 1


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

_SENDER_CHECK = re.compile(
    r"_checkOwner|_checkRole|checkOwner|hasRole\s*\([^)]*msg\.sender|"
    r"msg\.sender\s*(==|!=)|==\s*msg\.sender|!=\s*msg\.sender|"
    r"_msgSender\s*\(\s*\)\s*(==|!=)|owner\s*\(\s*\)\s*==\s*msg\.sender|"
    r"require\s*\([^;]*(msg\.sender|_msgSender)|"
    r"if\s*\([^)]*(msg\.sender|_msgSender)[^)]*\)\s*(revert|throw)")
_GUARD_MOD = re.compile(
    r"^only[A-Z_]|^only$|auth|guard|restricted|governance|multisig", re.I)
_REENTRANCY_MOD = re.compile(r"nonReentrant|reentrancy|lock", re.I)

# Sensitive state categories: (regex on variable name, severity, label)
_SENSITIVE = [
    (re.compile(r"^(owner|admin|_owner|_admin|governor|guardian|operator|"
                r"controller|authority|manager)$", re.I),
     "critical", "ownership/admin"),
    (re.compile(r"implementation|beacon|proxyAdmin", re.I),
     "critical", "proxy implementation/admin"),
    (re.compile(r"fee|tax|rate|bps|percent|commission", re.I),
     "high", "fee/tax"),
    (re.compile(r"paus|frozen|halted|stopped", re.I),
     "high", "pause/freeze"),
    (re.compile(r"blacklist|blocklist|banned|denylist|allowlist|whitelist",
                re.I), "high", "blacklist/allowlist"),
    (re.compile(r"totalSupply|supply|minted|cap$", re.I),
     "high", "supply"),
    (re.compile(r"oracle|priceFeed|feed|router|pair|pool", re.I),
     "high", "oracle/DEX address"),
    (re.compile(r"treasury|recipient|vault|beneficiary|payout|collector",
                re.I), "high", "fund recipient"),
    (re.compile(r"maxTx|maxWallet|limit|threshold", re.I),
     "medium", "trading limit"),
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
                 "internal_calls", "reachable", "body_all")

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

    @property
    def public(self):
        return self.visibility in ("public", "external")

    @property
    def view(self):
        return self.mutability in ("view", "pure")


class Contract:
    __slots__ = ("name", "kind", "bases", "state_vars", "functions",
                 "modifiers")

    def __init__(self, name, kind, bases):
        self.name, self.kind, self.bases = name, kind, bases
        self.state_vars = {}    # name -> declaration text
        self.functions = []
        self.modifiers = {}     # name -> body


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

def _analyse_functions(contracts):
    all_funcs = []
    for c in contracts:
        # modifier guard map: own modifiers + inherited-by-name convention
        guard_mods = set()
        for mname, mbody in c.modifiers.items():
            # A modifier DEFINED in this source must prove its guard in
            # its body: an empty onlyOwner(){_;} is no guard at all
            # (corpus false negative, 28 Dec 2026). Name convention is
            # trusted only for modifiers inherited from outside source.
            if _SENDER_CHECK.search(mbody):
                guard_mods.add(mname)
        func_names = {f.name for f in c.functions}
        for f in c.functions:
            all_funcs.append((c, f))
            f.guarded = (
                any(m in guard_mods or (m not in c.modifiers
                                        and _GUARD_MOD.search(m))
                    for m in f.modifiers)
                or bool(_SENDER_CHECK.search(f.body)))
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
                for wm in re.finditer(
                        r"(?<![\w.])([A-Za-z_]\w*)\s*"
                        r"(\[[^\]]*\]\s*)?(\+\+|--|\+=|-=|\*=|/=|%=|"
                        r"=(?![=>]))", f.body):
                    var = wm.group(1)
                    if var in c.state_vars:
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
            called |= set(re.findall(r"\.\s*([A-Za-z_]\w*)\s*\(",
                                     f.body))
            f.internal_calls = [nm for nm in called
                                if (nm in func_names
                                    or nm in _ALL_BY_NAME)
                                and nm != f.name]
    # Multi-level internal call graph: resolve edges, propagate guards
    # (a guard inside a helper, or on a callee, closes the caller path),
    # and build a bounded transitive body for action detection.
    for c, f in all_funcs:
        f.reachable = _helpers(c, f)
    changed = True
    while changed:
        changed = False
        for _c, f in all_funcs:
            for g in f.reachable:
                if g.guarded and not f.guarded:
                    f.guarded = True; changed = True
                if g.non_reentrant and not f.non_reentrant:
                    f.non_reentrant = True; changed = True
    max_depth = 2 if len(all_funcs) > 1500 else 6
    for _c, f in all_funcs:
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
        f.body_all = "\n".join(parts)[:160000]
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


def deep_audit(src):
    """Returns (findings, meta). Findings use the scanner finding shape
    plus a private _end (function end line) used for dedupe."""
    stripped = strip_comments_strings(src or "")
    contracts, lines = parse(stripped)
    _ALL_BY_NAME.clear()
    for _c in contracts:
        for _f in _c.functions:
            _ALL_BY_NAME.setdefault(_f.name, []).append(_f)
    pairs = _analyse_functions(contracts)
    findings = []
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
        for var, _pos, cat in f.writes:
            if cat:
                writers.setdefault((c.name, var), []).append(f)

    for c, f in pairs:
        if c.kind == "interface":
            continue
        if not f.public and f.name != "_authorizeUpgrade":
            continue
        body_all = _body_plus_helpers(c, f)
        ev = f.header
        is_init = bool(re.match(r"initialize|reinitialize|__\w+_init",
                                f.name))
        is_mint = bool(re.match(r"mint", f.name)) or "_mint(" in body_all
        is_burn = bool(re.match(r"burn", f.name)) or "_burn(" in body_all
        is_withdraw = bool(re.match(
            r"withdraw|sweep|rescue|recover|drain|claimFees", f.name))
        is_upgrade = bool(re.match(
            r"upgrade|setImplementation|_authorizeUpgrade", f.name))

        # -- initialize() re-callable
        if is_init:
            has_init_guard = any(m in ("initializer", "reinitializer")
                                 for m in f.modifiers) or any(
                m in ("initializer", "reinitializer")
                for g in _helpers(c, f) for m in g.modifiers) or bool(re.search(
                r"require\s*\(\s*!?\s*_?initialized|_initialized\s*==|"
                r"initialized\s*\)\s*revert|AlreadyInitialized|"
                r"ALREADY_INIT|require\s*\(\s*\w+\s*==\s*address\(0\)",
                body_all))
            if not has_init_guard and (f.writes or "_mint(" in body_all
                                       or _SENDER_CHECK.search(f.body)
                                       or True):
                add(("init", c.name, f.name),
                    "deep-unprotected-initialize",
                    f"Deep audit: {f.name}() can be called again "
                    "(no initializer guard)", "critical", "high", ev,
                    "Structural check: this public initializer has no "
                    "initializer/reinitializer modifier and no initialized-"
                    "flag check, so anyone can re-run it and seize "
                    "ownership/state of the proxy.",
                    "function initialize(address owner_) external "
                    "initializer {\n"
                    "    require(owner_ != address(0), \"zero owner\");\n"
                    "    __Ownable_init(owner_); }\n"
                    "// + constructor() { _disableInitializers(); }",
                    f.line, f.end_line)
            continue

        # -- upgrade authority
        if is_upgrade:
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
        backed_mint = bool(re.search(
            r"_mint\s*\([^)]*msg\.value", body_all)) or (
            f.payable and f.name in ("deposit", "depositTo", "receive",
                                     "fallback"))
        if is_mint and backed_mint:
            is_mint = False  # 1:1 ETH-backed wrap, public by design
        if is_mint:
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
                        "any mint path", "medium", "medium", ev,
                        "Structural check: every mint path was read; none "
                        "checks a maximum supply, so the mint authority "
                        "can inflate without limit.",
                        "// Immutable MAX_SUPPLY checked inside mint().",
                        f.line, f.end_line)
        if is_burn and not f.guarded and re.search(
                r"_burn\s*\(\s*(?!msg\.sender)", body_all):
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
        if is_withdraw and not f.guarded:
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
        if not f.guarded and f.name not in ("constructor",):
            done_vars = set()
            for var, _pos, cat in f.writes:
                if not cat or var in done_vars:
                    continue
                # standard ERC20 bookkeeping is not an admin surface
                if f.name in ("transfer", "transferFrom", "approve",
                              "increaseAllowance", "decreaseAllowance"):
                    continue
                if is_mint and cat[1] == "supply":
                    continue
                done_vars.add(var)
                sev, label = cat
                paired = [g for g in writers.get((c.name, var), [])
                          if g.guarded and g is not f]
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

        # -- CEI / reentrancy: external call before later state write
        if f.calls and f.writes and not f.non_reentrant:
            first_call = f.calls[0]
            later = [w for w in f.writes if w[1] > first_call[1]]
            if later:
                sev = "high" if first_call[0] in ("call", "send",
                                                   "transfer") else "medium"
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

        # -- oracle staleness in the function that reads it
        if re.search(r"latestRoundData\s*\(", f.body) and not re.search(
                r"(updatedAt|answeredInRound)\s*(<=|>=|<|>|==|!=)|"
                r"(<=|>=|<|>)\s*[^;]*updatedAt|"
                r"block\.timestamp\s*-\s*updatedAt", f.body):
            add(("oracle", c.name, f.name),
                "deep-oracle-staleness",
                f"Deep audit: {f.name}() reads Chainlink price without "
                "staleness check", "high", "high", ev,
                "Per-function check: latestRoundData() is consumed here "
                "with no updatedAt/heartbeat validation in the same "
                "function.",
                "(uint80 roundId, int256 price,, uint256 updatedAt, "
                "uint80 answeredInRound) = feed.latestRoundData();\n"
                "require(price > 0 && updatedAt != 0 && "
                "answeredInRound >= roundId && updatedAt <= "
                "block.timestamp && block.timestamp - updatedAt <= "
                "heartbeat, \"stale\");",
                f.line, f.end_line)

        # -- signature replay: ecrecover/permit without nonce/deadline
        if re.search(r"ecrecover\s*\(|ECDSA\.recover|tryRecover", f.body):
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
            r"msg\.value|ecrecover|ECDSA|merkle|Merkle|proof|claimable|"
            r"allowlist|whitelist|_spendAllowance|transferFrom|"
            r"safeTransferFrom", body_all))
        if (not f.guarded and not is_mint and credits and supply_write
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
        for var, _pos, cat in f.writes:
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

        # -- delegatecall reachable unguarded
        if any(k == "delegatecall" for k, _p, _t in f.calls) \
                and not f.guarded:
            add(("delegatecall", c.name, f.name),
                "deep-unguarded-delegatecall",
                f"Deep audit: {f.name}() reaches delegatecall without "
                "access control", "critical", "medium", ev,
                "Structural check: a public unguarded function executes "
                "delegatecall, i.e. foreign code in this contract's "
                "storage.",
                "// Fixed trusted implementation only, guarded upgrade "
                "path (proxy pattern).",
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
        sens = sorted({cat[1] for _v, _p, cat in f.writes if cat})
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


def _g_link(fns, guard_rx):
    """Resolve internal calls, propagate guards transitively, build a
    bounded transitive body per function."""
    by_name = {}
    for f in fns:
        by_name.setdefault(f.name, []).append(f)
    for f in fns:
        called = set(re.findall(r"(?<![\w.])([A-Za-z_]\w*)\s*\(", f.body))
        called |= set(re.findall(r"\.\s*([A-Za-z_]\w*)\s*\(", f.body))
        called |= set(re.findall(r"::\s*([A-Za-z_]\w*)\s*\(", f.body))
        f.reachable = [g for nm in called if nm != f.name
                       for g in by_name.get(nm, [])]
        if guard_rx.search(f.body):
            f.guarded = True
    changed = True
    while changed:
        changed = False
        for f in fns:
            if not f.guarded and any(g.guarded for g in f.reachable):
                f.guarded = True
                changed = True
    max_depth = 2 if len(fns) > 1500 else 6
    for f in fns:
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
        f.body_all = "\n".join(parts)[:160000]
    return fns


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
    return out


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


def _rust_accounts_structs(src):
    """Anchor #[derive(Accounts)] structs: name -> guard/init facts."""
    structs = {}
    for m in re.finditer(r"struct\s+([A-Za-z_]\w*)\s*(?:<[^>{]*>)?\s*\{",
                         src):
        name = m.group(1)
        start = m.end() - 1
        end = _match(src, start, "{", "}")
        body = src[start + 1:end]
        before = src[max(0, m.start() - 300):m.start()]
        is_accounts = "Accounts" in before or "Context" in src
        signer_fields = re.findall(
            r"(?:pub\s+)?(\w+)\s*:\s*Signer\b", body)
        bound = False
        for sf in signer_fields:
            if re.search(r"has_one\s*=\s*" + re.escape(sf) + r"\b", body) or \
                    re.search(r"constraint\s*=[^]]*\b" + re.escape(sf) +
                              r"\b[^]]*(authority|admin|owner)", body):
                bound = True
        structs[name] = {
            "is_accounts": is_accounts,
            "signer_fields": signer_fields,
            "bound_signer": bound,
            "init": bool(re.search(r"#\[account\([^]]*\binit\b(?![_])",
                                   body)),
            "init_if_needed": "init_if_needed" in body,
            "close": bool(re.search(r"close\s*=", body)),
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


def deep_audit_rust(src):
    stripped = strip_comments_strings(src or "")
    lines = _Lines(stripped)
    structs = _rust_accounts_structs(stripped)
    fns = _rust_functions(stripped, lines)
    for f in fns:
        if _RUST_GUARD.search(f.attrs):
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
    _g_link(fns, _RUST_GUARD)
    findings, seen = [], set()

    def add(key, *args, **kw):
        if key not in seen:
            seen.add(key)
            findings.append(_finding(*args, **kw))

    # sensitive-field writers for paired-asymmetry analysis
    for f in fns:
        f.writes = _sens_writes(f.body_all)
    writers = {}
    for f in fns:
        if f.public:
            for var in sorted(set(f.writes)):  # deterministic order
                writers.setdefault(var, []).append(f)

    for f in fns:
        if not f.public:
            continue
        body = f.body_all
        is_mint = bool(re.search(
            r"mint_to|MintTo|\.mint\s*\(|::mint\s*\(", body)) or \
            "mint" in f.name
        is_burn = bool(re.search(r"burn_checked|::burn\s*\(|\.burn\s*\(",
                                 body)) or bool(re.match(r"burn", f.name))
        outflow = bool(re.search(
            r"token::transfer|transfer_checked|invoke_signed|"
            r"lamports\(\)\.borrow_mut|try_borrow_mut_lamports|"
            r"bank_msg|BankMsg::Send|cosmos_msg|Promise::new|"
            r"transfer\s*\([^)]*\)\.invoke", body))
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
        if f.guarded:
            continue
        ev = f.header
        if is_init:
            st = getattr(f, "_accounts", None)
            already = bool(re.search(
                r"already|initialized|is_initialized|require!\s*\(\s*!",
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
                   {"accounts_structs": sum(
                       1 for s in structs.values() if s["is_accounts"])})
    return findings, meta


# ------------------------------------------------------------------ Move

_MOVE_GUARD = re.compile(
    r"assert_admin|only_admin|assert_owner|check_admin|"
    r"signer::address_of\s*\([^)]*\)\s*==|"
    r"assert!\s*\([^;]*(sender|signer::address_of)[^;]*==|"
    r"tx_context::sender\s*\([^)]*\)\s*==")


def deep_audit_move(src, aptos=False):
    stripped = strip_comments_strings(src or "")
    lines = _Lines(stripped)
    # capability structs: *Cap without copy/drop abilities
    cap_types = {"TreasuryCap", "AdminCap", "UpgradeCap", "MintCap",
                 "BurnCap", "PauseCap"}
    for m in re.finditer(
            r"struct\s+([A-Za-z_]\w*)\s*(?:<[^>{]*>)?\s*(?:has\s+([^{;]+))?",
            stripped):
        name, abilities = m.group(1), m.group(2) or ""
        if name.endswith("Cap") and not re.search(r"\b(copy|drop)\b",
                                                 abilities):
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
        param_types = re.findall(r"\b([A-Z]\w*)\b", params)
        if any(t in cap_types for t in param_types):
            f.guarded = True
        fns.append(f)
    _g_link(fns, _MOVE_GUARD)
    findings, seen = [], set()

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
            r"balance::(split|take)|coin::split", body))
        shared = bool(re.search(
            r"&\s*mut\s+\w*(Pool|Vault|Treasury(?!Cap)|Config|State|Registry)",
            f.params))
        is_withdraw = bool(re.match(r"withdraw|sweep|drain|rescue",
                                    f.name)) or (transfer_out and shared)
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
    units = len(re.findall(r"\bmodule\b", stripped))
    meta = _g_meta("aptos-move" if aptos else "sui-move", "module(s)",
                   units, fns, findings,
                   {"capability_types": sorted(cap_types)[:20]})
    return findings, meta


# ------------------------------------------------------------------- TON

_TON_GUARD = re.compile(
    r"ctx\.sender\s*==|sender\s*==|==\s*ctx\.sender|"
    r"sender\s*\(\s*\)\s*==|context\(\)\.sender\s*==|"
    r"require\s*\([^)]*sender|nativeThrowUnless\s*\([^)]*sender|"
    r"throw_unless\s*\([^;]*(sender|equal_slices)|"
    r"equal_slices\s*\([^)]*sender|sender_address\s*\(\s*\)\s*==|"
    r"assert_sender|only_owner|check_sender")


def deep_audit_ton(src):
    raw = src or ""
    is_tact = bool(re.search(r"contract\s+\w+\s*(with|{)|import\s+\"@stdlib",
                             raw))
    stripped = strip_comments_strings(raw)
    if not is_tact:
        stripped = re.sub(r";[^\n]*", "", stripped)  # FunC ;; comments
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
                prelude_guarded = bool(_TON_GUARD.search(prelude))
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
                    fns.append(f)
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
    _g_link(fns, _TON_GUARD)
    findings, seen = [], set()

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
                          ("withdraw", "sweep", "drain", "rescue"))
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
    units = len(re.findall(r"\bcontract\s+\w+", stripped)) or 1
    meta = _g_meta("ton-tact" if is_tact else "ton-func", "contract(s)",
                   units, fns, findings)
    return findings, meta
