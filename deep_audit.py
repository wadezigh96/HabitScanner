#!/usr/bin/env python3
"""Deep Audit stage 1 — structural Solidity analysis (stdlib only).

This is a lightweight structural parser, NOT a compiler AST and NOT an
audit. It extracts contracts, state variables, modifiers and functions,
then reasons per-function and across functions: who can call what, which
state each function writes, where external calls happen relative to state
writes, and whether guards are consistent across paired setters.

Known limits (reported to users, see docs): inheritance from files that
are not in the scanned source is recognised only by common guard names
(onlyOwner, onlyRole, _checkOwner, ...); inline assembly is not analysed
beyond presence; complex local-variable shadowing and multi-hop internal
call chains (beyond one level) can hide or invent paths.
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
            if c in "\"'":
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
                 "internal_calls")

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)
        self.guarded = False
        self.non_reentrant = False
        self.payable = False
        self.writes = []        # (var, pos, category or None)
        self.calls = []         # (kind, pos, text)
        self.internal_calls = []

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
            if _SENDER_CHECK.search(mbody) or _GUARD_MOD.search(mname):
                guard_mods.add(mname)
        func_names = {f.name for f in c.functions}
        for f in c.functions:
            all_funcs.append((c, f))
            f.guarded = (
                any(m in guard_mods or _GUARD_MOD.search(m)
                    for m in f.modifiers)
                or bool(_SENDER_CHECK.search(f.body)))
            f.non_reentrant = any(_REENTRANCY_MOD.search(m)
                                  for m in f.modifiers) or \
                "nonReentrant" in f.body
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
    if not f.internal_calls:
        return f.body
    return f.body + "\n" + "\n".join(g.body for g in _helpers(c, f))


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
        if c.kind == "interface" or f.view:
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
                    "initializer { __Ownable_init(owner_); }\n"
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
                r"balances?\s*\[\s*msg\.sender\s*\]|"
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
                r"updatedAt|answeredInRound|heartbeat|stale", f.body, re.I):
            add(("oracle", c.name, f.name),
                "deep-oracle-staleness",
                f"Deep audit: {f.name}() reads Chainlink price without "
                "staleness check", "high", "high", ev,
                "Per-function check: latestRoundData() is consumed here "
                "with no updatedAt/heartbeat validation in the same "
                "function.",
                "(, int256 price,, uint256 updatedAt,) = "
                "feed.latestRoundData();\nrequire(price > 0 && "
                "block.timestamp - updatedAt <= heartbeat, \"stale\");",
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

    meta = {
        "contracts": len(contracts),
        "functions_analyzed": len(pairs),
        "state_variables": sum(len(c.state_vars) for c in contracts),
        "modifiers": sum(len(c.modifiers) for c in contracts),
        "guarded_functions": sum(1 for _c, f in pairs if f.guarded),
        "external_calls": sum(len(f.calls) for _c, f in pairs),
        "deep_findings": len(findings),
        "parser": "lightweight structural (not a compiler AST)",
        "_guarded_ranges": [[f.line, f.end_line] for _c, f in pairs
                             if f.guarded],
        "_nonreentrant_ranges": [[f.line, f.end_line]
                                  for _c, f in pairs if f.non_reentrant],
    }
    return findings, meta
