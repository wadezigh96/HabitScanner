#!/usr/bin/env python3
"""Phase C: multi-file source bundle + cross-contract basics.

A bundle is a set of Solidity files scanned as ONE system instead of
one pasted string:

  * normalize_bundle() validates [{path, source}] (or {path: source})
    with hard caps (files, total chars, path shape) -- bad input is a
    ValueError, never a partial scan of something else.
  * resolve_bundle() parses Solidity imports, resolves them against
    the bundle (relative path, remapping prefix, unique suffix /
    basename), and classifies the rest honestly: a missing LOCAL
    import is unresolved (partial coverage), a bare package import
    (@openzeppelin/...) with no bundle match is external (recorded,
    never fetched). Import cycles are reported, not hung on.
  * concatenate() joins the files dependencies-first with a comment
    marker per file and a line map, so the existing single-file
    pipeline (regex + deep audit + cockroach) runs unchanged over
    the whole system and every finding maps back to file+line.
  * cross_contract_pass() resolves typed receivers
    (``token.mint(...)``, ``IVault(v).withdraw(...)``, locals/params
    of contract type, import aliases) to callee contracts in other
    files and reasons over call / guard / taint basics:

      - confused deputy: an UNGUARDED public entrypoint drives a
        privileged callee function whose guard trusts a stored
        caller-contract identity matching this caller (name/type
        evidence). High only when attacker-derived args (params /
        msg.sender) flow into the privileged call; fixed-arg calls
        are medium/low-confidence (wiring is deployment state the
        source cannot prove).
      - reachable privileged: unguarded caller -> privileged callee
        that is itself unguarded (low: the callee already carries
        its own unguarded finding; this only adds reachability).
      - taint arbitrary call: unguarded entrypoint forwards a
        caller-controlled target (and calldata) to .call /
        .delegatecall. Fixed/immutable targets, allowance
        transferFrom, view calls and library (using-for) calls
        never fire.

Precision rules (phase-B ethos): duplicate contract names, ambiguous
imports/overloads and unresolved receivers produce meta edges only,
never a guessed finding. Role-guarded callees (hasRole) are a
deliberate grant, not a confused deputy. Pattern + structural
scanner only -- not an audit.
"""
import posixpath
import re

import deep_audit as _da

MAX_BUNDLE_FILES = 64
MAX_PATH_CHARS = 512
MAX_EDGES = 100

_HEX64_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{64}\b")


def _finding(fid, title, severity, confidence, evidence, why, fix,
             line=None, file=None):
    f = {"id": fid, "title": _HEX64_RE.sub("[redacted:64-hex]",
                                           str(title))[:200],
         "severity": severity, "confidence": confidence, "line": line,
         "evidence": _HEX64_RE.sub("[redacted:64-hex]",
                                   str(evidence or "")).strip()[:300],
         "why": why, "fix": fix}
    if file:
        f["file"] = file
    return f


# ------------------------------------------------------------ normalize
def _norm_path(path):
    if not isinstance(path, str) or not path.strip():
        raise ValueError("bundle file path must be a non-empty string.")
    if len(path) > MAX_PATH_CHARS:
        raise ValueError("bundle file path too long "
                         f"(max {MAX_PATH_CHARS} chars).")
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise ValueError("bundle file path contains control characters.")
    p = path.strip().replace("\\", "/")
    if p.startswith("/") or re.match(r"^[A-Za-z]:/", p):
        raise ValueError("bundle file paths must be relative, "
                         "not absolute.")
    p = posixpath.normpath(p)
    if p in (".", "") or p.startswith("../") or p == "..":
        raise ValueError("bundle file path escapes the bundle root.")
    if not p.lower().endswith(".sol"):
        raise ValueError("bundle files must be Solidity (.sol) files; "
                         f"got a non-.sol path.")
    return p


def normalize_bundle(files, entry=None, max_total_chars=1_200_000,
                     max_files=MAX_BUNDLE_FILES):
    """Validate a bundle. Returns (files, entry_path) where files is
    [{path, source}] in input order and entry_path is normalized
    (default: first file). Raises ValueError on bad input."""
    if isinstance(files, dict):
        items = [{"path": k, "source": v} for k, v in files.items()]
    elif isinstance(files, list):
        items = files
    else:
        raise ValueError("files must be a list of {path, source} "
                         "objects or a {path: source} object.")
    if not items:
        raise ValueError("files is empty — nothing to scan.")
    if len(items) > max_files:
        raise ValueError(f"too many files in bundle "
                         f"(max {max_files}).")
    out, seen, total = [], set(), 0
    for it in items:
        if not isinstance(it, dict):
            raise ValueError("each bundle file must be an object "
                             "with path and source.")
        extra = set(it) - {"path", "source", "content"}
        if extra:
            raise ValueError("unknown bundle file field(s): "
                             + ", ".join(sorted(str(e)[:32]
                                                for e in extra)[:8]))
        path = _norm_path(it.get("path"))
        src = it.get("source", it.get("content"))
        if not isinstance(src, str) or not src.strip():
            raise ValueError(f"bundle file {path} has empty source.")
        if path in seen:
            raise ValueError(f"duplicate bundle file path: {path}")
        seen.add(path)
        total += len(src)
        if total > max_total_chars:
            raise ValueError("bundle source too large "
                             f"(max {max_total_chars} chars total).")
        out.append({"path": path, "source": src})
    if entry is not None:
        entry = _norm_path(entry)
        if entry not in seen:
            raise ValueError("entry file is not in the bundle.")
    else:
        entry = out[0]["path"]
    return out, entry


def normalize_remappings(remappings):
    """{prefix: replacement} or ['prefix=replacement', ...] -> dict.
    Prefixes are import-spec prefixes (e.g. '@openzeppelin/' ->
    'lib/openzeppelin/'); replacements stay inside the bundle."""
    if remappings is None:
        return {}
    if isinstance(remappings, list):
        d = {}
        for r in remappings:
            if not isinstance(r, str) or "=" not in r:
                raise ValueError("remappings must be 'prefix=path' "
                                 "strings or an object.")
            k, v = r.split("=", 1)
            d[k] = v
        remappings = d
    if not isinstance(remappings, dict) or len(remappings) > 32:
        raise ValueError("remappings must be an object "
                         "(max 32 entries).")
    out = {}
    for k, v in remappings.items():
        if not isinstance(k, str) or not k.strip() \
                or len(k) > MAX_PATH_CHARS \
                or not isinstance(v, str) or len(v) > MAX_PATH_CHARS:
            raise ValueError("remapping prefix/path must be short "
                             "strings.")
        v = v.strip().replace("\\", "/")
        if v.startswith("/") or posixpath.normpath(v).startswith("../"):
            raise ValueError("remapping target must stay inside "
                             "the bundle.")
        out[k.strip()] = v
    return out


# ------------------------------------------------------------ imports
def _blank_comments(src):
    """Blank // and /* */ comments, preserving strings, length and
    newlines (import specs live in strings)."""
    out, i, n, state = [], 0, len(src), None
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
            out.append(c)
            if c == "\\" and nxt:
                out.append(nxt); i += 2; continue
            if c == state or c == "\n":
                state = None
            i += 1
        elif state == "line":
            out.append("\n" if c == "\n" else " ")
            if c == "\n":
                state = None
            i += 1
        else:
            if c == "*" and nxt == "/":
                state = None; out.append("  "); i += 2; continue
            out.append("\n" if c == "\n" else " "); i += 1
    return "".join(out)


_IMPORT_RE = re.compile(
    r"\bimport\s+"
    r"(?:(?P<braced>\{[^}]{0,2000}\})\s+from\s+"
    r"|\*\s+as\s+(?P<star>[A-Za-z_]\w*)\s+from\s+"
    r"|(?P<bare>[A-Za-z_]\w*)\s+from\s+)?"
    r"[\"'](?P<spec>[^\"'\n]{1,512})[\"']"
    r"(?:\s+as\s+(?P<asname>[A-Za-z_]\w*))?\s*;")


def parse_imports(source):
    """[{spec, symbols:[(orig, alias)], namespace, line}]"""
    clean = _blank_comments(source or "")
    out = []
    for m in _IMPORT_RE.finditer(clean):
        symbols = []
        if m.group("braced"):
            for part in m.group("braced")[1:-1].split(","):
                part = part.strip()
                if not part:
                    continue
                mm = re.fullmatch(
                    r"([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?", part)
                if mm:
                    symbols.append((mm.group(1),
                                    mm.group(2) or mm.group(1)))
        ns = m.group("star") or m.group("bare") or m.group("asname")
        out.append({"spec": m.group("spec"), "symbols": symbols,
                    "namespace": ns,
                    "line": clean.count("\n", 0, m.start()) + 1})
    return out


def _resolve_spec(spec, importer, paths, remappings):
    """-> (resolved_path|None, kind, candidates)
    kind: resolved | unresolved_local | external | ambiguous"""
    cands = []
    # 1. remapping prefix (longest first), then relative, then bare.
    remapped = None
    for prefix in sorted(remappings, key=len, reverse=True):
        if spec.startswith(prefix):
            remapped = posixpath.normpath(
                remappings[prefix] + spec[len(prefix):])
            break
    if remapped:
        cands.append(remapped)
    if spec.startswith(("./", "../")):
        joined = posixpath.normpath(
            posixpath.join(posixpath.dirname(importer), spec))
        if joined.startswith("../") or joined == "..":
            return None, "unresolved_local", []
        cands.append(joined)
    else:
        cands.append(posixpath.normpath(spec))
    for cand in cands:
        if cand in paths:
            return cand, "resolved", [cand]
    # 2. unique suffix match (bundle paths may carry a src/ prefix
    # the import spec lacks, or vice versa; remapped packages too).
    for cand in cands:
        suffix = [p for p in paths
                  if p.endswith("/" + cand) or cand.endswith("/" + p)]
        if len(suffix) == 1:
            return suffix[0], "resolved", suffix
        if len(suffix) > 1:
            return None, "ambiguous", sorted(suffix)[:8]
    # 3. unique basename match.
    base = posixpath.basename(cands[-1])
    by_base = [p for p in paths if posixpath.basename(p) == base]
    if len(by_base) == 1:
        return by_base[0], "resolved", by_base
    if len(by_base) > 1:
        return None, "ambiguous", sorted(by_base)[:8]
    # 4. classify the miss: relative / bare filename = local file the
    # bundle should have contained; package-style = external.
    if spec.startswith(("./", "../")) or "/" not in spec:
        return None, "unresolved_local", []
    return None, "external", []


def resolve_bundle(files, entry, remappings=None):
    """Import graph + deterministic dependencies-first order.
    Iterative DFS (cycles cannot hang or blow the stack); every file
    appears exactly once in the order."""
    remappings = remappings or {}
    paths = {f["path"] for f in files}
    by_path = {f["path"]: f for f in files}
    imports, graph = [], {p: [] for p in paths}
    aliases = {p: {} for p in paths}   # per-file: alias -> orig name
    for f in files:
        for imp in parse_imports(f["source"]):
            resolved, kind, cands = _resolve_spec(
                imp["spec"], f["path"], paths, remappings)
            rec = {"from": f["path"], "spec": imp["spec"],
                   "line": imp["line"], "resolved": resolved,
                   "kind": kind,
                   "symbols": [list(s) for s in imp["symbols"]]}
            if kind == "ambiguous":
                rec["candidates"] = cands
            imports.append(rec)
            if resolved and resolved != f["path"]:
                if resolved not in graph[f["path"]]:
                    graph[f["path"]].append(resolved)
            for orig, alias in imp["symbols"]:
                aliases[f["path"]][alias] = orig
    for p in graph:
        graph[p].sort()
    # Dependencies-first order from the entry, then any file the
    # entry does not reach (sorted), cycle-safe.
    order, state, cycles = [], {}, []

    def visit(root):
        stack = [(root, iter(graph[root]))]
        path_stack = [root]
        state[root] = "open"
        while stack:
            node, it = stack[-1]
            advanced = False
            for nxt in it:
                if state.get(nxt) == "open":
                    cyc = path_stack[path_stack.index(nxt):] + [nxt]
                    if cyc not in cycles and len(cycles) < 16:
                        cycles.append(cyc)
                    continue
                if state.get(nxt) == "done":
                    continue
                state[nxt] = "open"
                stack.append((nxt, iter(graph[nxt])))
                path_stack.append(nxt)
                advanced = True
                break
            if not advanced:
                stack.pop()
                path_stack.pop()
                state[node] = "done"
                order.append(node)

    visit(entry)
    for p in sorted(paths):
        if state.get(p) != "done":
            visit(p)
    return {"order": order, "imports": imports, "graph": graph,
            "aliases": aliases, "cycles": cycles,
            "unresolved_local": [i for i in imports
                                 if i["kind"] in ("unresolved_local",
                                                  "ambiguous")],
            "external": [i for i in imports if i["kind"] == "external"],
            "by_path": by_path}


def concatenate(files, order):
    """Join files in order with a marker comment + newline separator
    per file. Returns (source, line_map) with
    line_map[concat_line - 1] = (path, file_line)."""
    by_path = {f["path"]: f for f in files}
    parts, line_map = [], []
    for path in order:
        src = by_path[path]["source"]
        parts.append(f"// ===== HabitScanner bundle file: {path} =====")
        line_map.append((path, 1))
        body = src.rstrip("\n")
        parts.append(body)
        line_map.extend((path, i + 1)
                        for i in range(body.count("\n") + 1))
    return "\n".join(parts) + "\n", line_map


def map_line(line_map, concat_line):
    if not concat_line or concat_line < 1 \
            or concat_line > len(line_map):
        return None, concat_line
    return line_map[concat_line - 1]


# ------------------------------------------------- cross-contract pass
_PRIVILEGED_FN = re.compile(
    r"^(mint|burn|withdraw|sweep|rescue|recover|drain|upgrade|"
    r"upgradeTo|setImplementation|grant\w*|revoke\w*|pause|unpause|"
    r"blacklist\w*|freeze\w*|transferOwnership|renounceOwnership|"
    r"initialize|reinitialize|configure\w*|set[A-Z]\w*|"
    r"add\w*|remove\w*|claim\w*|execute\w*)$")
_VALUE_FN = re.compile(r"mint|withdraw|sweep|rescue|drain|upgrade|burn")
_ROLE_GUARD = re.compile(
    r"hasRole\s*\(|_checkRole|roles?\s*\[[^\]]*msg\.sender|"
    r"onlyRole|onlyAdmin|onlyGovernance")


def _balanced(text, pos):
    """(inner, end_index) for the '(' at pos; ('', pos) if none."""
    if pos >= len(text) or text[pos] != "(":
        return "", pos
    depth = 0
    for i in range(pos, min(len(text), pos + 20000)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[pos + 1:i], i
    return text[pos + 1:], len(text)


def _state_var_types(contract):
    types = {}
    for name, decl in contract.state_vars.items():
        m = re.match(r"([A-Z][A-Za-z0-9_]*)\s*(?:\[\s*\])?\s+"
                     r"(?:public|private|internal|immutable|constant|"
                     r"override|payable|\s)*" + re.escape(name) + r"$",
                     decl.strip())
        if m and m.group(1) not in ("mapping",):
            types[name] = m.group(1)
    return types


def _identity_vars(contract, fn, lineage=()):
    """State vars the callee guard compares msg.sender against
    (body + locally defined modifiers, incl. base contracts in the
    bundle). Role guards are separate."""
    contracts = [contract] + list(lineage)
    state_vars = {}
    modifiers = {}
    for c in contracts:
        state_vars.update(c.state_vars)
        modifiers.update(c.modifiers)
    bodies = [fn.body]
    for mname in fn.modifiers:
        if mname in modifiers:
            bodies.append(modifiers[mname])
    out = set()
    for body in bodies:
        for m in re.finditer(
                r"(?:msg\.sender|_msgSender\s*\(\s*\))\s*==\s*"
                r"(?:address\s*\(\s*)?([A-Za-z_]\w*)"
                r"|([A-Za-z_]\w*)\s*==\s*"
                r"(?:msg\.sender|_msgSender\s*\(\s*\))"
                r"|(?:msg\.sender|_msgSender\s*\(\s*\))\s*!=\s*"
                r"(?:address\s*\(\s*)?([A-Za-z_]\w*)"
                r"|([A-Za-z_]\w*)\s*!=\s*"
                r"(?:msg\.sender|_msgSender\s*\(\s*\))", body):
            var = next(g for g in m.groups() if g)
            if var in state_vars:
                out.add(var)
    return out, bool(_ROLE_GUARD.search(" ".join(bodies))
                     or any(_ROLE_GUARD.search(m)
                            for m in fn.modifiers)), state_vars


def _privileged(contract, fn):
    if fn.view or fn.name in ("constructor", "fallback", "receive"):
        return False
    if _PRIVILEGED_FN.match(fn.name):
        return True
    if any(cat for _v, _p, cat in fn.writes_all):
        return True
    return bool(re.search(r"\.(call|delegatecall)\s*(\{|\(|$)",
                          fn.body)) and bool(
        re.search(r"value\s*:", fn.body))


def _backed_entry(fn):
    """Caller pulls value from msg.sender (transferFrom / msg.value)
    before driving the callee: a backed deposit/mint flow, not an
    unbacked confused deputy."""
    if re.search(r"transferFrom\s*\(\s*msg\.sender", fn.body):
        return True
    return bool(fn.payable and "msg.value" in fn.body)


def _allowlisted(body, target):
    t = re.escape(target)
    return bool(re.search(
        r"(allow|whitelist|approved|trusted)\w*\s*(\[|\()\s*"
        + t + r"\b|require\s*\(\s*" + t
        + r"\s*==\s*(0x[0-9a-fA-F]{40}|[A-Za-z_]\w*)", body, re.I))


def _tainted(expr, params, locals_tainted):
    names = set(re.findall(r"[A-Za-z_]\w*", expr or ""))
    return bool(names & (set(params) | locals_tainted)) \
        or "msg.sender" in (expr or "") or "msg.data" in (expr or "")


def cross_contract_pass(concat_src, line_map, aliases=None,
                        arbitrary_lines=()):
    """Resolve cross-contract calls in the concatenated bundle.
    Returns (findings, meta). Findings carry file+per-file line.
    arbitrary_lines: concat lines already flagged arbitrary-call by
    the single-file layers (no double-count of the taint sink)."""
    aliases = aliases or {}
    stripped = _da.strip_comments_strings(concat_src or "")
    contracts, _lines = _da.parse(stripped)
    total_fns = sum(len(c.functions) for c in contracts)
    meta = {"contracts": [], "call_graph": [], "edges_total": 0,
            "unresolved_receivers": 0, "duplicate_contracts": {}}
    if total_fns > _da.MAX_FUNCTIONS_ANALYZED:
        meta["skipped"] = f">{_da.MAX_FUNCTIONS_ANALYZED} functions"
        return [], meta
    _da._ALL_BY_NAME.clear()
    _da._BY_NAME.clear()
    for c in contracts:
        for f in c.functions:
            _da._ALL_BY_NAME.setdefault(f.name, []).append(f)
    _da._analyse_functions(contracts)

    by_name = {}
    for c in contracts:
        by_name.setdefault(c.name, []).append(c)
    dup = {n: sorted({map_line(line_map, c.functions[0].line)[0]
                       for c in cs if c.functions})
           for n, cs in by_name.items() if len(cs) > 1}
    meta["duplicate_contracts"] = {n: v for n, v in dup.items() if v}

    def contract_file(c):
        return map_line(line_map, c.functions[0].line)[0] \
            if c.functions else None

    for c in contracts:
        if c.functions:
            meta["contracts"].append(
                {"name": c.name, "kind": c.kind,
                 "file": contract_file(c),
                 "functions": len(c.functions)})

    def resolve_type(type_name, caller_file):
        """Type name -> unique Contract or None (never guess)."""
        name = aliases.get(caller_file, {}).get(type_name, type_name)
        cs = by_name.get(name) or []
        if len(cs) == 1:
            return cs[0]
        if len(cs) > 1:
            return None
        # IVault -> Vault interface/implementation pairing.
        if len(name) > 1 and name[0] == "I" and name[1].isupper():
            cs = by_name.get(name[1:]) or []
            if len(cs) == 1:
                return cs[0]
        return None

    findings, seen = [], set()
    arbitrary_lines = set(arbitrary_lines)

    def add(key, finding):
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    for caller in contracts:
        if caller.kind in ("interface", "library"):
            continue
        sv_types = _state_var_types(caller)
        for fn in caller.functions:
            if not fn.public or fn.view \
                    or fn.name in ("constructor", "fallback",
                                   "receive"):
                continue
            caller_file, caller_line = map_line(line_map, fn.line)
            params = _da._sol_param_names(fn.params)
            param_types = {name: typ for typ, name
                           in _da._typed_params(fn)
                           if typ[:1].isupper()}
            local_types = dict(param_types)
            for m in re.finditer(
                    r"\b([A-Z][A-Za-z0-9_]*)\s+([a-z_]\w*)\s*=",
                    fn.body):
                local_types[m.group(2)] = m.group(1)
            # one-hop taint: locals assigned from params/msg.sender
            tainted_locals = set()
            for m in re.finditer(
                    r"\b(?:address|uint\d*|int\d*|bool|bytes32|bytes|"
                    r"string|var)?\s*([A-Za-z_]\w*)\s*=\s*([^;]+);",
                    fn.body):
                if m.group(1) not in caller.state_vars and _tainted(
                        m.group(2), params, tainted_locals):
                    tainted_locals.add(m.group(1))
            # Exact body offset in the concatenated source, so a
            # match maps to the true file+line (headers may span
            # lines; counting from the header line would drift).
            body_at = stripped.find(fn.body, fn.start, fn.end + 1) \
                if fn.body else -1

            def concat_line_at(pos):
                if body_at >= 0:
                    return stripped.count(
                        "\n", 0, body_at + pos) + 1
                return fn.line + fn.body.count("\n", 0, pos)

            # Typed-receiver calls: recv.method(...) and cast calls
            # Type(expr).method(...), unified as
            # (recv_label, type_name|None, method, match).
            calls = []
            for m in re.finditer(
                    r"(?<![\w.])([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\.\s*"
                    r"([A-Za-z_]\w*)\s*(\{[^}]*\})?\s*\(",
                    fn.body):
                recv = m.group(1)
                calls.append((recv, sv_types.get(recv)
                              or local_types.get(recv),
                              m.group(2), m))
            for m in re.finditer(
                    r"(?<![\w.])([A-Z][A-Za-z0-9_]*)\s*"
                    r"\((?:[^()]|\([^()]*\))*\)\s*\.\s*"
                    r"([A-Za-z_]\w*)\s*(\{[^}]*\})?\s*\(",
                    fn.body):
                calls.append((m.group(1) + "(...)", m.group(1),
                              m.group(2), m))
            calls.sort(key=lambda c: c[3].start())
            for recv, type_name, method, m in calls:
                if method in ("call", "delegatecall", "staticcall",
                              "send", "transfer"):
                    continue  # taint sink handled below
                if not type_name:
                    if recv not in ("msg", "block", "tx", "abi",
                                    "address", "this", "super"):
                        meta["unresolved_receivers"] += 1
                    continue
                callee = resolve_type(type_name, caller_file)
                if callee is None or callee is caller \
                        or callee.kind == "library":
                    if callee is None:
                        meta["unresolved_receivers"] += 1
                    continue
                args, _end = _balanced(fn.body, m.end() - 1)
                argc = len(_da._split_top(args)) if args.strip() else 0
                # Method may be defined on a base contract in the
                # bundle (inheritance across files).
                lineage, _seen_c, _frontier = [], {id(callee)}, [callee]
                while _frontier and len(lineage) < 16:
                    _nxt = []
                    for _c in _frontier:
                        for _b in _c.bases:
                            _bc = resolve_type(_b, caller_file)
                            if _bc is not None \
                                    and id(_bc) not in _seen_c:
                                _seen_c.add(id(_bc))
                                lineage.append(_bc)
                                _nxt.append(_bc)
                    _frontier = _nxt
                cands = [g for _c in [callee] + lineage
                         for g in _c.functions
                         if g.name == method and g.public]
                if len(cands) > 1:
                    by_argc = [g for g in cands
                               if len(_da._split_top(g.params))
                               == argc]
                    cands = by_argc if len(by_argc) == 1 else []
                if len(cands) != 1:
                    meta["unresolved_receivers"] += 1
                    continue
                g = cands[0]
                if g.view:
                    continue
                file, line = map_line(line_map,
                                      concat_line_at(m.start()))
                priv = _privileged(callee, g)
                meta["edges_total"] += 1
                if len(meta["call_graph"]) < MAX_EDGES:
                    meta["call_graph"].append({
                        "from_contract": caller.name,
                        "from_function": fn.name,
                        "from_file": file, "line": line,
                        "to_contract": callee.name,
                        "to_function": g.name,
                        "to_file": contract_file(callee),
                        "caller_guarded": bool(fn.guarded),
                        "callee_guarded": bool(g.guarded),
                        "privileged": priv})
                if fn.guarded or not priv:
                    continue
                if _backed_entry(fn):
                    continue  # backed deposit flow, edge only
                taint = _tainted(args, params, tainted_locals)
                if g.guarded:
                    id_vars, role, id_state = _identity_vars(
                        callee, g, lineage)
                    if role and not id_vars:
                        continue  # deliberate role grant
                    # Caller-contract identity evidence: identity
                    # var typed as the caller contract, or named
                    # for it (Vault.minter <- Minter, pool <- Pool).
                    match = None
                    for var in sorted(id_vars):
                        decl = id_state.get(var, "")
                        if re.match(re.escape(caller.name) + r"\b",
                                    decl.strip()):
                            match = var
                            break
                        stem = re.sub(r"^(only|_)", "", var).lower()
                        if stem and (stem in caller.name.lower()
                                     or caller.name.lower() in stem):
                            match = var
                            break
                    if not match:
                        continue  # EOA/admin identity: edge only
                    sev, conf = ("high", "medium") if taint else \
                        ("medium", "low")
                    add(("bypass", caller.name, fn.name, callee.name,
                         g.name),
                        _finding(
                            "cross-contract-guard-bypass",
                            f"Cross-contract: unguarded {caller.name}."
                            f"{fn.name}() drives privileged "
                            f"{callee.name}.{g.name}() that trusts "
                            f"stored '{match}'",
                            sev, conf,
                            f"{recv}.{method}({args.strip()[:80]}) "
                            f"in {caller.name}.{fn.name}() "
                            f"({file}:{line}); {callee.name}."
                            f"{g.name}() checks msg.sender == {match}",
                            "Guard chain: the callee's only access "
                            "check binds msg.sender to a stored "
                            f"identity ('{match}') whose name/type "
                            f"matches {caller.name}, so the caller "
                            "contract is the trusted identity — but "
                            f"{fn.name}() itself has no access "
                            "control"
                            + (" and forwards caller-derived "
                               "arguments, so anyone can drive the "
                               "privileged call with their own "
                               "recipient/amount." if taint else
                               ", so anyone can trigger the "
                               "privileged call (arguments are "
                               "fixed in source; deployment wiring "
                               "of the stored identity is not "
                               "visible, hence low confidence)."),
                            "// Guard the entrypoint, or check the "
                            "original caller:\n"
                            f"function {fn.name}(...) external "
                            "onlyOwner { /* ... */ }",
                            line, file))
                else:
                    add(("reach", caller.name, fn.name, callee.name,
                         g.name),
                        _finding(
                            "cross-contract-unguarded-reach",
                            f"Cross-contract: unguarded {caller.name}."
                            f"{fn.name}() reaches unguarded "
                            f"privileged {callee.name}.{g.name}()",
                            "low", "high",
                            f"{recv}.{method}(...) in {caller.name}."
                            f"{fn.name}() ({file}:{line})",
                            "Reachability: neither side of this "
                            "cross-contract call checks the caller. "
                            "The callee carries its own unguarded "
                            "finding; this records that the "
                            "privileged function is also reachable "
                            "through this entrypoint, so fixing one "
                            "side only is not enough.",
                            "// Add access control on the callee "
                            "(defense in depth) and on this "
                            "entrypoint:\n"
                            f"function {g.name}(...) external "
                            "onlyOwner { /* ... */ }",
                            line, file))
            # ---- taint sink: caller-controlled target (+calldata)
            if fn.guarded:
                continue
            for m in re.finditer(
                    r"(?<![\w.])([A-Za-z_]\w*)\s*\.\s*"
                    r"(call|delegatecall)\s*(\{[^}]*\})?\s*\(",
                    fn.body):
                target, kind = m.group(1), m.group(2)
                if target in caller.state_vars:
                    continue  # fixed/admin-set target (proxy impl)
                if not _tainted(target, params, tainted_locals):
                    continue
                if _allowlisted(fn.body, target):
                    continue
                args, _end = _balanced(fn.body, m.end() - 1)
                data_taint = _tainted(args, params, tainted_locals)
                concat_line = concat_line_at(m.start())
                if concat_line in arbitrary_lines:
                    continue  # already flagged by single-file layer
                file, line = map_line(line_map, concat_line)
                sev = "high" if (kind == "delegatecall"
                                 or data_taint) else "medium"
                add(("taint", caller.name, fn.name, kind, line),
                    _finding(
                        "cross-contract-taint-arbitrary-call",
                        f"Cross-contract taint: unguarded "
                        f"{caller.name}.{fn.name}() forwards "
                        f"caller-controlled target to {kind}",
                        sev, "medium",
                        f"{target}.{kind}({args.strip()[:80]}) in "
                        f"{caller.name}.{fn.name}() ({file}:{line})",
                        "Taint chain: the call target"
                        + (" and calldata are" if data_taint
                           else " is")
                        + " derived from caller input and the "
                        "entrypoint has no access control or target "
                        "allowlist, so anyone can make this contract "
                        "call arbitrary contracts as itself"
                        + (" (delegatecall runs foreign code in "
                           "this contract's storage context)."
                           if kind == "delegatecall" else "."),
                        "// Allowlist targets and guard the "
                        "entrypoint:\n"
                        "require(allowed[target], \"target\");\n"
                        f"function {fn.name}(...) external "
                        "onlyOwner { /* ... */ }",
                        line, file))
    meta["cross_findings"] = len(findings)
    return findings, meta


def bundle_findings(resolution):
    """Findings for import-level facts (unresolved local imports,
    cycles). External imports are meta-only."""
    out = []
    for imp in resolution["unresolved_local"]:
        if imp["kind"] == "ambiguous":
            why = ("Import resolution: this spec matches several "
                   "bundle files ("
                   + ", ".join(imp.get("candidates", []))
                   + "), so none was chosen — guessing would "
                   "attribute guards/calls to the wrong contract. "
                   "That part of the system was not scanned; "
                   "coverage is partial.")
            title = (f"Bundle: ambiguous import '{imp['spec']}' "
                     "not resolved")
        else:
            why = ("Import resolution: this local file is not in "
                   "the bundle, so its contracts, guards and calls "
                   "were not scanned. Coverage is partial — a "
                   "clean score here does not cover the missing "
                   "file.")
            title = (f"Bundle: local import '{imp['spec']}' "
                     "missing from bundle")
        out.append(_finding(
            "bundle-unresolved-import", title, "medium", "high",
            f"import \"{imp['spec']}\" in {imp['from']}:{imp['line']}",
            why,
            "// Include the file in the bundle (CLI: --dir, or "
            "repeat --file), or fix the import path.",
            imp["line"], imp["from"]))
    for cyc in resolution["cycles"]:
        out.append(_finding(
            "bundle-import-cycle",
            "Bundle: circular import " + " -> ".join(cyc),
            "info", "high", " -> ".join(cyc),
            "Circular imports compile in Solidity but make "
            "initialization order and guard ownership hard to "
            "reason about; every file was still scanned once.",
            "// Break the cycle: move shared types into a third "
            "file both sides import.",
            None, cyc[0]))
    return out
