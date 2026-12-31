#!/usr/bin/env python3
"""HabitScanner CLI — same scanner as the web UI and MCP server.

Examples:
  python3 cli.py kinds
  python3 cli.py scan --kind tron --address TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t
  python3 cli.py scan --kind evm --chain base --address 0x... --json
  python3 cli.py scan --kind solidity --file Token.sol
  python3 cli.py scan --kind solidity --file Pool.sol --file Vault.sol --entry Pool.sol
  python3 cli.py scan --kind solidity --dir contracts/ --entry contracts/Pool.sol

Exit codes: 0 = scan completed with a score, 2 = bad input,
3 = unscored (nothing could actually be checked: not found, wrong
paste, upstream API failure). A low score is still exit 0 — the scan
worked; read the findings. Empty/whitespace-only address or source
is bad input (exit 2), matching the web UI and MCP tools, which
reject empty input instead of scanning nothing.

Python standard library only. Pattern + structural scanner, NOT an audit.
"""
import argparse
import re
import contextlib
import io
import json
import os
import shutil
import sys
import textwrap

import app
import poc_generator
import cockroach_fork
import cockroach_solana
import quantum_solana
import quantum_move
import cockroach_move
import quantum_ton
import cockroach_ton
import quantum_near
import cockroach_near
import quantum_soroban
import cockroach_soroban
import quantum_tron
import quantum_evm
import quantum_zcash
import cockroach_tron

ADDRESS_KINDS = {
    "evm": "EVM contract address (use --chain)",
    "solana": "Solana program / mint address",
    "near": "NEAR contract account id (e.g. wrap.near)",
    "sui": "Sui package / object id (0x...)",
    "zcash": "Zcash transparent address (t1.../t3...)",
    "stellar": "Stellar/Soroban contract id (C...)",
    "injective": "Injective CosmWasm contract (inj1...)",
    "ton": "TON account / jetton master (EQ.../UQ...)",
    "aptos": "Aptos package address (0x...)",
    "tron": "Tron contract address (T...)",
}
SOURCE_KINDS = {
    "solidity": "Solidity source file",
    "rust": "Rust source (Anchor/near-sdk/Soroban/CosmWasm/Zcash auto-detect)",
    "near_source": "NEAR Rust (near-sdk) source file",
    "tron_source": "Tron/TVM Solidity source file",
    "zcash_source": "Zcash Rust source file",
    "move": "Move source (Sui/Aptos)",
    "ton_source": "TON Tact/FunC source file",
}
ALL_KINDS = {**ADDRESS_KINDS, **SOURCE_KINDS}

_SEV_COLOR = {"critical": "\033[1;31m", "high": "\033[31m",
              "medium": "\033[33m", "low": "\033[36m", "info": "\033[32m"}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def _use_color(no_color, stream):
    return (not no_color and "NO_COLOR" not in os.environ
            and hasattr(stream, "isatty") and stream.isatty())


def _paint(text, code, enabled):
    return f"{code}{text}{_RESET}" if enabled else text


def _wrap(text, width, indent="    "):
    return textwrap.fill(str(text), width=width, initial_indent=indent,
                         subsequent_indent=indent,
                         break_long_words=False, break_on_hyphens=False)


def format_human(result, color=False, width=None, max_findings=None):
    if max_findings is not None and max_findings < 1:
        raise ValueError("max_findings must be a positive integer (1 or more)")
    width = width or min(shutil.get_terminal_size((88, 24)).columns, 100)
    width = max(40, width)
    lines = []
    kind = result.get("kind", "?")
    meta = result.get("meta") or {}
    lines.append(_paint(f"HabitScanner {app.VERSION} — {kind}", _BOLD, color))
    if result.get("score") is None:
        lines.append(_paint("Score: — (unscored: nothing could be checked)",
                            _SEV_COLOR["medium"], color))
    else:
        lines.append(_paint(
            f"Score: {result['score']}/100  Grade: {result.get('grade', '?')}",
            _BOLD, color))
    if result.get("status"):
        lines.append(_wrap(f"Status: {result['status']}", width, indent=""))
    if meta.get("coverage"):
        lines.append(f"Coverage: {meta['coverage']}")
    da = meta.get("deep_audit") or {}
    if da.get("functions_analyzed") is not None:
        _am = da.get("access_matrix") or []
        _unguarded = sum(1 for x in _am if not x.get("guarded"))
        lines.append(
            f"Deep audit ({da.get('language', 'source')}): "
            f"{da['functions_analyzed']} functions analyzed, "
            f"{da.get('contracts', 0)} {da.get('units_label', 'contract(s)')}, "
            f"{da.get('guarded_functions', 0)} guarded, "
            f"{da.get('access_matrix_total', len(_am))} sensitive public "
            f"({_unguarded} unguarded in shown matrix), "
            f"{da.get('fund_flow_total', 0)} fund-outflow")
    bundle = meta.get("bundle") or {}
    if bundle:
        _cc = bundle.get("cross_contract") or {}
        lines.append(
            f"Bundle: {len(bundle.get('files') or [])} file(s), "
            f"entry {bundle.get('entry')}, "
            f"{len(bundle.get('unresolved_local') or [])} unresolved "
            f"local import(s), "
            f"{len(bundle.get('external_imports') or [])} external, "
            f"{_cc.get('edges_total', 0)} cross-contract call(s)")
    cr = meta.get("cockroach") or {}
    if cr.get("summary"):
        _s = cr["summary"]
        lines.append(
            "Cockroach agent (local simulation, no live attack): "
            f"{_s.get('confirmed', 0)} confirmed, "
            f"{_s.get('blocked', 0)} blocked, "
            f"{_s.get('inconclusive', 0)} inconclusive"
            + (f" — {cr['scope_note']}" if cr.get("scope_note") else ""))
    counts = result.get("counts") or {}
    if counts:
        order = ["critical", "high", "medium", "low", "info"]
        parts = [f"{counts[s]} {s}" for s in order if counts.get(s)]
        lines.append("Findings: " + ", ".join(parts))
    findings = result.get("findings") or []
    shown = findings if max_findings is None else findings[:max_findings]
    for i, f in enumerate(shown, 1):
        sev = f.get("severity", "info")
        head = f"[{i}] {sev.upper()}"
        if f.get("confidence"):
            head += f" ({f['confidence']} confidence)"
        if f.get("file"):
            head += f" {f['file']}"
            if f.get("line"):
                head += f":{f['line']}"
        elif f.get("line"):
            head += f" line {f['line']}"
        head += f" — {f.get('title', f.get('id', ''))}"
        lines.append("")
        lines.append(_paint(head, _SEV_COLOR.get(sev, ""), color))
        if f.get("evidence"):
            lines.append(_wrap(f"Evidence: {f['evidence']}", width))
        if f.get("why"):
            lines.append(_wrap(f"Why: {f['why']}", width))
        if f.get("fix"):
            lines.append(_wrap(f"Fix: {f['fix']}", width))
    if len(shown) < len(findings):
        lines.append("")
        lines.append(f"... {len(findings) - len(shown)} more finding(s) "
                     "hidden by --max-findings (use --json for all).")
    if not findings:
        lines.append("")
        lines.append("No findings.")
    lines.append("")
    lines.append(_wrap(result.get("disclaimer") or app.DISCLAIMER, width,
                       indent=""))
    out = "\n".join(lines)
    # Strip control chars from untrusted evidence; keep our own
    # SGR color codes (ESC[...m) when color is enabled.
    out = re.sub(r"\x1b(?!\[[0-9;]*m)", "", out) if color else \
        out.replace("\x1b", "")
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]", "", out)


def _read_source(path):
    cap = app.MAX_SOURCE_CHARS + 1  # handle_scan cap + 1
    if path == "-":
        return sys.stdin.read(cap)
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read(cap)


def _cmd_poc(args):
    if args.demo:
        print(poc_generator.demo_solidity())
        return 0
    finding = {"id": args.id,
               "title": f"{args.function or 'entrypoint'}() flagged by {args.id}"}
    out = poc_generator.generate_poc(finding, args.address, args.chain)
    print(f"// {out['filename']} tier={out['tier']} class={out['class']}")
    print(f"// {out['instructions']}")
    print(out["solidity"])
    return 0


def _cmd_cockroach_fork(args):
    if args.mainnet_demo:
        out = cockroach_fork.execute_mainnet_plan(
            cockroach_fork.DEMO_MAINNET_PLAN, rpc_url=args.rpc)
    elif args.demo:
        out = cockroach_fork.execute_plan(cockroach_fork.DEMO_PLAN,
                                          cockroach_fork.DEMO_SOURCE)
    elif args.plan:
        with open(args.plan, encoding="utf-8") as fh:
            raw = fh.read()
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict) and \
                parsed.get("mode") == "mainnet-fork":
            out = cockroach_fork.execute_mainnet_plan(
                parsed, rpc_url=args.rpc)
        elif args.source:
            plan, errs = cockroach_fork.parse_hermes_plan(raw)
            if plan is None:
                print("invalid plan: " + "; ".join(errs),
                      file=sys.stderr)
                return 2
            with open(args.source, encoding="utf-8") as fh:
                out = cockroach_fork.execute_plan(plan, fh.read())
        else:
            print("error: --source required for local plan",
                  file=sys.stderr)
            return 2
    else:
        print("error: --demo, --mainnet-demo, or --plan required",
              file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0 if out.get("tier") == "L3" else 3


def _cmd_cockroach_solana(args):
    if args.demo:
        out = cockroach_solana.execute_demo()
    elif args.plan:
        with open(args.plan, encoding="utf-8") as fh:
            raw = fh.read()
        plan, errs = cockroach_solana.parse_hermes_plan(raw)
        if plan is None:
            print("invalid plan: " + "; ".join(errs),
                  file=sys.stderr)
            return 2
        out = cockroach_solana.execute_plan(
            plan, vulnerable_so=args.vulnerable_so,
            guarded_so=args.guarded_so)
    else:
        print("error: --demo or --plan required", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0 if out.get("tier") == "L3" else 3


def _cmd_cockroach_move(args):
    if args.sui_demo:
        out = cockroach_move.execute_sui_demo()
    elif args.demo:
        out = cockroach_move.execute_demo()
    elif args.plan:
        with open(args.plan, encoding="utf-8") as fh:
            plan, errs = cockroach_move.parse_hermes_plan(fh.read())
        if plan is None:
            print("invalid plan: " + "; ".join(errs), file=sys.stderr)
            return 2
        out = cockroach_move.execute_plan(plan, package_dir=args.package_dir)
    else:
        print("error: --demo, --sui-demo, or --plan required",
              file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0 if out.get("tier") == "L3" else 3


def _cmd_cockroach_ton(args):
    if args.demo:
        out = cockroach_ton.execute_demo()
    elif args.plan:
        with open(args.plan, encoding="utf-8") as fh:
            plan, errs = cockroach_ton.parse_hermes_plan(fh.read())
        if plan is None:
            print("invalid plan: " + "; ".join(errs), file=sys.stderr)
            return 2
        out = cockroach_ton.execute_plan(plan)
    else:
        print("error: --demo or --plan required", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0 if out.get("tier") == "L3" else 3


def _cmd_cockroach_near(args):
    if args.demo:
        out = cockroach_near.execute_demo()
    elif args.plan:
        with open(args.plan, encoding="utf-8") as fh:
            plan, errs = cockroach_near.parse_hermes_plan(fh.read())
        if plan is None:
            print("invalid plan: " + "; ".join(errs), file=sys.stderr)
            return 2
        out = cockroach_near.execute_plan(plan)
    else:
        print("error: --demo or --plan required", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0 if out.get("tier") == "L3" else 3


def _cmd_cockroach_soroban(args):
    if args.demo:
        out = cockroach_soroban.execute_demo()
    elif args.plan:
        with open(args.plan, encoding="utf-8") as fh:
            plan, errs = cockroach_soroban.parse_hermes_plan(fh.read())
        if plan is None:
            print("invalid plan: " + "; ".join(errs), file=sys.stderr)
            return 2
        out = cockroach_soroban.execute_plan(plan)
    else:
        print("error: --demo or --plan required", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0 if out.get("tier") == "L3" else 3


def _cmd_cockroach_tron(args):
    if args.demo:
        out = cockroach_tron.execute_demo()
    elif args.plan:
        with open(args.plan, encoding="utf-8") as fh:
            plan, errs = cockroach_tron.parse_hermes_plan(fh.read())
        if plan is None:
            print("invalid plan: " + "; ".join(errs), file=sys.stderr)
            return 2
        out = cockroach_tron.execute_plan(plan)
    else:
        print("error: --demo or --plan required", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0 if out.get("tier") == "L3" else 3


def _cmd_quantum(args):
    try:
        source = _read_source(args.source)
    except OSError as exc:
        print(f"error: cannot read {args.source}: "
              f"{exc.strerror or exc}", file=sys.stderr)
        return 2
    if not source.strip():
        print("error: source is empty — nothing to scan.",
              file=sys.stderr)
        return 2
    try:
        result = quantum_move.scan_quantum_move(source, args.dialect) \
            if args.dialect in ("move", "sui", "aptos") \
            else quantum_ton.scan_quantum_ton(source) \
            if args.dialect == "ton" \
            else quantum_near.scan_quantum_near(source) \
            if args.dialect == "near" \
            else quantum_soroban.scan_quantum_soroban(source) \
            if args.dialect in ("soroban", "stellar") \
            else quantum_tron.scan_quantum_tron(source) \
            if args.dialect == "tron" \
            else quantum_evm.scan_quantum_evm(source, args.dialect) \
            if args.dialect in ("evm", "xlayer", "solidity") \
            else quantum_zcash.scan_quantum_zcash(source) \
            if args.dialect == "zcash" \
            else quantum_solana.scan_quantum(source)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    color = _use_color(args.no_color, sys.stdout)
    lines = [_paint(
        f"HabitScanner {app.VERSION} — quantum-{args.dialect} "
        f"(Quantum Exposure Graph)", _BOLD, color),
        _paint(f"Q-Score: {result['q_score']}/100  "
               f"Grade: {result['grade']} "
               f"({result['grade_label']})", _BOLD, color),
        _wrap(f"Status: {result['status_line']}", 88, indent=""),
        "Q-Score is separate from the security score and never "
        "merged into it."]
    sub = result.get("subscores")
    if sub:
        lines.append(f"Sub-scores: account {sub['account']}/100, "
                     f"consensus {sub['consensus']}/100 "
                     f"({sub['consensus_status']}: "
                     f"{sub['consensus_note']})")
    for d in result["deductions"]:
        note = f" ({d['note']})" if d.get("note") else ""
        lines.append(f"  -{d['applied']}  {d['label']}{note}")
    for c in result["credits"]:
        lines.append(f"  +{c['points']}  {c['label']} — {c['why']}")
    if result["active_high_cap_applied"]:
        lines.append("  Q-Score capped at 49: active present-day "
                     "high (WOTS reuse / truncation <128-bit); "
                     "credits never mask it.")
    graph = result["exposure_graph"]
    if graph["edges"]:
        lines.append("")
        lines.append("Exposure graph:")
        for e in graph["edges"]:
            lines.append(f"  {e['from']} -[{e['relation']}]-> "
                         f"{e['to']}")
    for i, f in enumerate(result["findings"], 1):
        lines.append("")
        head = (f"[{i}] {f['severity'].upper()} "
                f"({f['quantum_severity']}, {f['evidence_tier']})")
        if f.get("line"):
            head += f" line {f['line']}"
        head += f" — {f['title']}"
        lines.append(_paint(head, _SEV_COLOR.get(f["severity"], ""),
                            color))
        if f.get("evidence"):
            lines.append(_wrap(f"Evidence: {f['evidence']}", 88))
        lines.append(_wrap(f"Exposure: {f['exposure_path']}", 88))
        lines.append(_wrap(f"Why: {f['why']}", 88))
        lines.append(_wrap(f"Migration fix: {f['fix']}", 88))
    if not result["findings"]:
        lines.append("")
        lines.append("No quantum-exposure findings in source "
                     "(deployed authority metadata not checked).")
    lines.append("")
    lines.append(_wrap(result["disclaimer"], 88, indent=""))
    out = "\n".join(lines)
    out = re.sub(r"\x1b(?!\[[0-9;]*m)", "", out) if color else \
        out.replace("\x1b", "")
    print(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]",
                 "", out))
    return 0


def _cmd_kinds(_args):
    print("Address kinds (scan --kind KIND --address ADDR):")
    for kind, desc in ADDRESS_KINDS.items():
        print(f"  {kind:<14} {desc}")
    print("\nSource kinds (scan --kind KIND --file PATH, '-' = stdin;")
    print("repeat --file or use --dir DIR for a multi-file bundle):")
    for kind, desc in SOURCE_KINDS.items():
        print(f"  {kind:<14} {desc}")
    print("\nEVM chains (--chain, kind=evm only): "
          + ", ".join(app.CHAINS))
    return 0


_BUNDLE_SKIP_DIRS = {".git", "node_modules", "out", "cache",
                     "artifacts", "__pycache__"}


def _bundle_path(path, root=None):
    """Bundle-relative POSIX path for a CLI file argument."""
    p = os.path.relpath(path, root) if root else path
    p = p.replace(os.sep, "/")
    while p.startswith("./"):
        p = p[2:]
    if p.startswith("../") or os.path.isabs(p):
        # Outside the cwd/root: keep only the tail so the bundle
        # path stays relative (imports then match by basename).
        p = os.path.basename(p)
    return p


def _collect_bundle(args):
    """--file (repeatable) + --dir -> [{path, source}] or raises
    ValueError with a CLI-ready message. Directory walk is sorted,
    symlink-safe, skips hidden/VCS/build dirs, and caps file count
    before reading contents."""
    import bundle as _bundle
    entries = []  # (bundle_path, fs_path)
    for path in args.file or []:
        if path == "-":
            raise ValueError("'-' (stdin) cannot be part of a "
                             "multi-file bundle.")
        entries.append((_bundle_path(path), path))
    if args.dir:
        if not os.path.isdir(args.dir):
            raise ValueError(f"--dir is not a directory: {args.dir}")
        found = []
        for dirpath, dirnames, filenames in os.walk(
                args.dir, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in _BUNDLE_SKIP_DIRS
                and not d.startswith("."))
            for name in sorted(filenames):
                if name.lower().endswith(".sol"):
                    found.append(os.path.join(dirpath, name))
        if not found:
            raise ValueError(f"no .sol files under --dir {args.dir}")
        if len(entries) + len(found) > _bundle.MAX_BUNDLE_FILES:
            raise ValueError(
                f"bundle has {len(entries) + len(found)} files "
                f"(max {_bundle.MAX_BUNDLE_FILES}); narrow --dir "
                "or pass explicit --file arguments.")
        entries += [(_bundle_path(p, args.dir), p) for p in found]
    files, total = [], 0
    for bundle_path, fs_path in entries:
        try:
            with open(fs_path, encoding="utf-8",
                      errors="replace") as fh:
                source = fh.read(app.MAX_SOURCE_CHARS + 1)
        except OSError as exc:
            raise ValueError(f"cannot read {fs_path}: "
                             f"{exc.strerror or exc}")
        if not source.strip():
            raise ValueError(f"source file is empty: {fs_path}")
        total += len(source)
        if total > app.MAX_SOURCE_CHARS:
            raise ValueError("bundle source too large "
                             f"(max {app.MAX_SOURCE_CHARS} chars "
                             "total).")
        files.append({"path": bundle_path, "source": source})
    entry = None
    if args.entry:
        # Accept the entry as given, relative to --dir, or as a
        # bundle path; normalize_bundle validates membership.
        cand = _bundle_path(args.entry, args.dir) if args.dir \
            else _bundle_path(args.entry)
        paths = {f["path"] for f in files}
        if cand in paths:
            entry = cand
        elif _bundle_path(args.entry) in paths:
            entry = _bundle_path(args.entry)
        else:
            # Unique basename match (--entry Pool.sol for
            # contracts/Pool.sol); ambiguous stays an error from
            # normalize_bundle, never a guess.
            base = os.path.basename(args.entry)
            hits = [p for p in paths
                    if os.path.basename(p) == base]
            entry = hits[0] if len(hits) == 1 else cand
    return files, entry


def _cmd_scan(args):
    kind = args.kind
    # Empty/whitespace-only counts as not provided, on both sides:
    # required-and-empty is exit 2, wrong-side-and-empty is ignored.
    address = (args.address or "").strip() or None
    if kind in ADDRESS_KINDS:
        if args.dir or args.entry or args.remap:
            print("error: --dir/--entry/--remap are for source "
                  "kinds.", file=sys.stderr)
            return 2
        if args.file:
            print(f"error: --file is for source kinds; {kind} needs "
                  "--address.", file=sys.stderr)
            return 2
        if not address:
            print(f"error: --address is required for kind {kind}.",
                  file=sys.stderr)
            return 2
        payload = {"kind": kind, "address": address}
        if kind == "evm":
            payload["chain"] = args.chain
        elif args.chain != "ethereum":
            print("error: --chain only applies to --kind evm.",
                  file=sys.stderr)
            return 2
    else:
        if address:
            print(f"error: --address is for address kinds; {kind} needs "
                  "--file.", file=sys.stderr)
            return 2
        if not args.file and not args.dir:
            print(f"error: --file is required for kind {kind} "
                  "('-' reads stdin).", file=sys.stderr)
            return 2
        bundle_mode = bool(args.dir or args.entry or args.remap
                           or len(args.file or []) > 1)
        if bundle_mode:
            if kind not in ("solidity", "tron_source"):
                print("error: multi-file bundle is only supported "
                      "for --kind solidity/tron_source.",
                      file=sys.stderr)
                return 2
            try:
                files, entry = _collect_bundle(args)
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            payload = {"kind": kind, "files": files}
            if entry:
                payload["entry"] = entry
            if args.remap:
                payload["remappings"] = args.remap
        else:
            try:
                source = _read_source(args.file[0])
            except OSError as exc:
                print(f"error: cannot read {args.file[0]}: "
                      f"{exc.strerror or exc}", file=sys.stderr)
                return 2
            if not source.strip():
                print("error: source is empty — nothing to scan.",
                      file=sys.stderr)
                return 2
            payload = {"kind": kind, "source": source}
    try:
        # handle_scan logs one line to stderr; keep CLI output clean
        # unless --verbose. The log never contains address/source.
        if args.verbose:
            result = app.handle_scan(payload)
        else:
            with contextlib.redirect_stderr(io.StringIO()):
                result = app.handle_scan(payload)
    except ValueError as exc:
        # Validation messages never echo the input back (key material).
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(format_human(result,
                           color=_use_color(args.no_color, sys.stdout),
                           max_findings=args.max_findings))
    return 0 if result.get("score") is not None else 3


def _positive_int(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"--max-findings must be a positive integer, got {value!r}")
    if number < 1:
        raise argparse.ArgumentTypeError(
            "--max-findings must be a positive integer (1 or more); "
            "omit it to show all findings")
    return number


def build_parser():
    parser = argparse.ArgumentParser(
        prog="habitscanner",
        description="HabitScanner CLI — paste a contract address or source "
                    "file, get risky patterns and a fix for each finding. "
                    "Pattern + structural scanner, not an audit.",
        epilog="Exit codes: 0 scored, 2 bad input, 3 unscored "
               "(not found / wrong paste / upstream failure).")
    parser.add_argument("--version", action="version",
                        version=f"HabitScanner {app.VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan an address or a source file")
    scan.add_argument("--kind", required=True, choices=sorted(ALL_KINDS),
                      help="scan kind (see: habitscanner kinds)")
    scan.add_argument("--address", help="contract address / account id")
    scan.add_argument("--chain", default="ethereum",
                      choices=sorted(app.CHAINS),
                      help="EVM chain for --kind evm (default: ethereum)")
    scan.add_argument("--file", action="append", default=None,
                      metavar="PATH",
                      help="source file for source kinds ('-' = "
                           "stdin); repeat for a multi-file bundle "
                           "(solidity/tron_source)")
    scan.add_argument("--dir", default=None, metavar="DIR",
                      help="scan every .sol file under DIR as a "
                           "bundle (sorted; hidden/node_modules/"
                           "build dirs skipped)")
    scan.add_argument("--entry", default=None, metavar="PATH",
                      help="bundle entry file (default: first "
                           "--file, else first file in --dir)")
    scan.add_argument("--remap", action="append", default=None,
                      metavar="PREFIX=PATH",
                      help="import remapping, e.g. "
                           "--remap @openzeppelin/=lib/oz/ "
                           "(repeatable)")
    scan.add_argument("--json", action="store_true",
                      help="machine-readable JSON output")
    scan.add_argument("--no-color", action="store_true",
                      help="disable ANSI colors (also: NO_COLOR env)")
    scan.add_argument("--max-findings", type=_positive_int, default=None,
                      metavar="N",
                      help="show at most N findings, N >= 1 (human output)")
    scan.add_argument("--verbose", action="store_true",
                      help="show the one-line scan log on stderr")
    scan.set_defaults(func=_cmd_scan)

    poc = sub.add_parser("poc", help="emit a Foundry fork PoC scaffold "
                         "for a finding id (local fork only)")
    poc.add_argument("--id", required=True, help="finding id, e.g. deep-unguarded-mint")
    poc.add_argument("--function", default=None, help="entrypoint name")
    poc.add_argument("--address", default=None, help="victim contract address")
    poc.add_argument("--chain", default="ethereum")
    poc.add_argument("--demo", action="store_true",
                     help="emit the self-contained vulnerable/safe demo pair")
    poc.set_defaults(func=_cmd_poc)

    cf = sub.add_parser("cockroach-fork", help="execute a cockroach/"
                        "Hermes attack plan locally with forge; L3 only "
                        "if exploit passes + negative control reverts")
    cf.add_argument("--demo", action="store_true",
                    help="run the seeded vulnerable/safe demo pair")
    cf.add_argument("--plan", default=None,
                    help="JSON attack-plan file (validated structure)")
    cf.add_argument("--source", default=None,
                    help="Solidity source file with the contracts")
    cf.add_argument("--mainnet-demo", action="store_true",
                    help="run historical Rubixi mainnet-fork demo "
                         "(local fork only, never broadcast)")
    cf.add_argument("--rpc", default=None,
                    help="read-only fork RPC URL (or env "
                         "HABITSCANNER_FORK_RPC)")
    cf.set_defaults(func=_cmd_cockroach_fork)

    cs = sub.add_parser("cockroach-solana", help="execute a "
                        "cockroach/Hermes Solana attack plan in "
                        "LiteSVM locally; L3 only if exploit passes "
                        "+ negative control fails (scaffold + honest "
                        "unavailable without cargo/built .so)")
    cs.add_argument("--demo", action="store_true",
                    help="seeded authority-not-signer demo plan")
    cs.add_argument("--plan", default=None,
                    help="JSON attack-plan file (validated structure)")
    cs.add_argument("--vulnerable-so", default=None,
                    help="built vulnerable program .so")
    cs.add_argument("--guarded-so", default=None,
                    help="built guarded program .so (negative control)")
    cs.set_defaults(func=_cmd_cockroach_solana)

    qs = sub.add_parser("quantum", help="Quantum Exposure Graph + "
                        "Q-Score for source (Solana default; "
                        "--dialect evm|xlayer|solidity|zcash|...) "
                        "(readiness only, separate from the "
                        "security score)")
    qs.add_argument("--dialect", default="solana",
                    choices=["solana", "move", "sui", "aptos", "ton", "near", "soroban", "stellar", "tron", "evm", "xlayer", "solidity", "zcash"],
                    help="source dialect (default solana)")
    qs.add_argument("--source", required=True,
                    help="source file ('-' = stdin); zcash also accepts a lone address")
    qs.add_argument("--json", action="store_true",
                    help="machine-readable JSON output")
    qs.add_argument("--no-color", action="store_true",
                    help="disable ANSI colors (also: NO_COLOR env)")
    qs.set_defaults(func=_cmd_quantum)

    cm = sub.add_parser("cockroach-move", help="Move cockroach plan "
                        "-> local sui/aptos move test; L3 only if "
                        "exploit passes + negative control fails "
                        "(scaffold + honest unavailable without CLI)")
    cm.add_argument("--demo", action="store_true",
                    help="Aptos vault demo (aptos CLI / "
                         "HABITSCANNER_APTOS_CLI)")
    cm.add_argument("--sui-demo", action="store_true",
                    help="Sui vault demo (sui CLI / "
                         "HABITSCANNER_SUI_CLI)")
    cm.add_argument("--plan", default=None)
    cm.add_argument("--package-dir", default=None)
    cm.set_defaults(func=_cmd_cockroach_move)


    ct = sub.add_parser("cockroach-ton", help="TON cockroach plan "
                        "-> local @ton/sandbox execution; L3 only if "
                        "exploit drains + guarded keeps + owner "
                        "control succeeds (scaffold + honest "
                        "unavailable without node/deps)")
    ct.add_argument("--demo", action="store_true")
    ct.add_argument("--plan", default=None)
    ct.set_defaults(func=_cmd_cockroach_ton)

    cn = sub.add_parser("cockroach-near", help="NEAR cockroach plan "
                        "-> local near-sdk unit execution; L3 only if "
                        "attacker drains + guarded rejects + owner "
                        "control succeeds (scaffold + honest "
                        "unavailable without cargo)")
    cn.add_argument("--demo", action="store_true")
    cn.add_argument("--plan", default=None)
    cn.set_defaults(func=_cmd_cockroach_near)

    cs = sub.add_parser("cockroach-soroban", help="Soroban cockroach "
                        "plan -> local soroban-sdk unit execution; "
                        "L3 only if attacker drains + guarded "
                        "rejects + owner control succeeds")
    cs.add_argument("--demo", action="store_true")
    cs.add_argument("--plan", default=None)
    cs.set_defaults(func=_cmd_cockroach_soroban)


    ct2 = sub.add_parser("cockroach-tron", help="Tron cockroach plan "
                        "-> local forge execution; L3 only if relay "
                        "drains + guarded rejects + owner control "
                        "succeeds")
    ct2.add_argument("--demo", action="store_true")
    ct2.add_argument("--plan", default=None)
    ct2.set_defaults(func=_cmd_cockroach_tron)

    kinds = sub.add_parser("kinds", help="list scan kinds and EVM chains")
    kinds.set_defaults(func=_cmd_kinds)

    version = sub.add_parser("version", help="print version")
    version.set_defaults(func=lambda _a: (print(f"HabitScanner {app.VERSION}"), 0)[1])
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
