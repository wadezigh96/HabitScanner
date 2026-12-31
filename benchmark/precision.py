#!/usr/bin/env python3
"""Phase-B noise/precision measurement over every seeded safe
control + corpus case in the repo. See docs/PRECISION.md for the
metric definition and the before/after table.

What is measured (fixed rosters, never post-suppression emissions):
- findings/scan and critical/high per scan on SAFE controls
  (benchmark safe halves + corpus/corpus103 safe cases). "Safe"
  means safe for the labelled class; a snippet may still contain a
  different real risk, so remaining safe crit/high are listed for
  adjudication, not auto-counted as false positives.
- the same on VULNERABLE cases (recall context: alias dedupe must
  shrink stacks, not detections).
- target-class TP/FN/FP/TN from each benchmark's own run().

Anti-gaming: rosters are the full seeded lists; suppressing a
detector everywhere scores recall 0 in its benchmark and shows up
as vulnerable scans losing crit/high here. Quantum exposure
findings are by-design reporting, counted separately in the doc.

Usage: python3 benchmark/precision.py [--json]
"""
import json
import os
import sys
from collections import Counter, defaultdict

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import app  # noqa: E402

# benchmark/benchmark.py is shadowed by the benchmark package
# __init__; load it by path.
import importlib.util as _ilu  # noqa: E402
_spec = _ilu.spec_from_file_location(
    "bench_sol", os.path.join(os.path.dirname(__file__),
                              "benchmark.py"))
bench_sol = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(bench_sol)
import evm_zcash_benchmark  # noqa: E402
import move_benchmark  # noqa: E402
import near_benchmark  # noqa: E402
import quantum_benchmark  # noqa: E402
import quantum_solana  # noqa: E402
import rust_benchmark  # noqa: E402
import soroban_benchmark  # noqa: E402
import test_corpus  # noqa: E402
import test_corpus103  # noqa: E402
import ton_benchmark  # noqa: E402
import tron_benchmark  # noqa: E402


def collect():
    """Rows: (set, name, 'safe'|'vuln', findings)."""
    rows = []

    def add(s, name, label, result):
        rows.append((s, name, label, result["findings"]))

    for cls, name, vuln, src in bench_sol.SAMPLES:
        add("benchmark.py", f"{cls}/{name}",
            "vuln" if vuln else "safe", app.scan_solidity(src))
    for s, pairs, scan in (
            ("rust", rust_benchmark.PAIRS, app.scan_rust),
            ("move", move_benchmark.PAIRS, app.scan_move),
            ("near", near_benchmark.PAIRS, app.scan_near_source),
            ("soroban", soroban_benchmark.PAIRS,
             app.scan_soroban_source),
            ("ton", ton_benchmark.PAIRS, app.scan_ton_source),
            ("tron", tron_benchmark.PAIRS, app.scan_tron_source)):
        for name, _fid, vuln, safe in pairs:
            add(s, name, "vuln", scan(vuln))
            add(s, name, "safe", scan(safe))
    for name, _fid, vuln, safe, _scan in evm_zcash_benchmark.PAIRS:
        fn = (app.scan_zcash_source if name.startswith("zec-")
              else app.scan_solidity)
        add("evm_zcash", name, "vuln", fn(vuln))
        add("evm_zcash", name, "safe", fn(safe))
    for cls, _fid, exposed, safe, credit in quantum_benchmark.PAIRS:
        # Credit pairs are inverted: the "safe" sample must earn the
        # credit, the exposed sample must not.
        add("quantum-solana", cls, "safe" if credit else "vuln",
            quantum_solana.scan_quantum(exposed))
        add("quantum-solana", cls, "vuln" if credit else "safe",
            quantum_solana.scan_quantum(safe))
    for name, kind, src, _wants in test_corpus.VULN:
        add("corpus", name, "vuln",
            app.handle_scan({"kind": kind, "source": src}))
    for name, kind, src in test_corpus.SAFE:
        add("corpus", name, "safe",
            app.handle_scan({"kind": kind, "source": src}))
    for name, _lang, kind, src, _exp in test_corpus103.VULN:
        add("corpus103", name, "vuln",
            app.handle_scan({"kind": kind, "source": src}))
    for name, _lang, kind, src in test_corpus103.SAFE:
        add("corpus103", name, "safe",
            app.handle_scan({"kind": kind, "source": src}))
    return rows


def stats(sel):
    n = len(sel)
    tot = sum(len(r[3]) for r in sel)
    ch = sum(sum(1 for f in r[3]
                 if f["severity"] in ("critical", "high"))
             for r in sel)
    return {
        "scans": n,
        "findings": tot,
        "findings_per_scan": round(tot / n, 3) if n else 0,
        "crit_high": ch,
        "crit_high_per_scan": round(ch / n, 3) if n else 0,
        "scans_with_crit_high": sum(
            1 for r in sel if any(
                f["severity"] in ("critical", "high") for f in r[3])),
        "medium": sum(sum(1 for f in r[3]
                          if f["severity"] == "medium") for r in sel),
        "low_info": sum(sum(1 for f in r[3]
                            if f["severity"] in ("low", "info"))
                        for r in sel),
        "scans_with_any_finding": sum(1 for r in sel if r[3]),
    }


def run():
    rows = collect()
    out = {}
    for label in ("safe", "vuln"):
        sel = [r for r in rows if r[2] == label]
        by_set = defaultdict(list)
        for r in sel:
            by_set[r[0]].append(r)
        out[label] = stats(sel)
        out[label + "_by_set"] = {s: stats(by_set[s])
                                  for s in sorted(by_set)}
    out["safe_crit_high_detail"] = [
        {"set": s, "case": name,
         "findings": [[f["id"], f["severity"]]
                      for f in fs
                      if f["severity"] in ("critical", "high")]}
        for s, name, label, fs in rows if label == "safe" and any(
            f["severity"] in ("critical", "high") for f in fs)]
    out["safe_finding_ids"] = [
        [f"{fid}:{sev}", n] for (fid, sev), n in Counter(
            (f["id"], f["severity"])
            for _s, _n, label, fs in rows if label == "safe"
            for f in fs).most_common()]
    out["target_class"] = {
        "benchmark.py": bench_sol.run()["total"],
        "rust": {k: rust_benchmark.run()[k]
                 for k in ("TP", "FN", "FP", "TN")},
        "move": {k: move_benchmark.run()[k]
                 for k in ("TP", "FN", "FP", "TN")},
        "near": {k: near_benchmark.run()[k]
                 for k in ("TP", "FN", "FP", "TN")},
        "soroban": {k: soroban_benchmark.run()[k]
                    for k in ("TP", "FN", "FP", "TN")},
        "ton": {k: ton_benchmark.run()[k]
                for k in ("TP", "FN", "FP", "TN")},
        "tron": {k: tron_benchmark.run()[k]
                 for k in ("TP", "FN", "FP", "TN")},
        "evm_zcash": {k: evm_zcash_benchmark.run()[k]
                      for k in ("TP", "FN", "FP", "TN")},
        "quantum": {k: quantum_benchmark.run()[k]
                    for k in ("TP", "FN", "FP", "TN")},
    }
    return out


if __name__ == "__main__":
    result = run()
    if "--json" in sys.argv:
        print(json.dumps(result, indent=2))
    else:
        for label in ("safe", "vuln"):
            print(label.upper(), json.dumps(result[label]))
            for s, st in result[label + "_by_set"].items():
                print(" ", s, json.dumps(st))
        print("\nSAFE crit/high (adjudicate; safe = safe for the "
              "labelled class):")
        for row in result["safe_crit_high_detail"]:
            print(" ", row["set"], row["case"], row["findings"])
        print("\nTARGET-CLASS", json.dumps(result["target_class"]))
