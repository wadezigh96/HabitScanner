#!/usr/bin/env python3
"""Quantum Exposure Graph + Q-Score for TON (Tact/FunC) source.

Phase 11. TON variant of quantum_solana/quantum_move: scores what
future CRQC key-recovery buys over the authority topology. TON
accounts are contracts; authority is the admin/owner address whose
wallet key (Ed25519 today) signs internal messages, plus set_code
upgrade and jetton admin/mint. A burned admin (addr_none) or no
set_code path removes that authority entirely. Readiness only,
Q-Score separate, never claims quantum-proof. Unguarded set_code /
admin change and WOTS/hash truncation <128 are present-day.
"""
import re

import quantum_pq

STATUS_LINE = ("Quantum-readiness only; no CRQC exists today; not an "
               "active vulnerability — except unguarded upgrade/admin "
               "paths (anyone today) and hash truncation <128-bit in "
               "a PQ construction.")
DISCLAIMER = ("Q-Score is a quantum-exposure class from source "
              "patterns (L1), separate from the security score. It "
              "does not prove safety against a future CRQC, and "
              "source cannot show who actually holds the admin key "
              "on-chain — check the admin address. Pattern scanner, "
              "not an audit.")
DEDUCTIONS = {"upgrade": 40, "jetton_admin": 30, "admin_key": 25,
              "unguarded_upgrade": 40, "unguarded_admin": 35,
              "curve_value": 20, "truncation_lt128": 25,
              "truncation_lt192": 10, "hndl": 15}
CREDITS = {"immutable": 20, "admin_burned": 20, "multisig": 10,
           "pq_ready": 15, "timelock": 10}
ACTIVE_CAP = 49


def _strip(src):
    src = re.sub(r"//[^\n]*|/\*.*?\*/|;;[^\n]*",
                 lambda m: " " * len(m.group(0)), src or "", flags=re.S)
    return src


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_quantum_ton(source):
    src = source or ""
    if not src.strip():
        raise ValueError("source is empty")
    text = _strip(src)
    lines = src.splitlines()
    findings, nodes, edges, deductions, credits = [], [], [], [], []
    seen_nodes = set()

    def node(nid, kind, label):
        if nid not in seen_nodes:
            seen_nodes.add(nid)
            nodes.append({"id": nid, "kind": kind, "label": label})

    def edge(a, b, rel):
        e = {"from": a, "to": b, "relation": rel}
        if e not in edges:
            edges.append(e)

    def add(fid, title, sev, qsev, pos, why, fix, path, deduct=None,
            group=None):
        ln = _line(text, pos) if pos is not None else None
        findings.append({
            "id": fid, "title": title, "severity": sev,
            "quantum_severity": qsev, "category": "quantum-readiness",
            "evidence_tier": "L1", "line": ln,
            "evidence": lines[ln - 1].strip()[:200] if ln else "",
            "why": why, "fix": fix, "exposure_path": path})
        if deduct:
            deductions.append({"label": title, "points": deduct,
                               "group": group or fid, "applied": deduct})

    multisig = bool(re.search(r"multisig|multi_sig|threshold\s*[:=]\s*[2-9]",
                              text, re.I))
    timelock = bool(re.search(r"timelock|time_lock|delay\s*[:=]\s*\d{4,}",
                              text, re.I))
    pq = bool(re.search(r"ml_dsa|mldsa|falcon|slh_dsa|winternitz|"
                        r"\bwots\b|post_quantum|pq_registry|xmss|"
                        r"hash_based|keccak256.*sign|sign.*keccak256",
                        text, re.I))
    admin_burned = bool(re.search(
        r"admin\w*\s*[:=]\s*(addr_none|none|0)\b|burn\w*_admin|"
        r"renounce", text, re.I))
    sender_check = bool(re.search(
        r"ctx\.sender\s*==|sender\s*\(\s*\)\s*==|equal_slices\s*\([^)]*sender|"
        r"require\s*\([^)]*sender|throw_unless\s*\([^;]*sender",
        text))
    holder = "multisig signers (Ed25519 keys)" if multisig else \
        "single admin wallet key (Ed25519)"
    node("holder", "key", holder)

    # upgrade path
    m = re.search(r"\bset_code\s*\(|nativeSetCode\s*\(", text)
    if m:
        node("upgrade", "authority", "set_code upgrade")
        if sender_check:
            edge("holder", "upgrade", "admin can set_code")
            add("quantum-ton-upgrade-single-key",
                "set_code upgrade held by Ed25519 admin key",
                "high", "readiness", m.start(),
                "CRQC recovery of the admin wallet key yields "
                "set_code = arbitrary logic over all funds/state.",
                "Multisig + timelock upgrades, or remove set_code "
                "for immutable logic; plan PQ admin migration.",
                f"{holder} -> set_code -> contract code",
                DEDUCTIONS["upgrade"], "holder")
        else:
            edge("anyone", "upgrade", "unguarded set_code today")
            add("quantum-ton-unguarded-upgrade",
                "set_code without sender check — anyone today",
                "critical", "active", m.start(),
                "No sender equality check is visible: the upgrade "
                "path may be permissionless right now, quantum or not.",
                "Gate set_code behind multisig admin + timelock, "
                "or remove it.",
                "anyone -> set_code -> contract code",
                DEDUCTIONS["unguarded_upgrade"], "anyone")
    # jetton admin / mint
    m = re.search(r"op::mint|receive\s*\([^)]*\bMint\b|change_admin|"
                  r"ChangeAdmin|jetton.*admin|admin.*jetton", text, re.I)
    if m and not admin_burned:
        node("jetton", "authority", "jetton admin/mint")
        edge("holder", "jetton", "jetton admin key")
        add("quantum-ton-jetton-admin-single-key",
            "Jetton admin/mint held by Ed25519 key",
            "high", "readiness", m.start(),
            "Recovered admin key mints and can change the admin; "
            "supply integrity rests on one curve key.",
            "Multisig jetton admin, supply cap, or burn admin "
            "(addr_none) for fixed supply.",
            f"{holder} -> jetton admin -> supply",
            DEDUCTIONS["jetton_admin"], "holder")
    # generic admin/owner authority gating value
    m = re.search(r"\b(owner|admin)\s*:\s*Address|owner_address|"
                  r"admin_address", text)
    if m and not admin_burned and not any(
            f["id"] in ("quantum-ton-upgrade-single-key",
                        "quantum-ton-jetton-admin-single-key")
            for f in findings):
        node("admin", "authority", "admin-gated handlers")
        edge("holder", "admin", "admin address check")
        add("quantum-ton-admin-single-key",
            "Admin authority is a single Ed25519 wallet key",
            "medium", "readiness", m.start(),
            "CRQC recovery of the admin key passes every sender "
            "check in this contract.",
            "Multisig admin; split privileges; PQ migration path "
            "for the admin wallet.",
            f"{holder} -> sender checks -> privileged handlers",
            DEDUCTIONS["admin_key"], "holder")
    # Ed25519 signature verification gating value (external msgs)
    m = re.search(r"check_signature|check_data_signature|"
                  r"ed25519", text, re.I)
    if m and re.search(r"send|withdraw|transfer|mint|accept_message",
                       text[m.start():m.start() + 1500], re.I):
        add("quantum-ton-ed25519-value",
            "Ed25519 signature gates value movement",
            "medium", "readiness", m.start(),
            "Shor breaks Ed25519; forged external-message "
            "signatures would authorize value movement.",
            "Add hash-based/PQ verification path; seqno + expiry "
            "on every signed message meanwhile.",
            "forged Ed25519 sig -> value gate",
            DEDUCTIONS["curve_value"], "curve")
    # WOTS one-time key reuse — present-day if visible
    m = re.search(r"winternitz|\bwots\b", text, re.I)
    if m and re.search(r"reuse|same_key|sign_twice|counter\s*==\s*0",
                       text, re.I):
        add("quantum-ton-wots-reuse",
            "Winternitz one-time key may be reused",
            "critical", "active", m.start(),
            "WOTS keys are one-time: a second signature leaks "
            "preimages and enables forgery today.",
            "Enforce one signature per WOTS key; rotate on use.",
            "reused WOTS key -> forged PQ signature",
            DEDUCTIONS["truncation_lt128"], "wots")
    # hash truncation in PQ context
    for m in re.finditer(r"(?:hash|digest|wots|winternitz|xmss|pq)"
                         r"\w*\s*(?:\[|::|\(|\s){0,3}\s*(\d{2,3})\s*"
                         r"(?:bit|byte|\])", text, re.I):
        bits = int(m.group(1))
        if bits <= 32:
            bits *= 8
        if bits < 128:
            add("quantum-ton-hash-truncation",
                f"PQ hash truncated to {bits} bits (<128)",
                "high", "active", m.start(),
                "Below 128-bit post-Grover security; present-day "
                "flaw in the PQ construction.",
                "Use >=256-bit hash output (Keccak-256/SHA-256).",
                "truncated hash -> forgeable PQ proof",
                DEDUCTIONS["truncation_lt128"], "trunc")
            break
        if bits < 192:
            add("quantum-ton-hash-truncation",
                f"PQ hash truncated to {bits} bits (<192)",
                "medium", "readiness", m.start(),
                "Thin margin after Grover.",
                "Use 256-bit hash output.",
                "truncated hash -> reduced PQ margin",
                DEDUCTIONS["truncation_lt192"], "trunc")
            break
    m = re.search(r"encrypted.*on.?chain|store.*ciphertext|"
                  r"sealed.*secret|private_key.*store", text, re.I)
    if m:
        add("quantum-ton-hndl-encrypted-onchain",
            "Encrypted secret stored on-chain (harvest-now)",
            "medium", "readiness", m.start(),
            "Ciphertext is public forever; future CRQC decrypts "
            "retroactively.",
            "Never store decryptable secrets on-chain; commit "
            "hashes only.",
            "public ciphertext -> future decryption",
            DEDUCTIONS["hndl"], "hndl")
    exposed = any(d["points"] for d in deductions)
    if exposed and not pq and not admin_burned:
        add("quantum-ton-no-migration-path",
            "No PQ migration path visible in source",
            "low", "readiness", 0,
            "No hash-based/PQ verify or admin-rotation hook; "
            "migration would be a breaking change later.",
            "Add admin rotation + PQ verify path now, while cheap.",
            "exposure with no exit", 0, "migration")
    if not re.search(r"\bset_code\s*\(|nativeSetCode\s*\(", text):
        credits.append({"label": "No set_code upgrade path",
                        "points": CREDITS["immutable"],
                        "why": "logic cannot be replaced by a recovered key"})
    if admin_burned:
        credits.append({"label": "Admin burned / renounced",
                        "points": CREDITS["admin_burned"],
                        "why": "no admin key left to recover"})
    if multisig:
        credits.append({"label": "Multisig admin",
                        "points": CREDITS["multisig"],
                        "why": "delays recovery; signers still Ed25519"})
    if timelock:
        credits.append({"label": "Timelock on privileged path",
                        "points": CREDITS["timelock"],
                        "why": "recovery does not equal instant takeover"})
    if pq:
        credits.append({"label": "PQ/hash-based path present",
                        "points": CREDITS["pq_ready"],
                        "why": "migration hook exists in source"})
    by_group = {}
    for d in deductions:
        by_group.setdefault(d["group"], []).append(d)
    for group, ds in by_group.items():
        top = max(x["points"] for x in ds)
        applied_once = False
        for d in ds:
            if d["points"] == top and not applied_once:
                d["applied"] = top
                applied_once = True
            elif group == "holder":
                d["applied"] = 0
                d["note"] = "same holder key as max deduction"
            else:
                d["applied"] = d["points"]
    score = 100 - sum(d["applied"] for d in deductions) \
        + sum(c["points"] for c in credits)
    active = any(f["quantum_severity"] == "active" for f in findings)
    capped = active and score > ACTIVE_CAP
    if capped:
        score = ACTIVE_CAP
    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 75 else \
        "C" if score >= 60 else "D" if score >= 40 else "F"
    return quantum_pq.enrich({
        "kind": "quantum-ton", "dialect": "ton",
        "q_score": score, "grade": grade,
        "grade_label": {"A": "low exposure", "B": "moderate",
                        "C": "elevated", "D": "high",
                        "F": "critical exposure"}[grade],
        "status_line": STATUS_LINE, "disclaimer": DISCLAIMER,
        "findings": findings, "deductions": deductions,
        "credits": credits, "active_high_cap_applied": capped,
        "exposure_graph": {"nodes": nodes, "edges": edges},
    }, source, "ton")
