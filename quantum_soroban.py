#!/usr/bin/env python3
"""Quantum Exposure Graph + Q-Score for Soroban/Stellar source.

Phase 13. Stellar authority is Ed25519 account keys (thresholds /
multisig signers) behind Address.require_auth; a contract address
(C...) has no key and is safe by construction, like a PDA. SAC
issuer/admin, upgrade wasm, mint/freeze/clawback held by one
account key are the exposure. Readiness only, Q-Score separate,
never quantum-proof. Unguarded upgrade / fake require_auth on a
parameter and hash truncation <128 are present-day.
"""
import re

import quantum_pq

STATUS_LINE = ("Quantum-readiness only; no CRQC exists today; not an "
               "active vulnerability — except unguarded upgrade / "
               "fake require_auth (anyone today) and hash "
               "truncation <128-bit in a PQ construction.")
DISCLAIMER = ("Q-Score is a quantum-exposure class from source "
              "patterns (L1), separate from the security score. It "
              "does not prove safety against a future CRQC, and "
              "source cannot show live account signer thresholds — "
              "scan the Stellar account for signers/thresholds. "
              "Pattern scanner, not an audit.")
DEDUCTIONS = {"upgrade": 40, "admin_key": 30, "issuer": 25,
              "unguarded_upgrade": 40, "fake_auth": 35,
              "curve_value": 20, "truncation_lt128": 25,
              "truncation_lt192": 10, "hndl": 15}
CREDITS = {"contract_holder": 20, "multisig": 10, "pq_ready": 15,
           "timelock": 10, "immutable": 20}
ACTIVE_CAP = 49


def _strip(src):
    return re.sub(r"//[^\n]*|/\*.*?\*/",
                  lambda m: " " * len(m.group(0)), src or "",
                  flags=re.S)


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_quantum_soroban(source):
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

    multisig = bool(re.search(
        r"multisig|multi_sig|threshold|signers|weighted.*signer",
        text, re.I))
    timelock = bool(re.search(r"timelock|time_lock|delay.*ledger",
                              text, re.I))
    pq = bool(re.search(r"ml_dsa|mldsa|falcon|slh_dsa|winternitz|"
                        r"\bwots\b|post_quantum|xmss|hash_based|"
                        r"keccak256.*sign|sign.*keccak256", text, re.I))
    contract_holder = bool(re.search(
        r"current_contract_address|contract.*require_auth|"
        r"admin.*current_contract", text))
    stored_auth = bool(re.search(
        r"storage\(\)\.(instance|persistent)\(\)[^;]{0,200}"
        r"require_auth|admin\.require_auth|stored.*require_auth",
        text, re.S))
    holder = ("multisig/threshold account keys (Ed25519)" if multisig
              else "single account key (Ed25519)")
    node("holder", "key", holder)

    # upgrade wasm path
    m = re.search(r"update_current_contract_wasm|pub\s+fn\s+upgrade",
                  text)
    if m:
        node("upgrade", "authority", "upgrade wasm")
        if "require_auth" in text:
            edge("holder", "upgrade", "admin require_auth")
            add("quantum-soroban-upgrade-single-key",
                "Upgrade wasm held by curve-key account",
                "high", "readiness", m.start(),
                "CRQC recovery of the admin account key yields "
                "update_current_contract_wasm = arbitrary logic "
                "over all state/funds.",
                "Multisig threshold admin + timelock, or remove "
                "upgrade for immutability; plan PQ signer migration.",
                f"{holder} -> upgrade wasm -> contract code",
                DEDUCTIONS["upgrade"], "holder")
        else:
            edge("anyone", "upgrade", "unguarded upgrade today")
            add("quantum-soroban-unguarded-upgrade",
                "Upgrade wasm without require_auth — anyone today",
                "critical", "active", m.start(),
                "No require_auth visible anywhere: upgrade may be "
                "permissionless right now, quantum or not.",
                "Stored admin.require_auth() before "
                "update_current_contract_wasm, or remove upgrade.",
                "anyone -> upgrade wasm -> contract code",
                DEDUCTIONS["unguarded_upgrade"], "anyone")
    # fake require_auth on parameter
    m = re.search(r"pub\s+fn\s+\w+\s*\(([^)]*)\)[^{]*\{([^}]*)\}",
                  text, re.S)
    fake = None
    for fm in re.finditer(
            r"pub\s+fn\s+(\w+)\s*\(([^)]*)\)\s*(?:->[^{]*)?\{",
            text):
        params = re.findall(r"(\w+)\s*:\s*Address", fm.group(2))
        body = text[fm.end():fm.end() + 1500]
        for p in params:
            if re.search(rf"\b{p}\.require_auth\(\)", body) and \
                    not re.search(rf"==\s*{p}\b|{p}\s*==", body):
                fake = (fm, p)
                break
        if fake:
            break
    if fake:
        fm, p = fake
        edge("anyone", "admin", "fake require_auth today")
        add("quantum-soroban-fake-require-auth",
            f"require_auth on caller-supplied '{p}' — anyone today",
            "critical", "active", fm.start(),
            "require_auth authenticates the parameter address, "
            "which the caller chooses; it binds nobody. Present-"
            "day takeover, no quantum needed.",
            "Load stored admin from instance storage and call "
            "require_auth on that, or compare param == stored.",
            "anyone -> fake require_auth -> privileged fn",
            DEDUCTIONS["fake_auth"], "anyone")
    # admin stored gating value
    m = re.search(r"DataKey::(Admin|Owner|Authority)|admin\s*:\s*Address",
                  text)
    if m and not contract_holder:
        node("admin", "authority", "admin-gated methods")
        edge("holder", "admin", "admin require_auth")
        add("quantum-soroban-admin-single-key",
            "Admin authority is a single curve-key account",
            "high", "readiness", m.start(),
            "CRQC recovery of the admin account key passes every "
            "require_auth in this contract.",
            "Multisig threshold admin, split privileges, "
            "timelock; PQ migration path for admin account.",
            f"{holder} -> require_auth -> privileged methods",
            DEDUCTIONS["admin_key"], "holder")
    # SAC issuer mint/freeze/clawback
    m = re.search(r"clawback|set_authorized|freeze|mint\s*\(",
                  text, re.I)
    if m and re.search(r"issuer|admin|require_auth", text, re.I):
        add("quantum-soroban-issuer-controls",
            "Issuer/admin mint-freeze-clawback held by curve key",
            "medium", "readiness", m.start(),
            "Recovered issuer/admin key mints, freezes or claws "
            "back the asset supply.",
            "Multisig issuer, disable clawback/revocable flags "
            "if not needed, publish flag state.",
            f"{holder} -> issuer controls -> asset supply",
            DEDUCTIONS["issuer"], "holder")
    # ed25519 verify gating value (custom account / signed msgs)
    m = re.search(r"ed25519_verify|__check_auth|verify_signature",
                  text, re.I)
    if m and re.search(r"transfer|withdraw|mint|execute|auth",
                       text[m.start():m.start() + 1500], re.I):
        add("quantum-soroban-curve-verify-value",
            "Curve signature verification gates value/authority",
            "medium", "readiness", m.start(),
            "Shor breaks Ed25519; forged signatures would "
            "authorize value movement or account auth.",
            "Add hash-based/PQ verification path; nonce + "
            "expiry + domain binding meanwhile.",
            "forged curve sig -> value gate",
            DEDUCTIONS["curve_value"], "curve")
    m = re.search(r"winternitz|\bwots\b", text, re.I)
    if m and re.search(r"reuse|same_key|sign_twice", text, re.I):
        add("quantum-soroban-wots-reuse",
            "Winternitz one-time key may be reused",
            "critical", "active", m.start(),
            "WOTS keys are one-time: second signature leaks "
            "preimages, forgery today.",
            "Enforce one signature per WOTS key; rotate on use.",
            "reused WOTS key -> forged PQ signature",
            DEDUCTIONS["truncation_lt128"], "wots")
    for m in re.finditer(r"(?:hash|digest|wots|winternitz|xmss|pq)"
                         r"\w*\s*(?:\[|::|\(|\s){0,3}\s*(\d{2,3})\s*"
                         r"(?:bit|byte|\])", text, re.I):
        bits = int(m.group(1))
        if bits <= 32:
            bits *= 8
        if bits < 128:
            add("quantum-soroban-hash-truncation",
                f"PQ hash truncated to {bits} bits (<128)",
                "high", "active", m.start(),
                "Below 128-bit post-Grover security.",
                "Use >=256-bit hash output (Keccak-256/SHA-256).",
                "truncated hash -> forgeable PQ proof",
                DEDUCTIONS["truncation_lt128"], "trunc")
            break
        if bits < 192:
            add("quantum-soroban-hash-truncation",
                f"PQ hash truncated to {bits} bits (<192)",
                "medium", "readiness", m.start(),
                "Thin margin after Grover.",
                "Use 256-bit hash output.",
                "truncated hash -> reduced PQ margin",
                DEDUCTIONS["truncation_lt192"], "trunc")
            break
    m = re.search(r"encrypted.*on.?chain|store.*ciphertext|"
                  r"sealed.*secret", text, re.I)
    if m:
        add("quantum-soroban-hndl-encrypted-onchain",
            "Encrypted secret stored on-chain (harvest-now)",
            "medium", "readiness", m.start(),
            "Ciphertext public forever; future CRQC decrypts.",
            "Commit hashes only, never decryptable secrets.",
            "public ciphertext -> future decryption",
            DEDUCTIONS["hndl"], "hndl")
    exposed = any(d["points"] for d in deductions)
    if exposed and not pq:
        add("quantum-soroban-no-migration-path",
            "No PQ migration path visible in source",
            "low", "readiness", 0,
            "No hash-based/PQ verify or signer-rotation hook.",
            "Add admin rotation + PQ verify path now.",
            "exposure with no exit", 0, "migration")
    if contract_holder:
        credits.append({"label": "Contract-address authority",
                        "points": CREDITS["contract_holder"],
                        "why": "C... address has no key to recover"})
    if not re.search(r"update_current_contract_wasm|pub\s+fn\s+upgrade",
                     text) and exposed:
        credits.append({"label": "No upgrade path in source",
                        "points": CREDITS["immutable"],
                        "why": "code cannot be replaced by recovered key"})
    if multisig:
        credits.append({"label": "Multisig/threshold admin",
                        "points": CREDITS["multisig"],
                        "why": "delays recovery; signers still curve keys"})
    if timelock:
        credits.append({"label": "Timelock on privileged path",
                        "points": CREDITS["timelock"],
                        "why": "recovery != instant takeover"})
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
        "kind": "quantum-soroban", "dialect": "soroban",
        "q_score": score, "grade": grade,
        "grade_label": {"A": "low exposure", "B": "moderate",
                        "C": "elevated", "D": "high",
                        "F": "critical exposure"}[grade],
        "status_line": STATUS_LINE, "disclaimer": DISCLAIMER,
        "findings": findings, "deductions": deductions,
        "credits": credits, "active_high_cap_applied": capped,
        "exposure_graph": {"nodes": nodes, "edges": edges},
    }, source, "soroban")
