#!/usr/bin/env python3
"""Quantum Exposure Graph + Q-Score for NEAR (near-sdk) source.

Phase 12. NEAR variant of quantum_solana/quantum_move/quantum_ton:
scores what future CRQC key-recovery buys over the authority
topology. NEAR authority is account keys: a full-access key
(Ed25519/secp256k1 today) can redeploy code and drain the
account; owner fields checked against predecessor are only as
strong as the owner account's keys. A locked contract (no
full-access keys), DAO/multisig owner, or assert_self-only
self-calls remove whole paths. Readiness only, Q-Score separate,
never claims quantum-proof. Unguarded migrate/deploy and
hash truncation <128 are present-day.
"""
import re

import quantum_pq

STATUS_LINE = ("Quantum-readiness only; no CRQC exists today; not an "
               "active vulnerability — except unguarded migrate/"
               "deploy paths (anyone today) and hash truncation "
               "<128-bit in a PQ construction.")
DISCLAIMER = ("Q-Score is a quantum-exposure class from source "
              "patterns (L1), separate from the security score. It "
              "does not prove safety against a future CRQC, and "
              "source cannot show the account's live access keys — "
              "scan the account address for full-access keys. "
              "Pattern scanner, not an audit.")
DEDUCTIONS = {"upgrade": 40, "owner_key": 30, "admin_key": 25,
              "unguarded_upgrade": 40, "unguarded_admin": 35,
              "curve_value": 20, "truncation_lt128": 25,
              "truncation_lt192": 10, "hndl": 15}
CREDITS = {"locked": 20, "self_only": 15, "multisig": 10,
           "pq_ready": 15, "timelock": 10}
ACTIVE_CAP = 49


def _strip(src):
    src = re.sub(r"//[^\n]*|/\*.*?\*/",
                 lambda m: " " * len(m.group(0)), src or "", flags=re.S)
    return src


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_quantum_near(source):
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
        r"multisig|multi_sig|sputnik|dao|threshold\s*[:=]\s*[2-9]",
        text, re.I))
    timelock = bool(re.search(r"timelock|time_lock|delay\s*[:=]\s*\d{4,}",
                              text, re.I))
    pq = bool(re.search(r"ml_dsa|mldsa|falcon|slh_dsa|winternitz|"
                        r"\bwots\b|post_quantum|pq_registry|xmss|"
                        r"hash_based|keccak256.*sign|sign.*keccak256",
                        text, re.I))
    locked = bool(re.search(
        r"locked_contract|no_full_access|delete.*full.?access|"
        r"renounce|owner\s*[:=]\s*None", text, re.I))
    pred_check = bool(re.search(
        r"predecessor_account_id\(\)\s*==|assert_eq!\s*\([^;]*predecessor|"
        r"assert_owner|only_owner|require_owner|assert_self",
        text))
    self_only = bool(re.search(r"assert_self|#\[private\]", text))
    holder = "DAO/multisig owner keys (Ed25519)" if multisig else \
        "single owner account key (Ed25519/secp256k1)"
    node("holder", "key", holder)

    # upgrade / migrate / deploy path
    m = re.search(r"pub\s+fn\s+(migrate|upgrade\w*)\s*\(|"
                  r"deploy_contract\s*\(|Promise::new\([^)]*\)"
                  r"\s*\.deploy_contract", text)
    if m:
        node("upgrade", "authority", "migrate/deploy upgrade")
        if pred_check or self_only:
            edge("holder", "upgrade", "owner/self can migrate")
            add("quantum-near-upgrade-single-key",
                "Migrate/deploy upgrade held by curve-key account",
                "high", "readiness", m.start(),
                "CRQC recovery of the owner/full-access key yields "
                "redeploy = arbitrary logic over all funds/state. "
                "On NEAR a full-access key alone already redeploys; "
                "source cannot show whether keys were deleted.",
                "Lock the contract (delete full-access keys) if no "
                "upgrades are needed, else DAO/multisig owner + "
                "timelock; plan PQ key migration.",
                f"{holder} -> migrate/deploy -> contract code",
                DEDUCTIONS["upgrade"], "holder")
        else:
            edge("anyone", "upgrade", "unguarded migrate today")
            add("quantum-near-unguarded-upgrade",
                "Migrate/deploy without predecessor/self check — "
                "anyone today",
                "critical", "active", m.start(),
                "No predecessor or assert_self check is visible: "
                "the migration path may be permissionless right "
                "now, quantum or not.",
                "Gate migrate behind #[private]/assert_self or DAO "
                "owner + timelock, or remove it.",
                "anyone -> migrate/deploy -> contract code",
                DEDUCTIONS["unguarded_upgrade"], "anyone")
    # owner field gating value
    m = re.search(r"\b(owner|admin)\s*:\s*AccountId", text)
    if m and not locked:
        node("owner", "authority", "owner-gated methods")
        edge("holder", "owner", "predecessor == owner check")
        add("quantum-near-owner-single-key",
            "Owner authority is a single curve-key account",
            "high", "readiness", m.start(),
            "CRQC recovery of the owner account key passes every "
            "predecessor check in this contract; full-access keys "
            "also redeploy code outright.",
            "DAO/multisig owner, split privileges, delete "
            "full-access keys when upgrades end; PQ migration path "
            "for the owner account.",
            f"{holder} -> predecessor checks -> privileged methods",
            DEDUCTIONS["owner_key"], "holder")
    # signer-based auth: tx originator key gates value
    m = re.search(r"signer_account_id|signer_account_pk", text)
    if m and re.search(r"transfer|withdraw|mint|assert|==",
                       text[m.start():m.start() + 1200], re.I):
        add("quantum-near-signer-value",
            "Signer (tx originator) key gates value/authority",
            "medium", "readiness", m.start(),
            "Signer auth is already a confused-deputy risk today; "
            "CRQC recovery of that key also forges the originator "
            "identity across cross-contract calls.",
            "Authorize on predecessor_account_id against stored "
            "owner; add hash-based/PQ path for high-value gates.",
            "recovered signer key -> value gate",
            DEDUCTIONS["curve_value"], "curve")
    # ed25519/secp256k1 verify gating value (meta-tx / signed msgs)
    m = re.search(r"ed25519_verify|secp256k1_recover|verify_signature",
                  text, re.I)
    if m and re.search(r"transfer|withdraw|mint|execute|relay",
                       text[m.start():m.start() + 1500], re.I):
        add("quantum-near-curve-verify-value",
            "Curve signature verification gates value movement",
            "medium", "readiness", m.start(),
            "Shor breaks Ed25519/secp256k1; forged signatures "
            "would authorize value movement (meta-transactions, "
            "relayed intents).",
            "Add hash-based/PQ verification path; nonce + expiry "
            "on every signed message meanwhile.",
            "forged curve sig -> value gate",
            DEDUCTIONS["curve_value"], "curve")
    # WOTS one-time key reuse — present-day if visible
    m = re.search(r"winternitz|\bwots\b", text, re.I)
    if m and re.search(r"reuse|same_key|sign_twice|counter\s*==\s*0",
                       text, re.I):
        add("quantum-near-wots-reuse",
            "Winternitz one-time key may be reused",
            "critical", "active", m.start(),
            "WOTS keys are one-time: a second signature leaks "
            "preimages and enables forgery today.",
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
            add("quantum-near-hash-truncation",
                f"PQ hash truncated to {bits} bits (<128)",
                "high", "active", m.start(),
                "Below 128-bit post-Grover security; present-day "
                "flaw in the PQ construction.",
                "Use >=256-bit hash output (Keccak-256/SHA-256).",
                "truncated hash -> forgeable PQ proof",
                DEDUCTIONS["truncation_lt128"], "trunc")
            break
        if bits < 192:
            add("quantum-near-hash-truncation",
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
        add("quantum-near-hndl-encrypted-onchain",
            "Encrypted secret stored on-chain (harvest-now)",
            "medium", "readiness", m.start(),
            "Ciphertext is public forever; future CRQC decrypts "
            "retroactively.",
            "Never store decryptable secrets on-chain; commit "
            "hashes only.",
            "public ciphertext -> future decryption",
            DEDUCTIONS["hndl"], "hndl")
    exposed = any(d["points"] for d in deductions)
    if exposed and not pq and not locked:
        add("quantum-near-no-migration-path",
            "No PQ migration path visible in source",
            "low", "readiness", 0,
            "No hash-based/PQ verify or key-rotation hook; "
            "migration would be a breaking change later.",
            "Add owner rotation + PQ verify path now, while cheap.",
            "exposure with no exit", 0, "migration")
    if locked:
        credits.append({"label": "Locked / renounced authority",
                        "points": CREDITS["locked"],
                        "why": "no full-access/owner key left to recover"})
    if self_only and not any(
            "upgrade" in f["id"] for f in findings):
        credits.append({"label": "Self-only privileged paths",
                        "points": CREDITS["self_only"],
                        "why": "assert_self/#[private] removes external "
                               "key holders from those paths"})
    if multisig:
        credits.append({"label": "DAO/multisig owner",
                        "points": CREDITS["multisig"],
                        "why": "delays recovery; signers still curve keys"})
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
        "kind": "quantum-near", "dialect": "near",
        "q_score": score, "grade": grade,
        "grade_label": {"A": "low exposure", "B": "moderate",
                        "C": "elevated", "D": "high",
                        "F": "critical exposure"}[grade],
        "status_line": STATUS_LINE, "disclaimer": DISCLAIMER,
        "findings": findings, "deductions": deductions,
        "credits": credits, "active_high_cap_applied": capped,
        "exposure_graph": {"nodes": nodes, "edges": edges},
    }, source, "near")
