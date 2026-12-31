#!/usr/bin/env python3
"""Quantum Exposure Graph + Q-Score for Move (Sui/Aptos) source.

Phase 10. Move variant of quantum_solana: scores what future CRQC
key-recovery buys over the capability/authority topology.
Capability objects themselves hold no key; exposure is the holder
account key (Ed25519/secp256k1/secp256r1/zkLogin-derived) that can
present the cap, plus shared/frozen caps anyone can present today.
Readiness only, Q-Score separate, never claims quantum-proof.
Shared/frozen cap and WOTS/hash truncation <128 are present-day.
"""
import re

import quantum_pq

STATUS_LINE = ("Quantum-readiness only; no CRQC exists today; not an "
               "active vulnerability — except shared/frozen caps "
               "(presentable by anyone today) and hash truncation "
               "<128-bit in a PQ construction.")
DISCLAIMER = ("Q-Score is a quantum-exposure class from source "
              "patterns (L1), separate from the security score. It "
              "does not prove safety against a future CRQC, and "
              "source cannot show who actually holds caps on-chain "
              "— check object ownership. Pattern scanner, not an "
              "audit.")
DEDUCTIONS = {"upgrade_cap": 40, "treasury_cap": 25, "admin_cap": 20,
              "signer_authority": 25, "shared_frozen_cap": 35,
              "curve_value": 20, "zklogin_value": 15,
              "truncation_lt128": 25, "truncation_lt192": 10,
              "hndl": 15, "no_migration": 0}
CREDITS = {"immutable": 20, "multisig": 10, "pq_ready": 15,
           "resource_account": 10}
ACTIVE_CAP = 49


def _strip(src):
    src = re.sub(r"//[^\n]*|/\*.*?\*/", lambda m: " " * len(m.group(0)),
                 src or "", flags=re.S)
    # blank #[test] / #[test_only] functions crudely by name marker
    return src


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_quantum_move(source, dialect=None):
    src = source or ""
    if not src.strip():
        raise ValueError("source is empty")
    if dialect in (None, "auto", "move"):
        dialect = "aptos" if re.search(
            r"aptos_framework|signer::address_of|module\s+0x", src) \
            and not re.search(r"sui::|TxContext|UID", src) else "sui"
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
    immutable = bool(re.search(
        r"make_immutable|immutable.*upgrade|UpgradeCap.*destroy|"
        r"package::make_immutable", text, re.I))
    pq = bool(re.search(r"ml_dsa|mldsa|falcon|slh_dsa|winternitz|"
                        r"\bwots\b|post_quantum|pq_registry|xmss",
                        text, re.I))
    resource_acct = bool(re.search(r"resource_account|SignerCapability",
                                   text))
    holder = "multisig holders (curve keys)" if multisig else \
        "single holder account key"
    node("holder", "key", holder)

    # shared / frozen cap — present-day, anyone can present &Cap
    m = re.search(r"transfer::(public_)?(share|freeze)_object\s*\("
                  r"[^;]{0,200}?(\w*[Cc]ap\w*)", text, re.S)
    if m:
        node("cap", "capability", m.group(3))
        edge("anyone", "cap", "can present shared/frozen cap today")
        add("quantum-move-shared-frozen-cap",
            "Capability shared/frozen — presentable by anyone today",
            "critical", "active", m.start(),
            "A shared/frozen cap needs no key at all: every "
            "cap-gated function is permissionless now, quantum or "
            "not.",
            "Keep caps address-owned (multisig); never share/freeze.",
            "anyone -> &Cap -> privileged functions",
            DEDUCTIONS["shared_frozen_cap"], "shared-cap")

    # upgrade cap
    m = re.search(r"UpgradeCap|authorize_upgrade|commit_upgrade", text)
    if m and not immutable:
        node("upgrade", "authority", "package upgrade")
        edge("holder", "upgrade", "holds UpgradeCap")
        add("quantum-move-upgrade-cap-single-key",
            "UpgradeCap held by curve-key account(s)",
            "high", "readiness", m.start(),
            "CRQC recovery of the holder key yields package "
            "upgrade = arbitrary code over all funds/state.",
            "Multisig/timelock the cap, restrict policy, or make "
            "immutable; plan PQ holder migration.",
            f"{holder} -> UpgradeCap -> package code",
            DEDUCTIONS["upgrade_cap"], "holder")
    # treasury / mint cap
    m = re.search(r"TreasuryCap|MintCap|BurnCap", text)
    if m:
        node("mint", "authority", "mint/burn")
        edge("holder", "mint", "holds TreasuryCap")
        add("quantum-move-treasury-cap-single-key",
            "TreasuryCap held by curve-key account(s)",
            "high", "readiness", m.start(),
            "Recovered holder key mints/burns at will.",
            "Multisig + supply cap; PQ migration path for holder.",
            f"{holder} -> TreasuryCap -> supply",
            DEDUCTIONS["treasury_cap"], "holder")
    # admin cap (only if not already treasury/upgrade-only source)
    m = re.search(r"\bAdminCap\b|\bOwnerCap\b|\bPauseCap\b", text)
    if m:
        node("admin", "authority", "admin functions")
        edge("holder", "admin", "holds AdminCap")
        add("quantum-move-admin-cap-single-key",
            "AdminCap held by curve-key account(s)",
            "medium", "readiness", m.start(),
            "Recovered holder key calls every admin function.",
            "Multisig/timelock; split caps by privilege.",
            f"{holder} -> AdminCap -> admin functions",
            DEDUCTIONS["admin_cap"], "holder")
    # Aptos signer authority
    if dialect == "aptos":
        m = re.search(r"signer::address_of\s*\([^)]*\)\s*==\s*@|"
                      r"assert!.*signer::address_of", text)
        if m and not resource_acct:
            node("signer", "authority", "signer-gated admin")
            edge("holder", "signer", "admin signer key")
            add("quantum-move-signer-authority",
                "Admin authority is a single signer key (Aptos)",
                "high", "readiness", m.start(),
                "CRQC recovery of the admin Ed25519 key passes "
                "every signer check.",
                "Multisig account / resource account with rotated "
                "capability; PQ account scheme when available.",
                "admin key -> signer checks -> privileged entry fns",
                DEDUCTIONS["signer_authority"], "holder")
    # curve signature verification gating value
    for pat, fid, label in (
            (r"ed25519::verify|ed25519_verify", "quantum-move-ed25519-value",
             "Ed25519"),
            (r"secp256k1::|ecdsa_k1::|secp256r1::|ecdsa_r1::",
             "quantum-move-secp-value", "secp256k1/r1")):
        m = re.search(pat, text)
        if m and re.search(r"transfer|mint|withdraw|coin|balance|claim",
                           text[m.start():m.start() + 1200], re.I):
            add(fid, f"{label} signature gates value movement",
                "medium", "readiness", m.start(),
                "Shor breaks this curve; forged signatures would "
                "authorize value movement.",
                "Add PQ/hash-based verification path; domain-bind "
                "and expire signatures meanwhile.",
                f"forged {label} sig -> value gate",
                DEDUCTIONS["curve_value"], "curve")
    m = re.search(r"zklogin|zk_login|groth16", text, re.I)
    if m and re.search(r"transfer|mint|withdraw|claim|admin",
                       text, re.I):
        add("quantum-move-zklogin-value",
            "zkLogin/OAuth-derived authority gates value",
            "medium", "readiness", m.start(),
            "zkLogin rests on ephemeral curve keys + OAuth JWT; "
            "CRQC + provider trust both sit in the path.",
            "Keep zkLogin for low-value UX; caps/multisig for "
            "privileged value.",
            "ephemeral key/JWT -> authority", DEDUCTIONS["zklogin_value"],
            "zklogin")
    # hash truncation in PQ context
    for m in re.finditer(r"(?:hash|digest|wots|winternitz|xmss|pq)"
                         r"\w*\s*(?:\[|::|\(|\s){0,3}\s*(\d{2,3})\s*"
                         r"(?:bit|byte|\])", text, re.I):
        bits = int(m.group(1))
        if bits <= 32:
            bits *= 8
        if bits < 128:
            add("quantum-move-hash-truncation",
                f"PQ hash truncated to {bits} bits (<128)",
                "high", "active", m.start(),
                "Below 128-bit post-Grover security; present-day "
                "flaw in the PQ construction.",
                "Use >=256-bit hash output (Keccak-256/SHA3-256).",
                "truncated hash -> forgeable PQ proof",
                DEDUCTIONS["truncation_lt128"], "trunc")
            break
        if bits < 192:
            add("quantum-move-hash-truncation",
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
        add("quantum-move-hndl-encrypted-onchain",
            "Encrypted secret stored on-chain (harvest-now)",
            "medium", "readiness", m.start(),
            "Ciphertext is public forever; future CRQC decrypts "
            "retroactively.",
            "Never store decryptable secrets on-chain; commit "
            "hashes only.",
            "public ciphertext -> future decryption",
            DEDUCTIONS["hndl"], "hndl")
    exposed = any(d["points"] for d in deductions)
    if exposed and not pq and not immutable:
        add("quantum-move-no-migration-path",
            "No PQ migration path visible in source",
            "low", "readiness", 0,
            "No hash-based/PQ verify, rotation, or registry hook; "
            "holder migration would be a breaking change later.",
            "Add authority rotation + PQ verify path behind the "
            "cap now, while it is cheap.",
            "exposure with no exit", 0, "migration")
    if immutable:
        credits.append({"label": "Package immutable",
                        "points": CREDITS["immutable"],
                        "why": "no upgrade authority to recover"})
    if multisig:
        credits.append({"label": "Multisig holder",
                        "points": CREDITS["multisig"],
                        "why": "delays recovery; signers still curve keys"})
    if pq:
        credits.append({"label": "PQ/hash-based path present",
                        "points": CREDITS["pq_ready"],
                        "why": "migration hook exists in source"})
    if resource_acct and dialect == "aptos":
        credits.append({"label": "Resource account capability",
                        "points": CREDITS["resource_account"],
                        "why": "authority not a single user key"})
    # same holder group deducted once at max (transitive rule)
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
        "kind": "quantum-move", "dialect": dialect,
        "q_score": score, "grade": grade,
        "grade_label": {"A": "low exposure", "B": "moderate",
                        "C": "elevated", "D": "high",
                        "F": "critical exposure"}[grade],
        "status_line": STATUS_LINE, "disclaimer": DISCLAIMER,
        "findings": findings, "deductions": deductions,
        "credits": credits, "active_high_cap_applied": capped,
        "exposure_graph": {"nodes": nodes, "edges": edges},
    }, source, dialect or "move")
