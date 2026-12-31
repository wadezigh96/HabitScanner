#!/usr/bin/env python3
"""Quantum Exposure Graph + Q-Score for Tron/TVM Solidity source.

Phase 14. Tron authority is a secp256k1 account key; Tron account
permissions (owner/active/witness, threshold multisig) can split
it, and a contract address itself has no key. Owner-held
mint/blacklist/pause/fee/upgrade and ecrecover gates are the
exposure. Readiness only, Q-Score separate, never quantum-proof.
Unguarded issuer controls, tx.origin auth and hash truncation
<128 are present-day.
"""
import re

import quantum_pq

STATUS_LINE = ("Quantum-readiness only; no CRQC exists today; not an "
               "active vulnerability — except unguarded issuer "
               "controls / tx.origin auth (anyone today) and hash "
               "truncation <128-bit in a PQ construction.")
DISCLAIMER = ("Q-Score is a quantum-exposure class from source "
              "patterns (L1), separate from the security score. It "
              "does not prove safety against a future CRQC, and "
              "source cannot show live Tron account permissions — "
              "scan the account for owner/active thresholds. "
              "Pattern scanner, not an audit.")
DEDUCTIONS = {"upgrade": 40, "owner_key": 30, "issuer": 25,
              "unguarded": 40, "tx_origin": 35, "curve_value": 20,
              "truncation_lt128": 25, "truncation_lt192": 10,
              "hndl": 15}
CREDITS = {"multisig": 10, "pq_ready": 15, "timelock": 10,
           "immutable": 10, "renounced": 20}
ACTIVE_CAP = 49


def _strip(src):
    return re.sub(r"//[^\n]*|/\*.*?\*/|\"[^\"]*\"|'[^']*'",
                  lambda m: " " * len(m.group(0)), src or "",
                  flags=re.S)


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_quantum_tron(source):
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
        r"multisig|multi_sig|accountPermission|"
        r"threshold[^;]{0,80}signers|signers[^;]{0,80}threshold",
        text, re.I))
    timelock = bool(re.search(r"timelock|time_lock", text, re.I))
    pq = bool(re.search(r"ml_dsa|mldsa|falcon|slh_dsa|winternitz|"
                        r"\bwots\b|post_quantum|xmss|hash_based",
                        text, re.I))
    # renounced only if constructor zeroes owner (proof, not the
    # mere presence of renounceOwnership in Ownable)
    renounced = bool(re.search(
        r"constructor\s*\([^)]*\)[^{]*\{[^}]*owner\s*=\s*"
        r"address\(0\)", text, re.S))
    # per-function guardedness: header modifiers + sender check
    def fn_guarded(name_rx):
        for fm in re.finditer(
                r"function\s+(\w+)\s*\(([^)]*)\)([^{]*)\{", text):
            if not re.match(name_rx, fm.group(1)):
                continue
            tail = fm.group(3)
            body = text[fm.end():fm.end() + 800]
            if re.search(r"onlyOwner|onlyRole|onlyAdmin|onlyMinter",
                         tail) or re.search(
                    r"msg\.sender\s*==\s*\w+|require\s*\(\s*"
                    r"msg\.sender", body):
                return True
            return False
        return False
    guarded = fn_guarded(r".*")
    holder = ("threshold account permissions (secp256k1 keys)"
              if multisig else "single owner key (secp256k1)")
    node("holder", "key", holder)

    m = re.search(r"upgradeTo|upgradeToAndCall|setImplementation|"
                  r"function\s+upgrade\w*\s*\(", text)
    if m:
        node("upgrade", "authority", "proxy upgrade")
        if fn_guarded(r"upgrade\w*|setImplementation"):
            edge("holder", "upgrade", "onlyOwner upgrade")
            add("quantum-tron-upgrade-single-key",
                "Proxy upgrade held by curve-key owner",
                "high", "readiness", m.start(),
                "CRQC recovery of the owner key yields upgrade = "
                "arbitrary logic over all state/funds.",
                "Tron account-permission multisig + timelock, or "
                "remove upgrade for immutability.",
                f"{holder} -> upgrade -> contract code",
                DEDUCTIONS["upgrade"], "holder")
        else:
            edge("anyone", "upgrade", "unguarded upgrade today")
            add("quantum-tron-unguarded-upgrade",
                "Upgrade without owner guard — anyone today",
                "critical", "active", m.start(),
                "No onlyOwner/msg.sender==owner visible: upgrade "
                "may be permissionless right now.",
                "onlyOwner + timelock on upgrade, or remove it.",
                "anyone -> upgrade -> contract code",
                DEDUCTIONS["unguarded"], "anyone")
    m = re.search(r"tx\.origin", text)
    if m:
        edge("anyone", "admin", "tx.origin relay today")
        add("quantum-tron-tx-origin-auth",
            "tx.origin authorization — relayable today",
            "critical", "active", m.start(),
            "tx.origin auth passes through any intermediary the "
            "owner is tricked into calling; present-day takeover.",
            "require(msg.sender == owner);",
            "anyone -> intermediary -> tx.origin gate",
            DEDUCTIONS["tx_origin"], "anyone")
    m = re.search(r"function\s+(addBlackList|addBlacklist|"
                  r"destroyBlackFunds|mint\w*|pause\w*|setFee\w*|"
                  r"issue)\s*\(", text)
    if m:
        node("issuer", "authority", "issuer controls")
        if fn_guarded(r"addBlackList|addBlacklist|destroyBlackFunds|"
                      r"mint\w*|pause\w*|setFee\w*|issue"):
            edge("holder", "issuer", "onlyOwner issuer controls")
            add("quantum-tron-issuer-controls",
                "Mint/blacklist/pause/fee held by curve-key owner",
                "medium", "readiness", m.start(),
                "Recovered owner key mints, freezes, blacklists or "
                "re-prices the TRC20 supply.",
                "Account-permission multisig issuer; drop "
                "blacklist/pause if not needed.",
                f"{holder} -> issuer controls -> asset supply",
                DEDUCTIONS["issuer"], "holder")
        else:
            edge("anyone", "issuer", "unguarded issuer today")
            add("quantum-tron-unguarded-issuer",
                "Issuer control without owner guard — anyone today",
                "critical", "active", m.start(),
                "No owner guard visible for mint/blacklist/pause/"
                "fee: anyone may call it right now.",
                "onlyOwner on every issuer control.",
                "anyone -> issuer controls -> asset supply",
                DEDUCTIONS["unguarded"], "anyone")
    m = re.search(r"address\s+(?:public\s+)?owner\b|onlyOwner", text)
    if m and not renounced:
        node("admin", "authority", "owner-gated methods")
        edge("holder", "admin", "onlyOwner")
        add("quantum-tron-owner-single-key",
            "Owner authority is a single curve-key account",
            "high", "readiness", m.start(),
            "CRQC recovery of the owner key passes every "
            "onlyOwner gate in this contract.",
            "Tron account-permission threshold multisig, split "
            "privileges, timelock; PQ migration path.",
            f"{holder} -> onlyOwner -> privileged methods",
            DEDUCTIONS["owner_key"], "holder")
    m = re.search(r"ecrecover\s*\(", text)
    if m and re.search(r"transfer|withdraw|mint|execute|approve",
                       text[m.start():m.start() + 1500], re.I):
        add("quantum-tron-curve-verify-value",
            "secp256k1 ecrecover gates value/authority",
            "medium", "readiness", m.start(),
            "Shor breaks secp256k1; forged signatures would "
            "authorize value movement. Same key also signs on EVM "
            "chains — bind chain/domain/nonce meanwhile.",
            "Add hash-based/PQ verification path; EIP-712 domain "
            "+ nonce + deadline meanwhile.",
            "forged curve sig -> value gate",
            DEDUCTIONS["curve_value"], "curve")
    m = re.search(r"winternitz|\bwots\b", text, re.I)
    if m and re.search(r"reuse|same_key|sign_twice", text, re.I):
        add("quantum-tron-wots-reuse",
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
            add("quantum-tron-hash-truncation",
                f"PQ hash truncated to {bits} bits (<128)",
                "high", "active", m.start(),
                "Below 128-bit post-Grover security.",
                "Use >=256-bit hash output (Keccak-256/SHA-256).",
                "truncated hash -> forgeable PQ proof",
                DEDUCTIONS["truncation_lt128"], "trunc")
            break
        if bits < 192:
            add("quantum-tron-hash-truncation",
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
        add("quantum-tron-hndl-encrypted-onchain",
            "Encrypted secret stored on-chain (harvest-now)",
            "medium", "readiness", m.start(),
            "Ciphertext public forever; future CRQC decrypts.",
            "Commit hashes only, never decryptable secrets.",
            "public ciphertext -> future decryption",
            DEDUCTIONS["hndl"], "hndl")
    exposed = any(d["points"] for d in deductions)
    if exposed and not pq:
        add("quantum-tron-no-migration-path",
            "No PQ migration path visible in source",
            "low", "readiness", 0,
            "No hash-based/PQ verify or signer-rotation hook.",
            "Add owner rotation + PQ verify path now.",
            "exposure with no exit", 0, "migration")
    if renounced:
        credits.append({"label": "Ownership renounced in source",
                        "points": CREDITS["renounced"],
                        "why": "no owner key gates privileged paths"})
    if not re.search(r"upgradeTo|setImplementation|diamondCut|"
                     r"function\s+upgrade\w*\s*\(", text) \
            and exposed:
        credits.append({"label": "No upgrade path in source",
                        "points": CREDITS["immutable"],
                        "why": "code cannot be replaced by recovered key"})
    if multisig:
        credits.append({"label": "Account-permission multisig",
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
        "kind": "quantum-tron", "dialect": "tron",
        "q_score": score, "grade": grade,
        "grade_label": {"A": "low exposure", "B": "moderate",
                        "C": "elevated", "D": "high",
                        "F": "critical exposure"}[grade],
        "status_line": STATUS_LINE, "disclaimer": DISCLAIMER,
        "findings": findings, "deductions": deductions,
        "credits": credits, "active_high_cap_applied": capped,
        "exposure_graph": {"nodes": nodes, "edges": edges},
    }, source, "tron")
