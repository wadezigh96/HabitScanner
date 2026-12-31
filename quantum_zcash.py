#!/usr/bin/env python3
"""Quantum Exposure Graph + Q-Score for Zcash (source or address).

Phase 15. Zcash has no general smart contracts: exposure is key
topology. Transparent t1/t3 = secp256k1 ECDSA behind a hash160
(pubkey hidden until first spend, exposed forever after — reuse
is the Shor target). Shielded Sapling (Jubjub/RedJubjub) and
Orchard (Pallas/RedPallas) spend authority and note encryption
are discrete-log based, and shielded outputs are recorded
forever (harvest-now-decrypt-later). Viewing keys are the
present-day catastrophe: an FVK/IVK in code/logs/export reveals
the full private history today. Readiness only, Q-Score
separate, never quantum-proof; protocol-level PQ migration is
not something source code can show.
"""
import re

import quantum_pq

STATUS_LINE = ("Quantum-readiness only; no CRQC exists today; not an "
               "active vulnerability — except viewing/spending key "
               "exposure and memo/key logging (privacy/funds lost "
               "today) and hash truncation <128-bit.")
DISCLAIMER = ("Q-Score is a quantum-exposure class from source/"
              "address-form patterns (L1), separate from the "
              "security score. It does not prove safety against a "
              "future CRQC. An address alone cannot show balance, "
              "reuse or shielded history (that is the privacy "
              "working), and source cannot show deployed wallet "
              "key storage or protocol PQ migration. Never paste "
              "a viewing/spending key anywhere. Pattern scanner, "
              "not an audit.")
DEDUCTIONS = {"spending_key": 40, "viewing_key": 40,
              "transparent": 25, "shielded_curve": 25,
              "sapling_only": 10, "sprout": 25, "memo_log": 25,
              "hndl": 15, "truncation_lt128": 25,
              "truncation_lt192": 10}
CREDITS = {"orchard": 10, "unified": 5, "shielded": 5,
           "diversified": 5, "pq_ready": 15, "multisig": 10}
ACTIVE_CAP = 49

_ADDR_RX = [
    (r"t1[0-9a-zA-Z]{33}", "transparent P2PKH (t1)"),
    (r"t3[0-9a-zA-Z]{33}", "transparent P2SH (t3)"),
    (r"tex1[0-9a-z]{20,}", "transparent-only (tex1, ZIP-320)"),
    (r"zs1[0-9a-z]{70,80}", "Sapling shielded (zs)"),
    (r"zc[0-9a-zA-Z]{90,100}", "Sprout shielded (zc, legacy)"),
    (r"(u1|ua1)[0-9a-z]{40,}", "Unified Address (u1)"),
]


def _strip(src):
    return re.sub(r"//[^\n]*|/\*.*?\*/|\"[^\"]*\"|'[^']*'",
                  lambda m: " " * len(m.group(0)), src or "",
                  flags=re.S)


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_quantum_zcash(source):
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
            group=None, evidence=None):
        ln = _line(text, pos) if pos is not None else None
        findings.append({
            "id": fid, "title": title, "severity": sev,
            "quantum_severity": qsev, "category": "quantum-readiness",
            "evidence_tier": "L1", "line": ln,
            "evidence": evidence if evidence is not None else
            (lines[ln - 1].strip()[:200] if ln else ""),
            "why": why, "fix": fix, "exposure_path": path})
        if deduct:
            deductions.append({"label": title, "points": deduct,
                               "group": group or fid, "applied": deduct})

    stripped = src.strip()
    addr_kind = None
    if len(stripped.split()) == 1:
        for rx, label in _ADDR_RX:
            if re.fullmatch(rx, stripped):
                addr_kind = label
                break
    pq = bool(re.search(r"ml_dsa|mldsa|falcon|slh_dsa|winternitz|"
                        r"\bwots\b|post_quantum|xmss|hash_based|"
                        r"sphincs", text, re.I))
    # A Unified Address may carry only Sapling/transparent
    # receivers; Orchard credit needs Orchard in source.
    orchard = bool(re.search(r"orchard", text, re.I))
    sapling = bool(re.search(r"sapling", text, re.I)) or \
        (addr_kind or "").startswith("Sapling")
    sprout = bool(re.search(r"sprout|joinsplit", text, re.I)) or \
        (addr_kind or "").startswith("Sprout")
    shielded = orchard or sapling or sprout or \
        (addr_kind or "").startswith("Unified") or bool(re.search(
        r"shield|UnifiedAddress|shielded", text, re.I))
    transparent = bool(re.search(
        r"transparent|taddr|TransparentAddress", text, re.I)) or \
        (addr_kind or "").startswith("transparent")
    multisig = bool(re.search(r"multisig|multi_sig|threshold.*sign",
                              text, re.I)) or \
        (addr_kind or "").startswith("transparent P2SH")

    if addr_kind:
        node("address", "address", addr_kind)
    # --- key material exposure: present-day, worst first.
    # Evidence is redacted: never echo key material back.
    m = re.search(r"secret-extended-key|secret-spending-key|"
                  r"spending_key\s*=|seed_phrase\s*=|mnemonic\s*=",
                  src, re.I)
    if m:
        node("spending-key", "key", "spending key / seed in source")
        edge("anyone", "spending-key", "reads source/logs today")
        add("quantum-zec-spending-key-exposed",
            "Spending key / seed material in source — funds today",
            "critical", "active", m.start(),
            "Anyone with this source/log can spend the funds now; "
            "no quantum computer needed. Rotate immediately.",
            "Load keys from wallet/keystore at runtime; rotate "
            "any key that ever touched source or logs.",
            "anyone -> spending key -> funds",
            DEDUCTIONS["spending_key"], "anyone",
            evidence="[redacted: key material]")
    m = re.search(r"uview1|zxviews|zviewsapling|"
                  r"(full_viewing_key|incoming_viewing_key|"
                  r"outgoing_viewing_key|\bfvk\b|\bivk\b|\bovk\b)"
                  r"[^;\n]{0,80}(println|eprintln|log::|tracing::|"
                  r"dbg!|serialize|to_bytes|encode|export|send|"
                  r"http|write|share|upload)", src, re.I)
    if m:
        node("viewing-key", "key", "viewing key (FVK/IVK/OVK)")
        edge("anyone", "viewing-key", "exported/logged today")
        add("quantum-zec-viewing-key-exposed",
            "Viewing key exported/logged — full history today",
            "critical", "active", m.start(),
            "A full/incoming viewing key reveals every shielded "
            "payment (amounts, memos, counterparties) forever, "
            "including past ones. Exporting/logging it destroys "
            "the privacy shielded pools exist for — today, and "
            "it also hands a future CRQC a labelled target set.",
            "Keep viewing keys inside the wallet; share a payment "
            "disclosure/txid for third-party proof, never the key.",
            "anyone -> viewing key -> full private history",
            DEDUCTIONS["viewing_key"], "anyone",
            evidence="[redacted: key material]")
    # --- memo plaintext logging (present-day privacy leak)
    m = re.search(r"(println!|eprintln!|log::|tracing::|dbg!)"
                  r"[^;\n]{0,80}\bmemo\b|\bmemo\b[^;\n]{0,80}"
                  r"(println!|eprintln!|log::|tracing::)", src, re.I)
    if m:
        add("quantum-zec-memo-logged",
            "Shielded memo content logged/printed — privacy today",
            "high", "active", m.start(),
            "Memos are end-to-end encrypted on-chain; logging the "
            "plaintext re-publishes it to every log reader and "
            "archive, permanently linking sender/recipient notes.",
            "Never log memo contents — log txid/height only; "
            "treat memos as private user data.",
            "memo plaintext -> logs -> permanent linkability",
            DEDUCTIONS["memo_log"], "anyone")
    # --- transparent curve exposure
    if transparent:
        node("transparent", "pool", "transparent pool (secp256k1)")
        edge("transparent", "funds", "ECDSA spend authority")
        node("funds", "asset", "ZEC")
        add("quantum-zec-transparent-curve",
            "Transparent funds behind secp256k1 ECDSA",
            "medium", "readiness",
            (re.search(r"transparent|taddr", text, re.I).start()
             if not addr_kind and re.search(
                 r"transparent|taddr", text, re.I) else 0),
            "t1/t3 spends are secp256k1 ECDSA (Shor-broken). "
            "Nuance: an unspent t1 address is a hash160, so the "
            "pubkey is hidden until the first spend — after that "
            "it is public forever and address reuse makes the "
            "remaining balance a standing Shor target. Amounts/"
            "history are public today regardless.",
            "Shield to Orchard/Unified addresses; never reuse a "
            "transparent address after spending from it.",
            "secp256k1 key -> transparent spend -> funds",
            DEDUCTIONS["transparent"], "transparent")
    # --- shielded curve + HNDL
    if shielded:
        pool = "Orchard (Pallas/RedPallas)" if orchard else \
            "Sapling (Jubjub/RedJubjub)" if sapling else "shielded"
        node("shielded", "pool", pool)
        edge("shielded", "funds", "shielded spend authority")
        node("funds", "asset", "ZEC")
        add("quantum-zec-shielded-curve-hndl",
            "Shielded authority/encryption is discrete-log based "
            "(harvest-now)",
            "medium", "readiness",
            (re.search(r"orchard|sapling|shield", text, re.I).start()
             if not addr_kind and re.search(
                 r"orchard|sapling|shield", text, re.I) else 0),
            "Sapling/Orchard spend signatures (RedJubjub/"
            "RedPallas) and note encryption key agreement are "
            "discrete-log based; shielded outputs are recorded "
            "forever, so a future CRQC could retroactively "
            "attack recorded notes/authority. This is a protocol "
            "migration question (ZIP process), not something "
            "this source/address can fix or prove.",
            "Prefer Orchard via Unified Addresses (current pool), "
            "keep viewing keys private, follow Zcash PQ-migration "
            "ZIPs; do not invent home-grown PQ shielding.",
            "recorded shielded outputs -> future CRQC -> "
            "notes/authority",
            DEDUCTIONS["shielded_curve"], "shielded")
    if sapling and not orchard:
        add("quantum-zec-sapling-only",
            "Sapling-only: no Orchard/Unified path visible",
            "low", "readiness",
            (re.search(r"sapling", text, re.I).start()
             if not addr_kind and re.search(r"sapling", text, re.I)
             else 0),
            "Orchard is the current shielded pool; Sapling-only "
            "code/addresses cannot receive Orchard funds and sit "
            "on the older proving system (Groth16/BLS12-381) "
            "with no upgrade path shown.",
            "Add Orchard receivers via Unified Addresses; keep "
            "Sapling only for legacy compatibility.",
            "Sapling-only -> stranded on legacy pool",
            DEDUCTIONS["sapling_only"], "sapling")
    if sprout:
        add("quantum-zec-sprout-legacy",
            "Sprout (legacy) pool in use",
            "high", "readiness",
            (re.search(r"sprout|joinsplit", text, re.I).start()
             if not addr_kind and re.search(
                 r"sprout|joinsplit", text, re.I) else 0),
            "Sprout is the deprecated first shielded pool "
            "(JoinSplit/Groth16-era, trusted-setup parameters); "
            "funds/code should have migrated to Sapling/Orchard "
            "long ago.",
            "Migrate funds to Orchard/Unified addresses; remove "
            "Sprout code paths.",
            "Sprout -> deprecated pool -> stranded funds",
            DEDUCTIONS["sprout"], "sprout")
    # --- truncation / HNDL ciphertext in source
    for m in re.finditer(r"(?:hash|digest|wots|winternitz|xmss|pq)"
                         r"\w*\s*(?:\[|::|\(|\s){0,3}\s*(\d{2,3})\s*"
                         r"(?:bit|byte|\])", text, re.I):
        bits = int(m.group(1))
        if bits <= 32:
            bits *= 8
        if bits < 128:
            add("quantum-zec-hash-truncation",
                f"PQ hash truncated to {bits} bits (<128)",
                "high", "active", m.start(),
                "Below 128-bit post-Grover security.",
                "Use >=256-bit hash output (BLAKE2b/SHA-256).",
                "truncated hash -> forgeable PQ proof",
                DEDUCTIONS["truncation_lt128"], "trunc")
            break
        if bits < 192:
            add("quantum-zec-hash-truncation",
                f"PQ hash truncated to {bits} bits (<192)",
                "medium", "readiness", m.start(),
                "Thin margin after Grover.",
                "Use 256-bit hash output.",
                "truncated hash -> reduced PQ margin",
                DEDUCTIONS["truncation_lt192"], "trunc")
            break
    exposed = any(d["points"] for d in deductions)
    if exposed and not pq:
        add("quantum-zec-no-migration-path",
            "No PQ migration path visible (protocol-level)",
            "low", "readiness", 0,
            "No hash-based/PQ hook in source; Zcash PQ migration "
            "is a protocol/ZIP decision — track it, do not roll "
            "your own.",
            "Follow Zcash ZIPs on PQ migration; keep keys "
            "rotatable and pools current (Orchard).",
            "exposure with no exit", 0, "migration")
    if orchard:
        credits.append({"label": "Orchard pool present",
                        "points": CREDITS["orchard"],
                        "why": "current shielded pool, no trusted setup"})
    if re.search(r"UnifiedAddress|unified", text, re.I) or \
            (addr_kind or "").startswith("Unified"):
        credits.append({"label": "Unified Address",
                        "points": CREDITS["unified"],
                        "why": "receivers can upgrade across pools"})
    if shielded and not transparent:
        credits.append({"label": "Shielded-only flow",
                        "points": CREDITS["shielded"],
                        "why": "no transparent amounts/history leaked"})
    if re.search(r"diversif", text, re.I):
        credits.append({"label": "Diversified addresses",
                        "points": CREDITS["diversified"],
                        "why": "unlinkable receivers from one key"})
    if multisig:
        credits.append({"label": "P2SH/multisig transparent",
                        "points": CREDITS["multisig"],
                        "why": "threshold delays single-key recovery"})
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
            elif group in ("anyone", "shielded"):
                d["applied"] = 0
                d["note"] = "same actor/pool as max deduction"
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
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return quantum_pq.enrich({
        "kind": "quantum-zcash", "dialect": "zcash",
        "address_type": addr_kind,
        "q_score": score, "grade": grade,
        "grade_label": {"A": "low exposure", "B": "moderate",
                        "C": "elevated", "D": "high",
                        "F": "critical exposure"}[grade],
        "status_line": STATUS_LINE, "disclaimer": DISCLAIMER,
        "counts": counts,
        "findings": findings, "deductions": deductions,
        "credits": credits, "active_high_cap_applied": capped,
        "exposure_graph": {"nodes": nodes, "edges": edges},
    }, source, "zcash")
