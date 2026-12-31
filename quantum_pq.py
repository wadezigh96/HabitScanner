#!/usr/bin/env python3
"""PQ integration layer (Dec 2026 research, PQ-LATEST.md).

Shared enrichment for every quantum_* module:
1. Old-key-still-live: a PQ key beside a live classical key
   protects nothing.
2. Per-chain scheme registry with live dates: credit only
   schemes live on that chain; testnet/planned = note, no credit.
3. Permit-path breakage (EVM/X Layer/Tron): ERC-2612/3009
   ecrecover permits are classical-only.
4. Verifier trust: unaudited verifier contracts get capped
   credit; native precompile/host function full credit.
5. Account vs consensus sub-scores: account PQ != consensus PQ.
Readiness only; never claims quantum-proof.
"""
import re

# status: live | testnet | planned. Dates from PQ-LATEST.md
# (31 Dec 2026); targets, not activations, unless status=live.
REGISTRY = {
    "solana": {"consensus": ("planned", "Quantumglow hash-based "
                             "votes, end 2027", 20),
               "schemes": [
                   ("ml-dsa-44", "planned", "2027-02",
                    "SIMD-0759 typed signers"),
                   ("falcon-512", "live", "2026-12",
                    "Squads app-layer signer only"),
                   ("winternitz", "live", "2026",
                    "Blueshift WOTS vault, opt-in")]},
    "evm": {"consensus": ("planned", "leanSig XMSS/Winternitz, "
                         "Hegota Q1 2027", 25),
            "schemes": [
                ("ml-dsa", "live", "2026-12-30",
                 "alpha verifier contracts, unaudited"),
                ("slh-dsa", "live", "2026-12-30",
                 "alpha verifier contracts, unaudited")]},
    "xlayer": {"consensus": ("planned", "sequencer/bridge still "
                            "classical", 20),
               "schemes": [
                   ("ml-dsa-65", "live", "2026-12-23",
                    "native verifier precompile"),
                   ("slh-dsa", "live", "2026-12-23",
                    "native verifier precompile")]},
    "sui": {"consensus": ("planned", "ML-DSA-44 consensus "
                         "Feb 2027", 35),
            "schemes": [("ml-dsa-65", "live", "2026-12-09",
                         "account signing, address aliases")]},
    "aptos": {"consensus": ("planned", "no live PQ consensus "
                           "verified Dec 2026", 20),
              "schemes": [("ml-dsa", "planned", "2027",
                           "not verified live")]},
    "move": {"consensus": ("planned", "see sui/aptos", 25),
             "schemes": [("ml-dsa-65", "live", "2026-12-09",
                          "Sui account signing")]},
    "near": {"consensus": ("planned", "hybrid Q1 2027, PQ "
                          "consensus H2 2027", 30),
             "schemes": [("ml-dsa-65", "live", "2026-07",
                          "opt-in access keys, same address")]},
    "soroban": {"consensus": ("planned", "classic G-accounts "
                             "Ed25519, PQ Q1 2027", 30),
                "schemes": [("ml-dsa", "live", "2026-11-23",
                             "CAP-87 host functions, contracts")]},
    "stellar": {"consensus": ("planned", "classic Ed25519", 30),
                "schemes": [("ml-dsa", "live", "2026-11-23",
                             "Soroban contracts only")]},
    "tron": {"consensus": ("testnet", "TIP-899 Nile testnet", 15),
             "schemes": [("falcon-512", "testnet", "2026-12",
                          "Nile testnet only, not mainnet")]},
    "ton": {"consensus": ("planned", "no live PQ verified "
                         "Dec 2026", 15),
            "schemes": [("ml-dsa", "planned", "2027",
                         "not verified live")]},
    "zcash": {"consensus": ("planned", "Hinoki NU9 target "
                           "mid-Jan 2027", 30),
              "schemes": [("bonsai", "live", "2026-12-17",
                           "hash-based, transparent only")]},
}
_SEP = r"[\s_-]?"
_PQ = re.compile(r"ml" + _SEP + r"dsa|falcon|fn" + _SEP +
                 r"dsa|dilithium|slh" + _SEP + r"dsa|winternitz|"
                 r"\bwots\b|xmss|sphincs|bonsai|post" + _SEP +
                 r"quantum|hash" + _SEP + r"based|leansig|"
                 r"pq[\s_-]?\w*(?:key|registry|verify|signer|"
                 r"commitment)", re.I)
_CLASSICAL = re.compile(
    r"ed25519|secp256k1|secp256r1|ecdsa|ecrecover|onlyOwner|"
    r"tx\.origin|msg\.sender\s*(?:==|!=)", re.I)
_RETIRED = re.compile(
    r"(?:revoke|remove|delete|disable)\w*\s*\(\s*[^)]*"
    r"(?:old|classical|ed25519|ecdsa|access_?key)|"
    r"(?:revoke_old|remove_access|delete_access)\w*\s*\("
    r"\s*[^)\s][^)]*\)", re.I)
_PERMIT = re.compile(r"function\s+permit\s*\(|ERC2612|"
                     r"erc2612|receiveWithAuthorization|"
                     r"transferWithAuthorization|DOMAIN_SEPARATOR"
                     r"[^;]{0,200}permit", re.I | re.S)
_UNAUDITED = re.compile(r"unaudited|alpha\s+verifier", re.I)
_NATIVE = re.compile(r"precompile|host_?function|CAP-?87|"
                     r"native_?verify", re.I)
_SCHEME_PATTERNS = [("ml-dsa-65", r"ml[\s_-]?dsa[\s_-]?65"),
                    ("ml-dsa-44", r"ml[\s_-]?dsa[\s_-]?44"),
                    ("ml-dsa", r"ml[\s_-]?dsa|dilithium"),
                    ("falcon-512", r"falcon[\s_-]?512|fn[\s_-]?"
                     r"dsa|falcon"),
                    ("slh-dsa", r"slh[\s_-]?dsa|sphincs"),
                    ("winternitz", r"winternitz|\bwots\b"),
                    ("xmss", r"xmss|leansig"),
                    ("bonsai", r"bonsai")]
OLD_KEY_CAP = 59
UNAUDITED_CREDIT_CAP = 5


def _finding(fid, title, sev, why, fix, path):
    return {"id": fid, "title": title, "severity": sev,
            "quantum_severity": "readiness",
            "category": "quantum-readiness",
            "evidence_tier": "L1", "line": None, "evidence": "",
            "why": why, "fix": fix, "exposure_path": path}


def enrich(result, source, chain):
    """Add PQ-integration findings/sub-scores to a quantum result."""
    if result.get("pq_registry"):
        return result
    text = re.sub(r"//[^\n]*|/\*.*?\*/|\"[^\"]*\"|'[^']*'",
                  lambda m: " " * len(m.group(0)), source or "",
                  flags=re.S)
    reg = REGISTRY.get(chain, REGISTRY["evm"])
    pq = bool(_PQ.search(text))
    classical = bool(_CLASSICAL.search(text))
    retired = bool(_RETIRED.search(text))
    score = result["q_score"]
    findings = result.setdefault("findings", [])
    deductions = result.setdefault("deductions", [])
    credits = result.setdefault("credits", [])

    # 2. scheme registry: mentioned scheme not live on this chain
    live_schemes = {s for s, st, _, _ in reg["schemes"]
                    if st == "live"}
    mentioned = [name for name, pat in _SCHEME_PATTERNS
                 if re.search(pat, text, re.I)]
    not_live = [m for m in mentioned
                if m not in live_schemes
                and not any(m.startswith(s) or s.startswith(m)
                            for s in live_schemes)]
    if not_live:
        findings.append(_finding(
            "quantum-pq-scheme-not-live",
            f"PQ scheme not live on {chain}: "
            + ", ".join(sorted(set(not_live))),
            "medium",
            "Registry (31 Dec 2026): "
            + "; ".join(f"{s} {st} {d} ({note})"
                        for s, st, d, note in reg["schemes"])
            + ". Testnet/planned schemes earn no Q-Score credit.",
            "Use a scheme live on this chain, or label this "
            "readiness-only until activation.",
            "planned scheme -> no live protection today"))
        deductions.append({"label": "PQ scheme not live",
                           "points": 10, "group": "scheme",
                           "applied": 10})
        score -= 10
        # strip PQ credits only if no live scheme is present
        for c in credits if not (set(mentioned) & live_schemes) else []:
            if re.search(r"pq|registry|hash", c["label"], re.I) \
                    and c["points"] > 0:
                score -= c["points"]
                c["points"] = 0
                c["note"] = "scheme not live on this chain"
    # 4. verifier trust cap
    if pq and (chain == "evm" or _UNAUDITED.search(text)) \
            and not _NATIVE.search(text):
        for c in credits:
            if re.search(r"pq|registry|hash", c["label"], re.I) \
                    and c["points"] > UNAUDITED_CREDIT_CAP:
                score -= c["points"] - UNAUDITED_CREDIT_CAP
                c["points"] = UNAUDITED_CREDIT_CAP
                c["note"] = "unaudited verifier: credit capped"
        findings.append(_finding(
            "quantum-pq-unaudited-verifier",
            "PQ verification via unaudited verifier contract",
            "medium",
            "Alpha/unaudited verifier contracts (e.g. Ethereum "
            "Dec 2026 ML-DSA/SLH-DSA verifiers) are themselves "
            "attack surface; credit capped at "
            f"{UNAUDITED_CREDIT_CAP}. Native precompile/host "
            "function earns full credit.",
            "Prefer native precompile/host verify; audit the "
            "verifier before trusting value to it.",
            "buggy verifier -> forged PQ authorization"))
    # 1. old-key-still-live (highest value)
    old_live = pq and classical and not retired
    if old_live:
        findings.append(_finding(
            "quantum-old-key-still-live",
            "PQ key present but classical key still authorizes",
            "high",
            "A PQ key added beside a live Ed25519/ECDSA key "
            "protects nothing: CRQC recovery of the classical "
            "key still authorizes (Sui alias, NEAR access keys, "
            "EIP-7702, X Layer EOA, Solana registry pattern). "
            "No old-key revocation/retirement visible in source.",
            "Revoke/remove the classical key or access key, "
            "rotate aliases completely, and prove the old path "
            "reverts; keep only the PQ authorization path.",
            "recover classical key -> old path still authorizes "
            "-> PQ key irrelevant"))
        deductions.append({"label": "Old classical key still live",
                           "points": 25, "group": "old-key",
                           "applied": 25})
        score = min(score - 25, OLD_KEY_CAP)
    # 3. permit breakage
    if chain in ("evm", "xlayer", "solidity") \
            and _PERMIT.search(text) \
            and re.search(r"ecrecover|approve|transfer|allowance",
                          text, re.I):
        findings.append(_finding(
            "quantum-permit-path-classical",
            "ERC-2612/3009 permit path is classical-only",
            "medium",
            "Permit authorizations are ecrecover-based: "
            "quantum-forgeable and they break after PQ "
            "migration even in a PQ account.",
            "Add PQ/hash-based authorization path; do not make "
            "permit the only approval route for value.",
            "forged permit -> allowance -> drain"))
        deductions.append({"label": "Classical permit path",
                           "points": 10, "group": "permit",
                           "applied": 10})
        score -= 10
    score = max(0, min(100, score))
    if score != result["q_score"]:
        if chain == "solana":
            result["grade"] = "A" if score >= 85 else \
                "B" if score >= 70 else "C" if score >= 50 else "D"
        else:
            result["grade"] = "A" if score >= 90 else \
                "B" if score >= 75 else "C" if score >= 60 \
                else "D" if score >= 40 else "F"
        result["grade_label"] = "post-PQ-integration exposure"
    result["q_score"] = score
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    result["counts"] = counts
    # 5. account vs consensus sub-scores
    c_status, c_note, c_score = reg["consensus"]
    result["subscores"] = {
        "account": score,
        "consensus": c_score,
        "consensus_status": c_status,
        "consensus_note": c_note,
        "note": "account PQ live != consensus PQ; consensus "
                "sub-score is chain-level (Dec 2026 registry), "
                "not from this source; illustrative "
                "chain-level class, not a measurement",
    }
    result["pq_registry"] = {
        "chain": chain, "as_of": "2026-12-31",
        "schemes": [{"scheme": s, "status": st, "date": d,
                     "note": note}
                    for s, st, d, note in reg["schemes"]],
        "old_key_still_live": old_live,
        "classical_retired_visible": retired,
    }
    return result
