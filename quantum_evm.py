#!/usr/bin/env python3
"""Quantum Exposure Graph + Q-Score for Solidity/EVM source.

Phase 15. EVM authority is a secp256k1 account key: the owner,
proxy admin, AccessControl admin and every multisig signer are
curve keys, and the same key signs on every EVM chain (Ethereum,
Base, X Layer chain 196, ...). A contract address itself has no
key. Upgrade/issuer/owner paths and ecrecover/permit gates are
the exposure. Readiness only, Q-Score separate from the security
score, never quantum-proof. Unguarded privileged functions,
tx.origin auth, ecrecover zero-signer acceptance, WOTS reuse and
hash truncation <128-bit are present-day flaws (cap 49).
"""
import re

import quantum_pq

DIALECTS = ("evm", "xlayer", "solidity")
STATUS_LINE = ("Quantum-readiness only; no CRQC exists today; not an "
               "active vulnerability — except unguarded privileged "
               "functions / tx.origin auth / ecrecover zero-signer "
               "(anyone today) and hash truncation <128-bit in a "
               "PQ construction.")
DISCLAIMER = ("Q-Score is a quantum-exposure class from source "
              "patterns (L1), separate from the security score. It "
              "does not prove safety against a future CRQC, and "
              "source cannot show who actually holds owner/proxy-"
              "admin/multisig keys on-chain, whether they are EOAs "
              "or contracts, or (X Layer) sequencer/bridge operator "
              "keys — scan the deployed address for that. Pattern "
              "scanner, not an audit.")
DEDUCTIONS = {"upgrade": 40, "owner_key": 30, "issuer": 25,
              "unguarded": 40, "tx_origin": 35, "curve_value": 20,
              "zero_signer": 35, "truncation_lt128": 25,
              "truncation_lt192": 10, "hndl": 15}
CREDITS = {"multisig": 10, "pq_ready": 15, "timelock": 10,
           "immutable": 10, "renounced": 20, "rotation": 5}
ACTIVE_CAP = 49
_GUARD = (r"onlyOwner|onlyRole|onlyAdmin|onlyMinter|onlyProxyAdmin|"
          r"onlyTimelock|onlyGovernance|onlyGuardian")


def _strip(src):
    return re.sub(r"//[^\n]*|/\*.*?\*/|\"[^\"]*\"|'[^']*'",
                  lambda m: " " * len(m.group(0)), src or "",
                  flags=re.S)


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_quantum_evm(source, dialect="evm"):
    if dialect not in DIALECTS:
        raise ValueError(f"unsupported dialect: {dialect} "
                         f"(use {'|'.join(DIALECTS)})")
    src = source or ""
    if not src.strip():
        raise ValueError("source is empty")
    text = _strip(src)
    lines = src.splitlines()
    findings, nodes, edges, deductions, credits = [], [], [], [], []
    seen_nodes = set()
    chain_note = ("X Layer (chain 196): the same secp256k1 key also "
                  "signs on Ethereum and every other EVM chain, so "
                  "recovery/replay crosses chains; sequencer and "
                  "bridge operator keys are not in this source. "
                  if dialect == "xlayer" else
                  "The same secp256k1 key signs on every EVM chain, "
                  "so recovery/replay crosses chains. ")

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
        r"multisig|multi_sig|GnosisSafe|\bSafe\b[^;]{0,40}threshold|"
        r"getThreshold|isOwner\s*\(|threshold[^;]{0,80}signers|"
        r"signers[^;]{0,80}threshold", text, re.I))
    timelock = bool(re.search(
        r"timelock|time_lock|TimelockController|onlyTimelock",
        text, re.I))
    pq = bool(re.search(r"ml_dsa|mldsa|falcon|slh_dsa|winternitz|"
                        r"\bwots\b|post_quantum|xmss|hash_based|"
                        r"sphincs", text, re.I))
    rotation = bool(re.search(
        r"function\s+(rotateSigner|setSigner|updateSigner|"
        r"transferOwnership|setOwner)\s*\(", text))
    # renounced only if constructor zeroes owner (proof, not the
    # mere presence of renounceOwnership in Ownable)
    renounced = bool(re.search(
        r"constructor\s*\([^)]*\)[^{]*\{[^}]*_?owner\s*=\s*"
        r"address\(0\)", text, re.S))

    def fn_guarded(name_rx):
        """True/False for first matching fn, None if absent."""
        for fm in re.finditer(
                r"function\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{", text):
            if not re.match(name_rx, fm.group(1)):
                continue
            tail = fm.group(3)
            body = text[fm.end():fm.end() + 800]
            if re.search(_GUARD, tail) or re.search(
                    r"msg\.sender\s*==\s*\w+|require\s*\(\s*"
                    r"msg\.sender|_checkOwner|_checkRole|"
                    r"hasRole\s*\([^)]*msg\.sender", body):
                return True
            return False
        return None

    holder = ("threshold multisig (secp256k1 signers)"
              if multisig else "single owner/admin key (secp256k1)")
    node("holder", "key", holder)

    # --- proxy upgrade / diamond / beacon
    m = re.search(r"upgradeTo|upgradeToAndCall|setImplementation|"
                  r"diamondCut|function\s+upgrade\w*\s*\(", text)
    if m:
        node("upgrade", "authority", "proxy upgrade")
        guarded = fn_guarded(r"upgrade\w*|setImplementation|diamondCut")
        if guarded is False:
            edge("anyone", "upgrade", "unguarded upgrade today")
            add("quantum-evm-unguarded-upgrade",
                "Upgrade without owner/admin guard — anyone today",
                "critical", "active", m.start(),
                "No onlyOwner/onlyRole/msg.sender check visible on "
                "the upgrade function: it may be permissionless "
                "right now. " + chain_note,
                "onlyOwner + timelock (or multisig proxy admin) on "
                "upgrade, or remove it for immutability.",
                "anyone -> upgrade -> contract code",
                DEDUCTIONS["unguarded"], "anyone")
        else:
            edge("holder", "upgrade", "proxy-admin upgrade")
            add("quantum-evm-upgrade-single-key",
                "Proxy upgrade held by curve-key admin",
                "high", "readiness", m.start(),
                "CRQC recovery of the proxy-admin/owner key yields "
                "upgrade = arbitrary logic over all state/funds. "
                + chain_note,
                "Multisig proxy admin + timelock, or remove upgrade "
                "for immutability; plan PQ signer migration.",
                f"{holder} -> upgrade -> contract code",
                DEDUCTIONS["upgrade"], "holder")
    # --- tx.origin auth (present-day)
    m = re.search(r"tx\.origin", text)
    if m and not re.search(r"tx\.origin\s*==\s*msg\.sender|"
                           r"msg\.sender\s*==\s*tx\.origin", text):
        edge("anyone", "admin", "tx.origin relay today")
        add("quantum-evm-tx-origin-auth",
            "tx.origin authorization — relayable today",
            "critical", "active", m.start(),
            "tx.origin auth passes through any intermediary the "
            "owner is tricked into calling; present-day takeover, "
            "no quantum computer needed.",
            "require(msg.sender == owner);",
            "anyone -> intermediary -> tx.origin gate",
            DEDUCTIONS["tx_origin"], "anyone")
    # --- issuer / privileged controls
    issuer_rx = (r"mint\w*|pause\w*|unpause|addBlackList|"
                 r"addBlacklist|blacklist\w*|setFee\w*|setTax\w*|"
                 r"setMinter|grantRole")
    m = re.search(r"function\s+(" + issuer_rx + r")\s*\(", text)
    if m:
        node("issuer", "authority", "issuer/privileged controls")
        if fn_guarded(issuer_rx) is False:
            edge("anyone", "issuer", "unguarded issuer today")
            add("quantum-evm-unguarded-issuer",
                "Privileged control without owner guard — anyone today",
                "critical", "active", m.start(),
                "No owner/role guard visible for mint/pause/"
                "blacklist/fee/grantRole: anyone may call "
                "it right now.",
                "onlyOwner/onlyRole on every privileged control.",
                "anyone -> issuer controls -> asset supply/funds",
                DEDUCTIONS["unguarded"], "anyone")
        else:
            edge("holder", "issuer", "owner/role issuer controls")
            add("quantum-evm-issuer-controls",
                "Mint/pause/blacklist/fee/roles held by curve key",
                "medium", "readiness", m.start(),
                "Recovered owner/admin key mints, freezes, "
                "blacklists, re-prices or withdraws. " + chain_note,
                "Multisig issuer, split roles, timelock; drop "
                "blacklist/pause if not needed.",
                f"{holder} -> issuer controls -> asset supply/funds",
                DEDUCTIONS["issuer"], "holder")
    # --- owner / AccessControl admin authority
    m = re.search(r"address\s+(?:public\s+)?_?owner\b|onlyOwner|"
                  r"DEFAULT_ADMIN_ROLE|AccessControl", text)
    if m and not renounced:
        node("admin", "authority", "owner/admin-gated methods")
        edge("holder", "admin", "onlyOwner/onlyRole")
        add("quantum-evm-owner-single-key",
            "Owner/admin authority is a curve-key account",
            "high", "readiness", m.start(),
            "CRQC recovery of the owner/admin key passes every "
            "onlyOwner/onlyRole gate in this contract; a "
            "DEFAULT_ADMIN_ROLE holder can also grant itself any "
            "role. " + chain_note,
            "Threshold multisig owner, split privileges, timelock; "
            "PQ migration path for signer rotation.",
            f"{holder} -> onlyOwner/onlyRole -> privileged methods",
            DEDUCTIONS["owner_key"], "holder")
    # --- ecrecover / ECDSA / permit value gates
    m = re.search(r"ecrecover\s*\(|ECDSA\.recover|"
                  r"SignatureChecker|isValidSignature|"
                  r"function\s+permit\s*\(", text)
    if m:
        window = text[m.start():m.start() + 2000]
        # zero-signer: recovered compared to a variable with no
        # address(0) rejection visible nearby (present-day forgery
        # when the expected signer can be 0 / recovery fails open)
        zero = re.search(r"ecrecover\s*\([^)]*\)\s*==\s*(\w+)", window)
        if zero and zero.group(1) not in ("owner",) and not re.search(
                r"!=\s*address\(0\)|==\s*address\(0\)", window):
            add("quantum-evm-ecrecover-zero-signer",
                "ecrecover result compared with no zero-address check",
                "high", "active", m.start(),
                "ecrecover returns address(0) on an invalid "
                "signature; comparing it to a caller-influenced "
                "signer without rejecting address(0) can pass "
                "today with a garbage signature.",
                "address s = ecrecover(h, v, r, s_); "
                "require(s != address(0) && s == expectedSigner);",
                "garbage signature -> address(0) -> value gate",
                DEDUCTIONS["zero_signer"], "anyone")
        elif re.search(r"transfer|withdraw|mint|execute|approve|"
                       r"permit|claim", window, re.I):
            node("curve-gate", "authority",
                 "secp256k1 signature gate")
            edge("curve-gate", "issuer", "signature authorizes value")
            add("quantum-evm-curve-verify-value",
                "secp256k1 ecrecover/permit gates value/authority",
                "medium", "readiness", m.start(),
                "Shor breaks secp256k1; forged signatures would "
                "authorize value movement. " + chain_note +
                "Bind chain/domain/nonce/deadline meanwhile "
                "(EIP-712) so one signature cannot replay.",
                "Add hash-based/PQ verification path; EIP-712 "
                "domain + nonce + deadline meanwhile.",
                "forged curve sig -> value gate",
                DEDUCTIONS["curve_value"], "curve")
    # --- other curve verify (P-256 / BLS): also Shor-broken
    m = re.search(r"secp256r1|P256|p256verify|BLS|blsVerify|"
                  r"pairing", text)
    if m and not any(f["id"] == "quantum-evm-curve-verify-value"
                     for f in findings):
        add("quantum-evm-curve-verify-value",
            "P-256/BLS curve verification gates authority",
            "medium", "readiness", m.start(),
            "secp256r1 and BLS are discrete-log curves: Shor "
            "breaks them like secp256k1 (passkeys/smart-account "
            "signers included).",
            "Plan hash-based/PQ verification; keep signer "
            "rotation so the curve can be swapped.",
            "forged curve sig -> value gate",
            DEDUCTIONS["curve_value"], "curve")
    # --- smart account / EIP-7702 delegation surface
    m = re.search(r"validateUserOp|EntryPoint|ERC4337|erc4337|"
                  r"EIP7702|eip7702|delegationDesignator|0xef0100",
                  text)
    if m:
        node("smart-account", "authority",
             "smart account / 7702 delegation")
        edge("holder", "smart-account",
             "curve signer validates user ops")
        add("quantum-evm-smart-account-curve",
            "Smart-account/7702 authority is a curve signer",
            "medium", "readiness", m.start(),
            "ERC-4337 validateUserOp and EIP-7702 delegation put "
            "account control behind a secp256k1/P-256 signer "
            "(passkeys included): CRQC recovery of that signer "
            "is account takeover, and a delegated EOA's code "
            "pointer is only as safe as its key.",
            "Keep signer rotation + session-key limits; plan "
            "hash-based/PQ validator module.",
            f"{holder} -> smart account -> account funds",
            DEDUCTIONS["curve_value"], "curve")
    # --- WOTS reuse / hash truncation / HNDL
    m = re.search(r"winternitz|\bwots\b", text, re.I)
    if m and re.search(r"reuse|same_key|sign_twice", text, re.I):
        add("quantum-evm-wots-reuse",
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
            add("quantum-evm-hash-truncation",
                f"PQ hash truncated to {bits} bits (<128)",
                "high", "active", m.start(),
                "Below 128-bit post-Grover security.",
                "Use >=256-bit hash output (Keccak-256/SHA-256).",
                "truncated hash -> forgeable PQ proof",
                DEDUCTIONS["truncation_lt128"], "trunc")
            break
        if bits < 192:
            add("quantum-evm-hash-truncation",
                f"PQ hash truncated to {bits} bits (<192)",
                "medium", "readiness", m.start(),
                "Thin margin after Grover.",
                "Use 256-bit hash output.",
                "truncated hash -> reduced PQ margin",
                DEDUCTIONS["truncation_lt192"], "trunc")
            break
    m = re.search(r"encrypted.*on.?chain|store.*ciphertext|"
                  r"sealed.*secret|ecies|ecdh|encrypt.*private", text, re.I)
    if m:
        add("quantum-evm-hndl-encrypted-onchain",
            "Encrypted secret stored on-chain (harvest-now)",
            "medium", "readiness", m.start(),
            "Ciphertext is public forever (every archive node); "
            "a future CRQC decrypts curve-based encryption "
            "(ECIES/ECDH) retroactively.",
            "Commit hashes only, never decryptable secrets; "
            "keep ciphertext off-chain with PQ key exchange.",
            "public ciphertext -> future decryption",
            DEDUCTIONS["hndl"], "hndl")
    exposed = any(d["points"] for d in deductions)
    if exposed and not pq and not rotation:
        add("quantum-evm-no-migration-path",
            "No PQ migration / signer-rotation path visible",
            "low", "readiness", 0,
            "No hash-based/PQ verify or signer-rotation hook: "
            "when curve keys must be retired, this contract "
            "cannot follow.",
            "Add owner/signer rotation + PQ verify path now.",
            "exposure with no exit", 0, "migration")
    if renounced:
        credits.append({"label": "Ownership renounced in source",
                        "points": CREDITS["renounced"],
                        "why": "no owner key gates privileged paths"})
    if not re.search(r"upgradeTo|setImplementation|diamondCut|"
                     r"function\s+upgrade\w*\s*\(", text) and exposed:
        credits.append({"label": "No upgrade path in source",
                        "points": CREDITS["immutable"],
                        "why": "code cannot be replaced by recovered key"})
    if multisig:
        credits.append({"label": "Threshold multisig holder",
                        "points": CREDITS["multisig"],
                        "why": "delays recovery; signers still curve keys"})
    if timelock:
        credits.append({"label": "Timelock on privileged path",
                        "points": CREDITS["timelock"],
                        "why": "recovery != instant takeover"})
    if rotation:
        credits.append({"label": "Signer/owner rotation hook",
                        "points": CREDITS["rotation"],
                        "why": "curve key can be retired/rotated"})
    if pq:
        credits.append({"label": "PQ/hash-based path present",
                        "points": CREDITS["pq_ready"],
                        "why": "migration hook exists in source"})
    # same holder key counted once at max; distinct groups sum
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
            elif group in ("holder", "anyone"):
                d["applied"] = 0
                d["note"] = "same holder/actor as max deduction"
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
        "kind": "quantum-evm", "dialect": dialect,
        "q_score": score, "grade": grade,
        "grade_label": {"A": "low exposure", "B": "moderate",
                        "C": "elevated", "D": "high",
                        "F": "critical exposure"}[grade],
        "status_line": STATUS_LINE, "disclaimer": DISCLAIMER,
        "counts": counts,
        "findings": findings, "deductions": deductions,
        "credits": credits, "active_high_cap_applied": capped,
        "exposure_graph": {"nodes": nodes, "edges": edges},
    }, source, dialect)
