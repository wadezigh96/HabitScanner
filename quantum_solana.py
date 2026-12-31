#!/usr/bin/env python3
"""Quantum Exposure Graph + Q-Score for Solana Rust/Anchor source.

Phase 9. Scores *what a future cryptographically relevant quantum
computer (CRQC) key-recovery would buy an attacker* over the
program's authority topology — not whether curves merely appear.

Honesty rules (design: habitscanner-audit/QUANTUM-SCANNER.md):
- Readiness only. No CRQC exists today; Ed25519/secp256k1/BLS
  exposure is not an active vulnerability. The only present-day
  flaws are WOTS one-time-key reuse and PQ hash truncation
  below 128 bits, which may be severity high.
- Q-Score (0-100) is separate from the security score and never
  merged into it; findings carry category "quantum-readiness"
  and evidence_tier "L1" (source pattern, not executed proof).
- No output ever claims a program is safe against a CRQC; the
  score is an exposure class over what the source shows. Deploy
  metadata (the actual on-chain upgrade authority) is not in
  source, so absence of a finding is not absence of exposure.
- Exposure is transitive: a PDA fund authority inherits the
  exposure of the program's upgrade authority and of a multisig
  signer set (those signers are Ed25519 keys). The same key
  controlling several roles is deducted once, at the maximum.
- Signature detectors require dataflow to a value gate (verify
  and value movement in the same function), not mere presence.
"""
import re

import quantum_pq

STATUS_LINE = (
    "Quantum-readiness only; no CRQC exists today; not an active "
    "vulnerability — except WOTS-reuse and hash-truncation "
    "<128-bit findings, which are present-day flaws in a PQ "
    "construction.")
DISCLAIMER = (
    "Q-Score is a quantum-exposure class from source patterns "
    "(L1), separate from the security score. It does not prove "
    "safety against a future CRQC, and source alone cannot show "
    "the deployed upgrade/mint authority — check on-chain "
    "metadata. Pattern scanner, not an audit.")

# Deductions / credits (design section 2 + bench amendments).
DEDUCTIONS = {
    "upgrade_keypair": 40,
    "mint_uncapped": 25,
    "mint_capped": 10,
    "freeze": 10,
    "permanent_delegate": 25,
    "single_key_vault": 30,
    "ed25519_value": 20,
    "secp256k1_value": 20,
    "bls_value": 15,
    "wots_reuse": 25,
    "truncation_lt192": 10,
    "truncation_lt128": 25,
    "hndl": 15,
    "no_migration": 0,  # marker; exposure already deducted above
}
CREDITS = {
    "pda_only": 0,          # baseline safe pattern
    "pq_registry": 15,
    "wots_correct": 15,
    "burned": 20,
    "multisig_ge3": 10,     # delays recovery; does not fix it
}
ACTIVE_HIGH_CAP = 49

_VALUE = re.compile(
    r"\b(transfer|withdraw|mint_to|mint|burn|claim|drain|payout|"
    r"lamports\s*\)\s*[-+]=|try_borrow_mut_lamports|invoke_signed|"
    r"token::transfer|system_instruction::transfer|send_lamports|"
    r"release_funds|pay_out)\b", re.I)
_SIGNER_EQ = re.compile(
    r"(has_one\s*=\s*(\w+)|"
    r"require_keys_eq!\s*\(\s*(?:ctx\.accounts\.|accounts\.)?"
    r"(\w+)\.key\(\)|"
    r"(?:ctx\.accounts\.)?(\w+)\.key\(\)\s*==|"
    r"==\s*(?:ctx\.accounts\.)?(\w+)\.key\(\)|"
    r"constraint\s*=[^]]*\.key\(\)\s*==)", re.I)
_PDA = re.compile(
    r"(seeds\s*=\s*\[|find_program_address|create_program_address|"
    r"invoke_signed|seeds\s*=\s*\w+::SEED|bump\s*=\s*\w+\.bump)", re.I)
_MULTISIG = re.compile(r"\b(multisig|squads|multi_sig)\b", re.I)
_THRESHOLD = re.compile(
    r"(?:threshold|multisig_threshold|required_signatures|"
    r"signatures_required)\s*[:=]\s*(\d+)", re.I)
_TIMELOCK = re.compile(r"\b(timelock|time_lock|delay_slots|"
                       r"execution_delay)\b", re.I)
_BURNED = re.compile(
    r"(upgrade_authority\s*[:=]\s*None|"
    r"set_upgrade_authority\s*\([^)]*,\s*None\s*\)|"
    r"set_upgrade_authority\s*\(\s*None|"
    r"\bimmutable_program\b|authority_burned|burn_authority)", re.I)
_MIGRATION = re.compile(
    r"(pq_registry|pq_key_registry|post_quantum|ml_dsa|mldsa|"
    r"falcon|slh_dsa|winternitz\w*|\bwots\w*|rotate_authority|"
    r"authority_rotation|migrate_authority|quantum_migration|"
    r"hash_based_signature|xmss)", re.I)
_PQ_VERIFY = re.compile(
    r"(ml_dsa\w*\s*\(|mldsa\w*\s*\(|falcon\w*verify|"
    r"slh_dsa\w*\s*\(|pq_verify|verify_pq|verify_ml_dsa|"
    r"verify_falcon|verify_slh)", re.I)
_WOTS = re.compile(r"\b(wots|winternitz|lamport_signature|xmss)\w*",
                   re.I)
_WOTS_CONSUME = re.compile(
    r"(close_account|close\s*=\s*\w+|rotate\w*\s*\(|"
    r"one_time|consumed\s*=\s*true|spent\s*=\s*true|"
    r"used\s*=\s*true|nonce_burn|burn_nonce|mark_spent|"
    r"key_consumed|invalidate\w*\s*\()", re.I)


def _strip_test_and_comments(src):
    """Blank #[cfg(test)]/#[test] blocks and comments, preserving
    line numbers (chars -> spaces, newlines kept)."""
    chars = list(src)
    # comments (naive: // inside a string literal is rare in the
    # authority patterns we match; seeds use byte strings)
    for m in re.finditer(r"//[^\n]*|/\*.*?\*/", src, re.S):
        for i in range(m.start(), m.end()):
            if chars[i] != "\n":
                chars[i] = " "
    text = "".join(chars)
    for pat in (r"#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+\w+\s*\{",
                r"#\[test\]\s*(?:pub\s+)?fn\s+\w+\s*\([^)]*\)"
                r"(?:\s*->\s*[^{]+)?\{"):
        while True:
            m = re.search(pat, text)
            if not m:
                break
            depth, i = 1, m.end()
            while i < len(text) and depth:
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
            for j in range(m.start(), i):
                if chars[j] != "\n":
                    chars[j] = " "
            text = "".join(chars)
    return text


def _functions(text):
    """[(name, start, end, body)] by brace matching."""
    out = []
    for m in re.finditer(r"\bfn\s+(\w+)\s*(?:<[^>]*>)?\s*\(", text):
        # skip the parameter list first: it may contain ';'
        # (e.g. sig: [u8; 64]) and '>' generics.
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
        brace = text.find("{", i)
        semi = text.find(";", i)
        if brace < 0 or (0 <= semi < brace):
            continue
        depth, i = 1, brace + 1
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        out.append((m.group(1), m.start(), i, text[brace:i]))
    return out


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def _evidence(src_lines, line):
    if 1 <= line <= len(src_lines):
        return src_lines[line - 1].strip()[:200]
    return ""


def _ident(raw, fallback):
    """Normalize an authority expression to a key-group name."""
    if not raw:
        return fallback
    raw = raw.strip().strip(",)").strip()
    raw = re.sub(r"^(ctx\.accounts\.|accounts\.|self\.)", "", raw)
    raw = re.sub(r"\.(key\(\)|key|pubkey\(\))$", "", raw)
    raw = raw.lstrip("&*")
    m = re.match(r"(\w+)", raw)
    return m.group(1).lower() if m else fallback


class _Scan:
    def __init__(self, source):
        self.src = source or ""
        self.lines = self.src.splitlines()
        self.text = _strip_test_and_comments(self.src)
        self.fns = _functions(self.text)
        self.findings = []
        self.nodes = []
        self.edges = []
        self._node_ids = set()
        self.deductions = []   # {label, points, group, applied}
        self.credits = []
        self.burned = bool(_BURNED.search(self.text))
        th = [int(x) for x in _THRESHOLD.findall(self.text)]
        self.multisig = bool(_MULTISIG.search(self.text))
        self.threshold = max(th) if th else None
        self.multisig_ge3 = bool(self.multisig
                                 and (self.threshold or 0) >= 3)
        self.timelock = bool(_TIMELOCK.search(self.text))
        self.has_pda = bool(_PDA.search(self.text))
        self.has_migration = bool(_MIGRATION.search(self.text))
        self.authority_groups = set()  # key groups with exposure

    # -- helpers -------------------------------------------------
    def node(self, nid, kind, label):
        if nid not in self._node_ids:
            self._node_ids.add(nid)
            self.nodes.append({"id": nid, "kind": kind,
                               "label": label})
        return nid

    def edge(self, src, dst, relation):
        e = {"from": src, "to": dst, "relation": relation}
        if e not in self.edges:
            self.edges.append(e)

    def add(self, fid, title, severity, pos, why, fix, path,
            deduction=0, group=None, present_day=False,
            readiness=None):
        # Multisig>=3 / timelock downgrade readiness severity one
        # notch (delays recovery, does not fix it); never touches
        # present-day highs.
        sev = severity
        note = ""
        if not present_day and (self.multisig_ge3 or self.timelock) \
                and sev in ("high", "medium"):
            sev = "medium" if sev == "high" else "low"
            note = (" Downgraded: multisig threshold >=3 / timelock "
                    "delays key recovery but its signers are still "
                    "Ed25519 keys — it does not fix the exposure.")
        line = _line_of(self.text, pos) if pos is not None else None
        f = {
            "id": fid, "title": title, "severity": sev,
            "quantum_severity": readiness or (
                "high-present-day" if present_day
                else f"readiness-{severity}"),
            "present_day": present_day,
            "category": "quantum-readiness",
            "evidence_tier": "L1",
            "line": line,
            "evidence": _evidence(self.lines, line) if line else "",
            "why": why + note,
            "fix": fix,
            "exposure_path": path,
            "deduction": deduction,
            "status_line": STATUS_LINE,
        }
        self.findings.append(f)
        if deduction:
            self.deductions.append(
                {"label": fid, "points": deduction, "group": group,
                 "applied": deduction})
            if group:
                self.authority_groups.add(group)
        return f

    def credit(self, label, points, why):
        if any(c["label"] == label for c in self.credits):
            return
        self.credits.append({"label": label, "points": points,
                             "why": why})

    def value_gate_fn(self, verify_pat):
        """Dataflow to a value gate, three shapes: verify+value in
        one fn; verify in a helper called by a value-moving fn
        (1-hop call graph); instructions-sysvar introspection of
        a precompile verify plus any value-moving fn in the
        program (relayed verify lives in another instruction of
        the same transaction). Mere presence with no value path
        anywhere stays clean."""
        verify_fns = {}
        for name, start, _end, body in self.fns:
            vm = verify_pat.search(body)
            if vm:
                verify_fns[name] = start + vm.start()
                if _VALUE.search(body):
                    return name, start + vm.start()
        for name, start, _end, body in self.fns:
            if not _VALUE.search(body):
                continue
            for helper, pos in verify_fns.items():
                if helper != name and re.search(
                        r"\b" + re.escape(helper) + r"\s*\(", body):
                    return name, pos
        if verify_fns and re.search(
                r"load_instruction_at|instructions_sysvar|"
                r"sysvar::instructions", self.text):
            for name, _s, _e, body in self.fns:
                if _VALUE.search(body):
                    return name, next(iter(verify_fns.values()))
        return None


def _detect_upgrade(s):
    if s.burned:
        s.node("upgrade-authority", "authority",
               "upgrade authority (burned/immutable)")
        s.credit("burned", CREDITS["burned"],
                 "upgrade authority burned/immutable: no key to "
                 "recover, program cannot be replaced")
        return None
    pat = re.compile(
        r"(set_upgrade_authority\s*\(([^)]*)\)|"
        r"upgrade_authority\s*:\s*Signer|"
        r"has_one\s*=\s*upgrade_authority|"
        r"bpf_loader_upgradeable::upgrade|"
        r"loader_upgradeable::upgrade)", re.I)
    # Prefer the call site: it names the actual key, which the
    # no-double-count grouping needs; a Signer field alone does
    # not say whether it is the same key as the vault authority.
    m = re.search(r"set_upgrade_authority\s*\(([^)]*)\)", s.text,
                  re.I)
    if m:
        arg = m.group(1)
    else:
        m = pat.search(s.text)
        if not m:
            return None
        arg = m.group(2) or ""
    # PDA / multisig upgrade authority: suppressed (transitive
    # exposure is then via multisig signers / program itself).
    ctx = s.text[max(0, m.start() - 300):m.end() + 300]
    if re.search(r"\bpda\b|find_program_address|seeds\s*=", ctx, re.I) \
            and not re.search(r"Signer", ctx):
        s.node("upgrade-authority", "authority",
               "upgrade authority (PDA)")
        return None
    group = _ident(arg.split(",")[-1] if "," in arg else arg,
                   "upgrade_authority")
    if group in ("none",):
        return None
    s.node("upgrade-authority", "authority",
           "upgrade authority (keypair)")
    s.node("program", "program", "program")
    s.edge("upgrade-authority", "program", "can-upgrade")
    return s.add(
        "quantum-upgrade-authority-keypair",
        "Keypair upgrade authority over the program",
        "high", m.start(),
        "A future CRQC recovering this Ed25519 key could replace "
        "the program bytecode and drain every account it controls, "
        "including PDA vaults (transitive exposure).",
        "Burn the upgrade authority, or move it to a PDA / "
        "multisig; if a keypair must stay, register PQ keys in "
        "the PQ Key Registry when it is live and plan rotation.",
        "attacker recovers upgrade key -> replaces program -> "
        "drains vault PDA / all program accounts",
        deduction=DEDUCTIONS["upgrade_keypair"], group=group)


def _detect_mint_freeze(s):
    roles = []  # (role, group, pos, points)
    capped = bool(re.search(r"\b(max_supply|supply_cap|mint_cap|"
                            r"hard_cap)\b", s.text, re.I))
    checks = [
        ("mint", re.compile(
            r"(?:mint::authority|mint_authority)\s*=\s*([\w.&()]+)|"
            r"AuthorityType::MintTokens[^;]*?Some\(\s*&?([\w.]+)|"
            r"initialize_mint\w*\s*\([^;]*?&\s*([\w.]+)\.key", re.I),
         DEDUCTIONS["mint_capped" if capped else "mint_uncapped"]),
        ("freeze", re.compile(
            r"(?:freeze_authority|mint::freeze_authority)\s*=\s*"
            r"([\w.&()]+)|AuthorityType::FreezeAccount[^;]*?"
            r"Some\(\s*&?([\w.]+)", re.I),
         DEDUCTIONS["freeze"]),
        # Token-2022 authorities (bench amendment).
        ("permanent-delegate", re.compile(
            r"(?:permanent_delegate|permanentDelegate)\s*[:=]\s*"
            r"(?:Some\(\s*&?)?([\w.]+)", re.I),
         DEDUCTIONS["permanent_delegate"]),
        ("transfer-hook", re.compile(
            r"(?:transfer_hook_authority|transfer_hook::authority)"
            r"\s*[:=]\s*(?:Some\(\s*&?)?([\w.]+)", re.I),
         DEDUCTIONS["freeze"]),
        ("close-authority", re.compile(
            r"(?:close_authority|mint_close_authority)\s*[:=]\s*"
            r"(?:Some\(\s*&?)?([\w.]+)", re.I),
         DEDUCTIONS["freeze"]),
        ("durable-nonce", re.compile(
            r"(?:nonce_authority|durable_nonce_authority)\s*[:=]\s*"
            r"(?:Some\(\s*&?)?([\w.]+)", re.I),
         DEDUCTIONS["freeze"]),
    ]
    for role, pat, points in checks:
        m = pat.search(s.text)
        if not m:
            continue
        raw = next((g for g in m.groups() if g), "")
        if raw.lower() in ("none", "pda", "vault_pda"):
            continue
        ctx = s.text[max(0, m.start() - 200):m.end() + 200]
        if re.search(r"seeds\s*=\s*\[", ctx) and "Signer" not in ctx \
                and re.search(r"\bpda\b", ctx, re.I):
            continue  # PDA authority: suppressed
        roles.append((role, _ident(raw, role), m.start(), points))
    if not roles:
        return None
    # Same key across roles counts once at max; distinct keys sum
    # their per-role maxima.
    by_group = {}
    for role, group, pos, points in roles:
        by_group.setdefault(group, []).append((role, pos, points))
    total = sum(max(p for _r, _pos, p in v)
                for v in by_group.values())
    names = ", ".join(sorted({r for r, _g, _p, _pts in roles}))
    s.node("mint-freeze-authority", "authority",
           f"token authority keypair ({names})")
    s.node("mint", "fund-account", "mint / token supply")
    s.edge("mint-freeze-authority", "mint", "can-mint")
    # Group for cross-detector no-double-count: only when a single
    # key holds every role can the whole deduction merge.
    group = next(iter(by_group)) if len(by_group) == 1 else None
    return s.add(
        "quantum-mint-freeze-authority-keypair",
        f"Keypair token authority ({names})",
        "medium", roles[0][2],
        "Recovering this key lets an attacker mint"
        + (" (uncapped supply)" if not capped else " up to the cap")
        + ", freeze accounts, or exercise Token-2022 delegate / "
          "hook / close powers, depending on the role held.",
        "Move mint/freeze/delegate/hook/close authority to a PDA "
        "or multisig, cap supply, or burn the authority; register "
        "PQ keys when the registry is live if a keypair must stay.",
        "attacker recovers token authority key -> mints / freezes "
        "/ delegates -> extracts token value",
        deduction=total, group=group)


def _detect_single_key_vault(s):
    for name, start, _end, body in s.fns:
        # Name-independent (a renamed settle() drains too), but
        # fund-context required so a user moving their own funds
        # is not a pooled-vault single-key exposure.
        ctx = s.text[max(0, start - 800):start] + body
        if not re.search(r"vault|treasury|escrow|\bpool\b|fund",
                         ctx, re.I):
            continue
        eq = _SIGNER_EQ.search(body) or _SIGNER_EQ.search(
            s.text[max(0, start - 800):start])
        if not eq or not _VALUE.search(body):
            continue
        if _WOTS.search(body) or _PQ_VERIFY.search(body):
            continue  # hash-based / PQ gate, not a single Ed25519 key
        group = _ident(next((g for g in eq.groups()[1:] if g),
                             None),
                       "authority")
        s.node("vault-owner", "authority",
               "single keypair vault authority")
        s.node("vault", "fund-account", "vault / fund account")
        s.edge("vault-owner", "vault", "can-drain")
        return s.add(
            "quantum-single-key-vault-drain",
            "Single keypair can move vault funds",
            "high", start,
            f"{name}() moves value gated only by one Signer "
            "equality check; recovering that Ed25519 key drains "
            "the vault even if the vault itself is a PDA.",
            "Gate withdrawals with a PDA authority plus multisig "
            "threshold >=3, a timelock, or a hash-based (WOTS) / "
            "PQ signature; no single Ed25519 key should drain.",
            "attacker recovers vault authority key -> signs "
            f"{name}() -> drains vault",
            deduction=DEDUCTIONS["single_key_vault"], group=group)
    return None


def _detect_signature_value(s, fid, title, verify_pat, points,
                            why, fix, path, node_label):
    hit = s.value_gate_fn(verify_pat)
    if not hit:
        return None
    name, pos = hit
    nid = fid.replace("quantum-", "verify-")
    s.node(nid, "verify-site", node_label)
    s.node("vault", "fund-account", "vault / fund account")
    s.edge(nid, "vault", "authorizes-value")
    return s.add(fid, title, "medium", pos,
                 why.format(fn=name), fix, path, deduction=points)


def _detect_wots_reuse(s):
    m = _WOTS.search(s.text)
    if not m or not re.search(r"verify|signature|spend|open|close",
                              s.text, re.I):
        return None
    if _WOTS_CONSUME.search(s.text):
        s.node("wots", "protection", "WOTS one-time vault")
        s.credit("wots_correct", CREDITS["wots_correct"],
                 "WOTS vault with one-time consumption "
                 "(close/rotate/nonce burn after verify)")
        return None
    s.node("wots", "verify-site", "WOTS verify (reusable)")
    s.node("vault", "fund-account", "vault / fund account")
    s.edge("wots", "vault", "authorizes-value")
    return s.add(
        "quantum-wots-reuse",
        "WOTS one-time key can be reused (present-day flaw)",
        "high", m.start(),
        "Each WOTS signature reveals roughly half the secret; "
        "without one-time consumption (close/rotate/nonce burn) "
        "a second spend is forgeable TODAY, no quantum computer "
        "needed. This is an active flaw in the PQ scheme.",
        "Enforce one-time keys: close and reopen the vault (or "
        "rotate / burn a nonce) after every WOTS verify so a key "
        "can never sign twice.",
        "attacker observes one WOTS signature -> forges second "
        "spend -> drains vault (present-day)",
        deduction=DEDUCTIONS["wots_reuse"], present_day=True)


def _detect_truncation(s):
    # Context-aware: only inside a PQ signature/commitment
    # construction; discriminators, PDA seeds and checksums are
    # not PQ security parameters.
    if not re.search(r"wots|winternitz|lamport|xmss|ml_dsa|falcon|"
                     r"slh_dsa|post_quantum|hash_based|pq_", s.text,
                     re.I):
        return None
    worst = None  # (bits, pos)
    pats = [
        (re.compile(r"(?:truncat\w*|hash_len|digest_len|"
                    r"commitment_len|root_len)\w*\s*[:=]\s*(\d+)",
                    re.I), "bytes_or_bits"),
        (re.compile(r"\[\s*u8\s*;\s*(\d+)\s*\][^\n]{0,60}"
                    r"(?:hash|digest|commitment|merkle|root|wots)",
                    re.I), "bytes"),
        (re.compile(r"(?:hash|digest|commitment|merkle|root|wots)"
                    r"[^\n]{0,60}\[\s*u8\s*;\s*(\d+)\s*\]", re.I),
         "bytes"),
        (re.compile(r"\.truncate\(\s*(\d+)\s*\)", re.I), "bytes"),
        (re.compile(r"\[\s*\.\.\s*(\d+)\s*\][^\n]{0,40}"
                    r"(?:hash|digest|commitment)", re.I), "bytes"),
    ]
    for pat, kind in pats:
        for m in pat.finditer(s.text):
            ctx = s.text[max(0, m.start() - 160):m.end() + 160]
            if re.search(r"discriminator|checksum|pda|seed", ctx,
                         re.I) and not _WOTS.search(ctx) \
                    and not re.search(r"pq_|post_quantum|ml_dsa|"
                                      r"falcon|slh", ctx, re.I):
                continue
            val = int(m.group(1))
            bits = val * 8 if (kind == "bytes" or val <= 64) else val
            if bits < 192 and (worst is None or bits < worst[0]):
                worst = (bits, m.start())
    if not worst:
        return None
    bits, pos = worst
    present = bits < 128
    return s.add(
        "quantum-hash-truncation",
        f"PQ hash truncated to {bits} bits",
        "high" if present else "medium", pos,
        f"A {bits}-bit truncated hash in a PQ construction gives "
        f"at most {bits}-bit preimage security"
        + (" — below 128 bits this is a present-day weakness, "
           "not only a quantum-readiness gap." if present else
           "; target 256-bit preimage (collision resistance "
           "needs more)."),
        "Use at least 224-256 bits (28-32 bytes) for PQ hash "
        "commitments / WOTS chains; do not truncate below 192.",
        f"attacker brute-forces {bits}-bit hash -> forges PQ "
        "commitment / signature -> drains vault",
        deduction=DEDUCTIONS["truncation_lt128" if present
                             else "truncation_lt192"],
        present_day=present)


def _detect_hndl(s):
    pat = re.compile(
        r"(encrypted_\w+|ciphertext|ecdh\w*|shared_secret|"
        r"x25519\w*|diffie_hellman)\s*[:=]", re.I)
    m = pat.search(s.text)
    if not m:
        return None
    s.node("encrypted-state", "fund-account",
           "encrypted / ECDH-derived data on-chain")
    return s.add(
        "quantum-hndl-encrypted-onchain",
        "Encrypted / ECDH-derived secret persisted on-chain "
        "(harvest-now-decrypt-later)",
        "medium", m.start(),
        "On-chain ciphertext and ECDH-derived keys are public "
        "forever; a future CRQC (or classical break) decrypts "
        "harvested data retroactively.",
        "Never store ECDH-encrypted secrets on-chain; store hash "
        "commitments, keep ciphertext off-chain, and plan a PQ "
        "KEM migration for key exchange.",
        "attacker harvests ciphertext today -> decrypts with "
        "future CRQC -> recovers secret / funds",
        deduction=DEDUCTIONS["hndl"])


def _detect_pda_safe(s, upgrade_finding, single_key_finding):
    m = re.search(r"seeds\s*=\s*\[|find_program_address", s.text)
    if not m or not re.search(r"vault|fund|token|treasury|escrow",
                              s.text, re.I):
        return None
    s.node("vault-pda", "fund-account",
           "PDA fund authority (hashed seeds, off-curve)")
    inherited = []
    if upgrade_finding:
        inherited.append("upgrade authority")
        s.edge("upgrade-authority", "vault-pda",
               "inherits-exposure-via-program-replacement")
    if single_key_finding:
        inherited.append("single vault key")
        s.edge("vault-owner", "vault-pda", "can-drain")
    if s.multisig:
        s.node("multisig", "authority",
               "multisig (Ed25519 signer set)")
        s.edge("multisig", "vault-pda", "controls")
        inherited.append("multisig Ed25519 signers")
    s.credit("pda_only", CREDITS["pda_only"],
             "PDA-only fund authority is the baseline safe "
             "pattern (no private key exists)")
    why = ("Funds sit under a PDA: hashed seeds, off-curve, no "
           "private key exists to recover.")
    if inherited:
        why += (" Transitive exposure remains via "
                + ", ".join(inherited)
                + " — the PDA inherits that exposure; the "
                  "deduction is counted there, not twice.")
    return s.add(
        "quantum-pda-safe", "PDA fund authority (credit)",
        "info", m.start(), why,
        "Keep fund authority PDA-only; remove keypair upgrade / "
        "single-key paths that reintroduce exposure transitively.",
        "no key exists for the PDA itself"
        + ("; exposure only via " + ", ".join(inherited)
           if inherited else " -> no direct key-recovery path"),
        deduction=0, readiness="info-credit")


def _detect_pq_registry(s):
    m = re.search(r"pq_registry|pq_key_registry|pq_commitment|"
                  r"registry_commitment|ml_dsa|mldsa", s.text, re.I)
    if not m:
        return None
    # Credit requires the PQ verify on a value path (same fn as
    # value movement, or a helper it calls) — an uncalled stub
    # earns nothing.
    verifies = bool(s.value_gate_fn(_PQ_VERIFY))
    # Credit only if the program actually verifies a PQ signature
    # AND the registry update authority is not a plain Ed25519
    # signer (bench amendment).
    plain_update = bool(re.search(
        r"(?:registry|pq)\w*update\w*[^}]{0,300}Signer", s.text,
        re.I | re.S)) and not (s.has_pda or s.multisig)
    if not verifies or plain_update:
        return None
    s.node("pq-registry", "protection",
           "PQ registry commitment + PQ verify")
    s.credit("pq_registry", CREDITS["pq_registry"],
             "PQ registry commitment present, program verifies "
             "PQ signatures, update authority is not a plain "
             "Ed25519 keypair")
    return s.add(
        "quantum-pq-registry-ready",
        "PQ registry / ML-DSA readiness (credit)",
        "info", m.start(),
        "Program verifies PQ signatures against a registry "
        "commitment and the registry update path is not a plain "
        "Ed25519 keypair, so authority can migrate without "
        "changing addresses.",
        "Keep the registry commitment current; budget typed-"
        "signature size for ML-DSA-44 v2 transactions.",
        "PQ signature path exists -> authority survives Ed25519 "
        "switch-off",
        deduction=0, readiness="info-credit")


def _detect_no_migration(s, exposed):
    if not exposed or s.has_migration:
        return None
    m = re.search(r"authority|admin|owner", s.text, re.I)
    return s.add(
        "quantum-no-migration-path",
        "Long-lived authority with no PQ migration path",
        "low", m.start() if m else 0,
        "A long-lived keypair authority is exposed (deducted "
        "above) and the source shows no PQ registry commitment, "
        "WOTS vault, or authority-rotation instruction to "
        "migrate before an Ed25519 switch-off.",
        "Add an authority-rotation instruction now; register PQ "
        "keys in the PQ Key Registry when live (Anza target "
        "Feb-Mar 2027) or move funds to a PDA / WOTS vault.",
        "exposed key stays exposed -> no migration before "
        "Ed25519 switch-off -> stranded / drained authority",
        deduction=DEDUCTIONS["no_migration"])


def grade_for(score):
    if score >= 85:
        return "A", "quantum-ready (exposure class only)"
    if score >= 70:
        return "B", "mostly PDA-safe"
    if score >= 50:
        return "C", "keypair-exposed"
    return "D", "single-key quantum drain"


def scan_quantum(source):
    """Quantum Exposure Graph + Q-Score over Solana Rust source."""
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source is empty — nothing to scan.")
    s = _Scan(source)
    upgrade = _detect_upgrade(s)
    mint = _detect_mint_freeze(s)
    single = _detect_single_key_vault(s)
    _detect_signature_value(
        s, "quantum-ed25519-value-authorization",
        "Relayed Ed25519 signature authorizes value",
        re.compile(r"ed25519_verify|ed25519_program|"
                   r"verify_ed25519|Ed25519Program|"
                   r"instructions::load_instruction_at[^\n]*"
                   r"ed25519", re.I),
        DEDUCTIONS["ed25519_value"],
        "{fn}() moves value on a relayed Ed25519 signature; "
        "recovering that key forges authorizations at will.",
        "Plan ML-DSA-44 typed signatures (SIMD-0759) or "
        "hash-based verify in-program; budget transaction size "
        "for the larger PQ signature.",
        "attacker recovers relayed-signer key -> forges Ed25519 "
        "authorization -> value transfer",
        "Ed25519 verify site")
    _detect_signature_value(
        s, "quantum-secp256k1-authorization",
        "secp256k1 signature authorizes value",
        re.compile(r"secp256k1_recover|secp256k1_program|"
                   r"Secp256k1Program|ecdsa_recover", re.I),
        DEDUCTIONS["secp256k1_value"],
        "{fn}() moves value on a secp256k1 (ECDSA) signature; "
        "Shor breaks ECDLP-256 the same way as Ed25519.",
        "Plan a PQ signature scheme for the bridge/relay path "
        "(ML-DSA-44 v2 or hash-based verify); do not add new "
        "secp256k1-authorized value paths.",
        "attacker recovers secp256k1 key -> forges authorization "
        "-> value transfer / bridge drain",
        "secp256k1 recover site")
    _detect_signature_value(
        s, "quantum-bls-trusted",
        "BLS / alt_bn128 pairing trusted for value or finality",
        re.compile(r"bls\w*verify|verify_bls|aggregate_verify|"
                   r"bls12_381|alt_bn128_pairing|"
                   r"alt_bn128_groth16|groth16_verify|"
                   r"pairing_check", re.I),
        DEDUCTIONS["bls_value"],
        "{fn}() trusts a BLS aggregate / alt_bn128 pairing "
        "result for value or finality; Shor breaks the pairing "
        "curve discrete log, so forged aggregates verify.",
        "Track hash-based aggregate replacements (Quantumglow "
        "XMSS-family direction) and avoid hard-coding BLS/"
        "pairing trust as the only value gate.",
        "attacker forges BLS aggregate / pairing proof -> "
        "program accepts finality -> value released",
        "BLS / alt_bn128 verify site")
    _detect_wots_reuse(s)
    _detect_truncation(s)
    _detect_hndl(s)
    _detect_pda_safe(s, upgrade, single)
    _detect_pq_registry(s)
    exposed = bool(upgrade or mint or single)
    _detect_no_migration(s, exposed)

    if s.multisig_ge3:
        s.credit("multisig_ge3", CREDITS["multisig_ge3"],
                 "multisig threshold >=3 delays key recovery "
                 "(signers are still Ed25519; does not fix it)")

    # No double-count: same key group deducted once at max.
    by_group = {}
    for d in s.deductions:
        if d["group"]:
            by_group.setdefault(d["group"], []).append(d)
    for group, ds in by_group.items():
        if len(ds) > 1:
            keep = max(ds, key=lambda d: d["points"])
            for d in ds:
                if d is not keep:
                    d["applied"] = 0
                    d["note"] = (f"same key as {keep['label']}; "
                                 "counted once at max")
    total_deduct = sum(d["applied"] for d in s.deductions)
    total_credit = sum(c["points"] for c in s.credits)
    score = max(0, min(100, 100 - total_deduct + total_credit))
    active_high = any(f["present_day"] and f["severity"] == "high"
                      for f in s.findings)
    capped = bool(active_high and score > ACTIVE_HIGH_CAP)
    if capped:
        score = ACTIVE_HIGH_CAP
    # Non-compensatory A: credits (e.g. burned +20) must not
    # erase a live >=25-point keypair exposure into
    # "quantum-ready" grade A. Values unchanged; cap at 84.
    credit_cap = bool(total_deduct >= 25 and score >= 85
                      and not capped)
    if credit_cap:
        score = 84
    grade, label = grade_for(score)
    counts = {}
    for f in s.findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return quantum_pq.enrich({
        "kind": "quantum-solana",
        "q_score": score,
        "grade": grade,
        "grade_label": label,
        "status_line": STATUS_LINE,
        "disclaimer": DISCLAIMER,
        "security_score_included": False,
        "active_high_cap_applied": capped,
        "credit_cap_applied": credit_cap,
        "counts": counts,
        "findings": s.findings,
        "exposure_graph": {"nodes": s.nodes, "edges": s.edges},
        "deductions": s.deductions,
        "credits": s.credits,
        "meta": {
            "evidence_tier": "L1",
            "category": "quantum-readiness",
            "multisig_threshold": s.threshold,
            "authority_burned": s.burned,
            "note": "seeded source patterns; deployed authority "
                    "metadata is not visible in source",
        },
    }, source, "solana")
