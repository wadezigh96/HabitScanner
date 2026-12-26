#!/usr/bin/env python3
"""Contract Bug Scanner — pattern-based scanner for Solidity/EVM and Rust/Solana.

Python standard library only. This is NOT an audit: it flags known risky
patterns and code misalignment, each with remediation guidance. A clean
result does not guarantee a contract is safe.
"""
import base64
import json
import os
import re
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
DISCLAIMER = ("Pattern scanner only — not an audit. It flags known risky patterns; "
              "a clean result does NOT guarantee the contract is safe. "
              "Get a professional audit before holding real funds.")

SEV_WEIGHT = {"critical": 35, "high": 22, "medium": 12, "low": 5, "info": 1}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def finding(fid, title, severity, confidence, evidence, why, fix, line=None):
    return {"id": fid, "title": title, "severity": severity,
            "confidence": confidence, "line": line,
            "evidence": (evidence or "").strip()[:300],
            "why": why, "fix": fix}


def score(findings):
    # Repeated findings of the same class count less each time, so one
    # pattern repeated 10x cannot alone zero the score.
    seen, penalty = {}, 0.0
    for f in findings:
        n = seen.get(f["id"], 0)
        seen[f["id"]] = n + 1
        penalty += SEV_WEIGHT.get(f["severity"], 0) * (1.0 if n == 0 else 0.34)
    return max(0, round(100 - penalty))


def summarize(kind, findings, meta=None):
    findings = sorted(findings, key=lambda f: (SEV_ORDER[f["severity"]], f["line"] or 0))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    s = score(findings)
    grade = ("A" if s >= 90 else "B" if s >= 75 else "C" if s >= 55
             else "D" if s >= 35 else "F")
    return {"kind": kind, "score": s, "grade": grade, "counts": counts,
            "findings": findings, "meta": meta or {}, "disclaimer": DISCLAIMER}


def lines_of(src):
    return src.splitlines()


def find_lines(src, pattern, flags=0):
    out = []
    rx = re.compile(pattern, flags)
    for i, ln in enumerate(lines_of(src), 1):
        if rx.search(ln):
            out.append((i, ln))
    return out


# ---------------------------------------------------------------- Solidity
def scan_solidity(src):
    f = []
    if not src or not src.strip():
        return summarize("solidity", [finding(
            "empty", "Empty source", "info", "high", "", "Nothing to scan.",
            "Paste Solidity source or scan a verified contract address.")])

    has_guard = bool(re.search(r"nonReentrant|ReentrancyGuard", src))
    pragma = re.search(r"pragma\s+solidity\s+([^;]+);", src)

    # --- pragma / version misalignment
    if not pragma:
        f.append(finding("no-pragma", "Missing solidity pragma", "medium", "high",
                         "", "Compiler version is unspecified; builds are not reproducible.",
                         "pragma solidity 0.8.24;  // pin an exact, recent version"))
    else:
        pv = pragma.group(1).strip()
        if pv.startswith("^") or pv.startswith(">") or "*" in pv or "||" in pv:
            f.append(finding("floating-pragma", "Floating pragma version", "low", "high",
                             pragma.group(0),
                             "A floating pragma can compile with an untested compiler version.",
                             "pragma solidity 0.8.24;  // exact version, no ^"))
        m = re.search(r"0\.(\d+)\.(\d+)", pv)
        if m and int(m.group(1)) < 8:
            f.append(finding("old-solidity", "Pre-0.8 Solidity: no built-in overflow checks",
                             "high", "high", pragma.group(0),
                             "Before 0.8.0 arithmetic wraps silently; overflow/underflow bugs are classic.",
                             "// Upgrade to >=0.8.0, or use OpenZeppelin SafeMath everywhere:\n"
                             "using SafeMath for uint256;\nbalance = balance.add(amount);"))
            if re.search(r"\bunchecked\s*\{", src):
                f.append(finding("pragma-feature-mismatch",
                                 "Misalignment: unchecked{} used with pre-0.8 pragma",
                                 "medium", "high", "unchecked {",
                                 "unchecked blocks exist only in >=0.8.0; code and pragma disagree.",
                                 "// Align pragma and code: pragma solidity 0.8.24;"))
        if m and int(m.group(1)) >= 8 and re.search(r"SafeMath", src):
            f.append(finding("redundant-safemath",
                             "Misalignment: SafeMath used on Solidity >=0.8",
                             "info", "medium", "SafeMath",
                             "0.8+ already checks overflow; SafeMath is dead weight and hides intent.",
                             "// Remove SafeMath; keep unchecked{} only where overflow is proven impossible."))

    # --- reentrancy: external call / value transfer without guard
    for i, ln in find_lines(src, r"\.call\s*(\{[^}]*\})?\s*\(|\.send\s*\(|\.transfer\s*\("):
        if not has_guard:
            f.append(finding("reentrancy-risk",
                             "External call / value transfer without reentrancy guard",
                             "high", "medium", ln,
                             "If state is updated after this call, a malicious receiver can re-enter and drain funds.",
                             "// Checks-Effects-Interactions + guard:\n"
                             "function withdraw() external nonReentrant {\n"
                             "    uint256 amt = balances[msg.sender];\n"
                             "    balances[msg.sender] = 0;          // effect first\n"
                             "    (bool ok, ) = msg.sender.call{value: amt}(\"\");\n"
                             "    require(ok, \"transfer failed\");\n}", i))
            break

    # --- unchecked low-level call return
    for i, ln in find_lines(src, r"^\s*[\w\.\[\]]+\.(call|send)\s*(\{[^}]*\})?\s*\("):
        if "=" not in ln and "require" not in ln and "if" not in ln:
            f.append(finding("unchecked-call", "Unchecked low-level call return value",
                             "high", "high", ln,
                             "call/send return false instead of reverting; failure is silently ignored.",
                             "(bool ok, ) = target.call(payload);\nrequire(ok, \"call failed\");", i))

    # --- tx.origin
    for i, ln in find_lines(src, r"tx\.origin"):
        f.append(finding("tx-origin", "tx.origin used (phishing-prone authorization)",
                         "high", "high", ln,
                         "tx.origin can be tricked via an intermediary contract; never use it for auth.",
                         "require(msg.sender == owner, \"not owner\");  // use msg.sender", i))

    # --- delegatecall
    for i, ln in find_lines(src, r"\.delegatecall\s*\("):
        user_input = bool(re.search(r"delegatecall\s*\(\s*(data|payload|_data|input|calldata)", ln)) \
            or "msg.data" in ln
        f.append(finding("delegatecall",
                         "delegatecall" + (" with user-controlled data" if user_input else ""),
                         "critical" if user_input else "medium",
                         "high" if user_input else "medium", ln,
                         "delegatecall runs foreign code in this contract's storage; "
                         "a bad target/data means full takeover.",
                         "// Only delegatecall to a fixed, trusted implementation (proxy pattern).\n"
                         "// Never take target or calldata from arbitrary callers.", i))

    # --- selfdestruct
    for i, ln in find_lines(src, r"selfdestruct\s*\(|suicide\s*\("):
        f.append(finding("selfdestruct", "selfdestruct present", "high", "high", ln,
                         "Contract can be destroyed and funds force-sent; also deprecated post-Cancun (EIP-6780).",
                         "// Remove selfdestruct. Use a pause + governed withdrawal instead.", i))

    # --- unlimited / unguarded mint
    for i, ln in find_lines(src, r"function\s+mint\s*\("):
        window = "\n".join(lines_of(src)[i - 1:i + 6])
        guarded = bool(re.search(r"onlyOwner|onlyRole|_checkRole|require\s*\(\s*msg\.sender", window))
        capped = bool(re.search(r"cap|maxSupply|MAX_SUPPLY|totalSupply\(\)\s*\+", src))
        if not guarded:
            f.append(finding("unguarded-mint", "Mint function without access control",
                             "critical", "medium", ln,
                             "Anyone may be able to mint unlimited tokens and dilute holders to zero.",
                             "function mint(address to, uint256 amt) external onlyOwner {\n"
                             "    require(totalSupply() + amt <= MAX_SUPPLY, \"cap exceeded\");\n"
                             "    _mint(to, amt);\n}", i))
        elif not capped:
            f.append(finding("uncapped-mint", "Mint has no visible supply cap",
                             "medium", "low", ln,
                             "A compromised owner key can inflate supply without limit.",
                             "// Add an immutable MAX_SUPPLY cap checked inside mint().", i))

    # --- sensitive setters without access control
    for i, ln in find_lines(src, r"function\s+(set\w+|update\w+|change\w+|withdraw\w*|pause|unpause|upgrade\w*)\s*\([^)]*\)\s*(external|public)"):
        window = "\n".join(lines_of(src)[i - 1:i + 8])
        if not re.search(r"onlyOwner|onlyRole|onlyAdmin|onlyProxyAdmin|ifAdmin|_checkRole|require\s*\(\s*msg\.sender|msg\.sender\s*==|initializer|reinitializer", window):
            if re.search(r"view|pure", ln):
                continue
            f.append(finding("unguarded-setter",
                             "Sensitive function without visible access control",
                             "high", "low", ln,
                             "State-changing admin-style function appears callable by anyone.",
                             "function setFee(uint256 f) external onlyOwner { fee = f; }", i))

    # --- proxy / upgradeable
    if re.search(r"UUPSUpgradeable|TransparentUpgradeableProxy|ERC1967Proxy|Initializable|_authorizeUpgrade", src):
        for i, ln in find_lines(src, r"UUPSUpgradeable|_authorizeUpgrade|Initializable"):
            f.append(finding("upgradeable-proxy", "Upgradeable proxy pattern",
                             "medium", "high", ln,
                             "Logic can be replaced by the upgrade authority; users must trust that key/multisig.",
                             "// Put upgrade authority behind a multisig + timelock; "
                             "guard _authorizeUpgrade with onlyOwner; disable initializers in constructor:\n"
                             "constructor() { _disableInitializers(); }", i))
            break
    if re.search(r"function\s+initialize\s*\(", src) and not re.search(r"initializer\b", src):
        for i, ln in find_lines(src, r"function\s+initialize\s*\("):
            f.append(finding("unprotected-initialize", "initialize() without initializer modifier",
                             "critical", "medium", ln,
                             "Anyone may re-initialize and seize ownership of an upgradeable contract.",
                             "function initialize(address owner_) external initializer { __Ownable_init(owner_); }", i))

    # --- timestamp / randomness
    for i, ln in find_lines(src, r"block\.timestamp|now\b"):
        if re.search(r"random|winner|lottery|seed|%|keccak256", "\n".join(lines_of(src)[max(0, i-2):i+1])):
            f.append(finding("timestamp-randomness", "block.timestamp in randomness/selection logic",
                             "high", "medium", ln,
                             "Validators can nudge timestamps; outcomes become manipulable.",
                             "// Use Chainlink VRF for randomness; timestamps only for coarse deadlines.", i))
            break
    else:
        hits = find_lines(src, r"block\.timestamp")
        if hits:
            i, ln = hits[0]
            f.append(finding("timestamp-dependence", "block.timestamp dependence",
                             "low", "medium", ln,
                             "Fine for deadlines, unsafe for precise timing or randomness.",
                             "// Accept ~15s validator drift; never derive randomness from timestamp.", i))
    for i, ln in find_lines(src, r"blockhash\s*\(|block\.prevrandao|block\.difficulty"):
        f.append(finding("weak-randomness", "Weak on-chain randomness source",
                         "high", "high", ln,
                         "blockhash/prevrandao are predictable or influenceable by validators.",
                         "// Use Chainlink VRF (verifiable randomness) instead.", i))
        break

    # --- zero-address checks on address setters / constructor-ish assignments
    for i, ln in find_lines(src, r"function\s+\w+\s*\([^)]*address\s+(_?\w+)"):
        param = re.search(r"address\s+(_?\w+)", ln)
        body = "\n".join(lines_of(src)[i - 1:i + 8])
        if param and re.search(r"(owner|admin|treasury|recipient|vault|fee|to)\b", ln, re.I):
            if not re.search(r"!=\s*address\(0\)|==\s*address\(0\)", body):
                f.append(finding("missing-zero-check",
                                 "No zero-address check on address parameter",
                                 "medium", "low", ln,
                                 "Setting a key address to 0x0 can permanently lock funds/admin.",
                                 f"require({param.group(1)} != address(0), \"zero address\");", i))
            break

    # --- ERC20 approve race (informational)
    if re.search(r"function\s+approve\s*\(", src) and not re.search(r"increaseAllowance|decreaseAllowance", src):
        for i, ln in find_lines(src, r"function\s+approve\s*\("):
            f.append(finding("approve-race", "ERC20 approve race condition (informational)",
                             "info", "medium", ln,
                             "Changing a non-zero allowance can be front-run to spend old + new amounts.",
                             "// Expose increaseAllowance/decreaseAllowance (OpenZeppelin ERC20 does).", i))
            break

    # --- assembly
    for i, ln in find_lines(src, r"\bassembly\s*\{"):
        f.append(finding("inline-assembly", "Inline assembly block", "medium", "high", ln,
                         "Assembly bypasses Solidity safety checks; needs manual review.",
                         "// Document invariants, prefer Solidity, add tests for edge cases.", i))
        break

    # --- unchecked ERC20 transfer return
    for i, ln in find_lines(src, r"^\s*[\w\.]+\.(transfer|transferFrom)\s*\("):
        if "=" not in ln and "require" not in ln and "safeTransfer" not in ln:
            f.append(finding("unchecked-erc20", "Unchecked ERC20 transfer return",
                             "medium", "medium", ln,
                             "Some tokens return false instead of reverting (or return nothing).",
                             "using SafeERC20 for IERC20;\ntoken.safeTransfer(to, amount);", i))
            break

    # --- misalignment: unused imports / vars, inconsistent visibility
    for m in re.finditer(r'import\s+(?:\{([^}]+)\}|"[^"]+"|\S+)\s*(?:from\s+"[^"]+")?;', src):
        names = []
        if m.group(1):
            names = [n.strip().split(" as ")[-1] for n in m.group(1).split(",")]
        for name in names:
            if name and len(re.findall(r"\b" + re.escape(name) + r"\b", src)) <= 1:
                line = src[:m.start()].count("\n") + 1
                f.append(finding("unused-import", f"Misalignment: unused import '{name}'",
                                 "info", "high", m.group(0),
                                 "Dead imports signal leftover code; reviewers can't tell what is live.",
                                 f"// Remove '{name}' from the import.", line))
    for i, ln in find_lines(src, r"^\s*(uint256|uint|address|bool|bytes32)\s+(private|internal|public)?\s*(_\w+|\w+)\s*;"):
        var = re.search(r"\b(_\w+|[a-z]\w*)\s*;", ln)
        if var and len(re.findall(r"\b" + re.escape(var.group(1)) + r"\b", src)) <= 1 \
                and "constant" not in ln and "immutable" not in ln:
            f.append(finding("unused-var", f"Misalignment: state variable '{var.group(1)}' never used",
                             "info", "medium", ln,
                             "Unused state wastes deployment gas and suggests unfinished logic.",
                             "// Remove it, or wire it into the logic it was meant for.", i))
    funcs = find_lines(src, r"function\s+\w+\s*\([^)]*\)\s*(external|public|internal|private)?")
    missing_vis = [(i, ln) for i, ln in funcs
                   if not re.search(r"\b(external|public|internal|private)\b", ln)
                   and "constructor" not in ln]
    for i, ln in missing_vis[:3]:
        f.append(finding("missing-visibility", "Misalignment: function without explicit visibility",
                         "low", "medium", ln,
                         "Implicit visibility hides the intended interface (defaults differ by version).",
                         "// State visibility explicitly: external / public / internal / private.", i))
    if re.search(r"\bvar\s+\w+\s*=", src):
        for i, ln in find_lines(src, r"\bvar\s+\w+\s*="):
            f.append(finding("deprecated-var", "Deprecated 'var' keyword", "low", "high", ln,
                             "'var' infers surprising types and was removed in modern Solidity.",
                             "// Declare the explicit type, e.g. uint256 x = ...;", i))
            break
    if re.search(r"\bthrow\b|sha3\s*\(|suicide\s*\(", src):
        f.append(finding("deprecated-syntax", "Deprecated syntax (throw/sha3/suicide)",
                         "low", "high", "", "Old syntax signals an unmaintained codebase.",
                         "// throw -> revert(); sha3 -> keccak256(); suicide -> (remove)."))
    return summarize("solidity", f, {"lines": len(lines_of(src))})


# ------------------------------------------------------------------- Rust
def scan_rust(src):
    f = []
    if not src or not src.strip():
        return summarize("rust", [finding(
            "empty", "Empty source", "info", "high", "", "Nothing to scan.",
            "Paste Rust/Anchor source or scan a Solana program address.")])
    is_anchor = bool(re.search(r"anchor_lang|#\[program\]|derive\(Accounts\)", src))

    # missing signer check: AccountInfo / UncheckedAccount without Signer
    for i, ln in find_lines(src, r"UncheckedAccount|AccountInfo<'info>"):
        window = "\n".join(lines_of(src)[max(0, i - 3):i + 2])
        if "Signer" not in window and "CHECK" not in window:
            f.append(finding("unchecked-account",
                             "Unchecked account without documented CHECK / signer validation",
                             "high", "medium", ln,
                             "UncheckedAccount skips Anchor validation; a fake account can be passed in.",
                             "/// CHECK: validated manually below\n"
                             "pub authority: Signer<'info>,  // prefer Signer where a signature is required\n"
                             "// or: require_keys_eq!(account.key(), expected);", i))
            break
    if is_anchor and not re.search(r"Signer<'info>|is_signer", src):
        f.append(finding("no-signer-check", "No signer check anywhere in program",
                         "critical", "medium", "",
                         "Without Signer/is_signer, anyone can call privileged instructions.",
                         "pub authority: Signer<'info>,\n// native: if !account.is_signer { return Err(ProgramError::MissingRequiredSignature); }"))
    for i, ln in find_lines(src, r"is_signer"):
        window = "\n".join(lines_of(src)[i - 1:i + 3])
        if "if" not in ln and "require" not in window and "assert" not in window:
            f.append(finding("signer-not-enforced", "is_signer read but maybe not enforced",
                             "medium", "low", ln,
                             "Reading is_signer without returning an error does not authenticate anyone.",
                             "if !authority.is_signer { return Err(ProgramError::MissingRequiredSignature); }", i))
            break

    # missing owner check (native)
    if not is_anchor and re.search(r"AccountInfo", src) and not re.search(r"\.owner\s*==|owner\s*!=", src):
        f.append(finding("missing-owner-check", "No account owner check found",
                         "high", "low", "",
                         "Accounts not owned by your program can carry forged data.",
                         "if account.owner != program_id { return Err(ProgramError::IncorrectProgramId); }"))
    if is_anchor:
        for i, ln in find_lines(src, r"pub\s+\w+:\s*Account<'info,\s*\w+>"):
            window = "\n".join(lines_of(src)[max(0, i - 4):i])
            if "constraint" not in window and "has_one" not in window and "seeds" not in window:
                f.append(finding("anchor-no-constraint",
                                 "Anchor account without constraint/has_one/seeds nearby",
                                 "medium", "low", ln,
                                 "Type alone doesn't bind this account to the expected authority/PDA.",
                                 "#[account(has_one = authority)]\npub vault: Account<'info, Vault>,", i))
                break

    # PDA issues
    for i, ln in find_lines(src, r"find_program_address|create_program_address"):
        window = "\n".join(lines_of(src)[i - 1:i + 3])
        if "bump" not in window and "find_program_address" in ln:
            f.append(finding("pda-bump", "PDA derived without storing/using canonical bump",
                             "medium", "low", ln,
                             "Non-canonical bumps can create duplicate PDAs for the same seeds.",
                             "let (pda, bump) = Pubkey::find_program_address(seeds, program_id);\n"
                             "// store bump; validate with seeds + &[bump] in Anchor: seeds=[...], bump=vault.bump", i))
            break
    if re.search(r"seeds\s*=", src) and not re.search(r"bump", src):
        f.append(finding("pda-no-bump", "Anchor seeds without bump validation",
                         "medium", "medium", "seeds = [...]",
                         "Without bump, account substitution with a different PDA is easier.",
                         "#[account(seeds = [b\"vault\", authority.key().as_ref()], bump)]"))

    # arithmetic overflow
    for i, ln in find_lines(src, r"\b\w+\s*(\+=|-=|\*=)\s*[\w\.\(\)]+;"):
        if "checked_" not in ln and "saturating_" not in ln and "wrapping_" not in ln:
            f.append(finding("unchecked-arithmetic",
                             "Unchecked arithmetic (overflow wraps in release builds)",
                             "high", "medium", ln,
                             "Solana programs build in release mode: overflow wraps silently instead of panicking.",
                             "balance = balance.checked_add(amount).ok_or(ErrorCode::Overflow)?;", i))
            break
    if re.search(r"overflow-checks\s*=\s*true", src):
        pass
    # unwrap / expect in program code
    unwraps = find_lines(src, r"\.unwrap\(\)|\.expect\(")
    if unwraps:
        i, ln = unwraps[0]
        f.append(finding("unwrap-in-program",
                         f"unwrap()/expect() in program code ({len(unwraps)} occurrence(s))",
                         "medium", "high", ln,
                         "A panic aborts the transaction and can brick instructions on edge-case input.",
                         "// Propagate errors instead:\nlet v = value.ok_or(ErrorCode::InvalidInput)?;", i))
    # unsafe / transmute / raw pointers
    for i, ln in find_lines(src, r"\bunsafe\s*\{|transmute|from_raw_parts"):
        f.append(finding("unsafe-rust", "unsafe block / transmute", "high", "high", ln,
                         "Unsafe code bypasses Rust guarantees; classic source of memory bugs.",
                         "// Prefer safe parsing (try_from_slice / Anchor account types); "
                         "document every unsafe invariant.", i))
        break
    # CPI without program id check
    for i, ln in find_lines(src, r"\binvoke(_signed)?\s*\("):
        window = "\n".join(lines_of(src)[max(0, i - 4):i + 2])
        if "program_id" not in window and "CpiContext" not in window:
            f.append(finding("cpi-unchecked", "CPI invoke without visible program-id check",
                             "high", "low", ln,
                             "Invoking an attacker-supplied program can drain accounts via fake CPI.",
                             "// Verify target program id first, or use Anchor CpiContext with a typed Program<'info, T>.", i))
            break
    # close / lamport drain without authority
    for i, ln in find_lines(src, r"close\s*=\s*\w+|lamports\(\)\.borrow_mut\(\)\s*="):
        window = "\n".join(lines_of(src)[max(0, i - 4):i + 1])
        if "has_one" not in window and "constraint" not in window and "Signer" not in src:
            f.append(finding("close-no-authority", "Account close / lamport move without authority constraint",
                             "high", "low", ln,
                             "Anyone might close the account and take its lamports.",
                             "#[account(mut, close = authority, has_one = authority)]", i))
            break
    # misalignment: TODO/FIXME, unused-looking, inconsistent error handling
    todos = find_lines(src, r"TODO|FIXME|XXX|unimplemented!|todo!")
    if todos:
        i, ln = todos[0]
        f.append(finding("todo-left", f"Misalignment: {len(todos)} TODO/FIXME/unimplemented marker(s)",
                         "low", "high", ln,
                         "Unfinished paths in deployed code are untested behavior.",
                         "// Finish or remove before deploy; never ship todo!() in a program.", i))
    if re.search(r"msg!\s*\(", src) and len(find_lines(src, r"msg!\s*\(")) > 10:
        f.append(finding("excess-logging", "Heavy msg! logging", "info", "medium", "msg!(...)",
                         "Logging burns compute units and can push transactions over budget.",
                         "// Trim logs in production builds."))
    if is_anchor and not re.search(r"declare_id!", src):
        f.append(finding("no-declare-id", "Misalignment: Anchor program without declare_id!",
                         "info", "medium", "",
                         "Program id binding is missing; deployment/config drift is likelier.",
                         "declare_id!(\"YourProgramId1111111111111111111111111111\");"))
    return summarize("rust", f, {"lines": len(lines_of(src)), "anchor": is_anchor})


# ----------------------------------------------------------------- network
def http_json(url, payload=None, timeout=15):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={
        "Content-Type": "application/json", "User-Agent": "contract-scanner/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


CHAINS = {
    "ethereum": {"id": 1, "rpc": "https://ethereum-rpc.publicnode.com",
                 "blockscout": "https://eth.blockscout.com"},
    "base": {"id": 8453, "rpc": "https://mainnet.base.org",
             "blockscout": "https://base.blockscout.com"},
    "arbitrum": {"id": 42161, "rpc": "https://arb1.arbitrum.io/rpc",
                 "blockscout": "https://arbitrum.blockscout.com"},
    "optimism": {"id": 10, "rpc": "https://mainnet.optimism.io",
                 "blockscout": "https://optimism.blockscout.com"},
    "polygon": {"id": 137, "rpc": "https://polygon-rpc.com",
                "blockscout": "https://polygon.blockscout.com"},
    "bsc": {"id": 56, "rpc": "https://bsc-dataseed.binance.org",
            "blockscout": "https://bsc.blockscout.com"},
}


def fetch_evm_source(chain, address):
    """Try Sourcify then Blockscout (both keyless). Returns (source, origin)."""
    cid = CHAINS[chain]["id"]
    try:
        data = http_json(f"https://sourcify.dev/server/v2/contract/{cid}/{address}?fields=sources")
        srcs = []
        def collect(obj):
            if isinstance(obj, dict):
                if isinstance(obj.get("content"), str) and (
                        obj.get("name", "x.sol").endswith(".sol")
                        or "contract" in obj["content"] or "pragma" in obj["content"]):
                    srcs.append(obj["content"])
                for v in obj.values():
                    collect(v)
            elif isinstance(obj, list):
                for v in obj:
                    collect(v)
        collect(data)
        if srcs:
            return "\n\n".join(srcs), "Sourcify (verified source)"
    except Exception:
        pass
    try:
        base = CHAINS[chain]["blockscout"]
        data = http_json(f"{base}/api/v2/smart-contracts/{address}")
        src = data.get("source_code") or ""
        extra = data.get("additional_sources") or []
        parts = [src] + [e.get("source_code", "") for e in extra if isinstance(e, dict)]
        joined = "\n\n".join(p for p in parts if p)
        if joined.strip():
            return joined, "Blockscout (verified source)"
    except Exception:
        pass
    return None, None


def scan_evm_address(chain, address):
    if chain not in CHAINS:
        raise ValueError(f"Unsupported chain: {chain}")
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address or ""):
        raise ValueError("Invalid EVM address (expected 0x + 40 hex chars).")
    meta = {"chain": chain, "address": address}
    src, origin = fetch_evm_source(chain, address)
    if src:
        meta["source"] = origin
        result = scan_solidity(src)
        result["kind"] = "evm"
        result["meta"].update(meta)
        return result
    # Bytecode-only fallback via public RPC
    meta["source"] = "NOT verified — bytecode-only checks"
    findings = [finding(
        "unverified-source", "Source code not verified on Sourcify/Blockscout",
        "medium", "high", address,
        "Without verified source, users cannot audit what this contract does. "
        "Bytecode checks below are shallow and can false-positive.",
        "// Verify source: forge verify-contract <addr> <Contract> --chain <id>\n"
        "// or upload to Sourcify so anyone can read the exact deployed code.")]
    try:
        rpc = http_json(CHAINS[chain]["rpc"], {
            "jsonrpc": "2.0", "id": 1, "method": "eth_getCode",
            "params": [address, "latest"]})
        code = (rpc.get("result") or "0x").lower()
    except Exception as e:
        code = "0x"
        meta["rpc_error"] = str(e)[:200]
    if code in ("0x", "0x0", ""):
        findings.append(finding(
            "no-code", "No contract code at this address", "info", "high", address,
            "This looks like an externally owned account (wallet), not a contract, "
            "or the RPC could not read it.",
            "// Double-check chain and address."))
        return summarize("evm", findings, meta)
    meta["bytecode_bytes"] = (len(code) - 2) // 2
    # crude opcode presence (may appear inside PUSH data -> low confidence)
    for op, name, sev, why, fix in [
        ("ff", "SELFDESTRUCT opcode possibly present", "medium",
         "Contract may be destructible (EIP-6780 limits this post-Cancun).",
         "// Verify source and remove selfdestruct paths."),
        ("f4", "DELEGATECALL opcode possibly present", "medium",
         "Proxy/delegatecall pattern: logic may be upgradeable by an authority.",
         "// Identify the implementation + upgrade authority; prefer multisig + timelock."),
        ("f0", "CREATE opcode possibly present", "info",
         "Contract can deploy other contracts.",
         "// Ensure deployed bytecode is fixed/known, not user-supplied."),
    ]:
        if op in code[2:]:
            findings.append(finding("bytecode-" + op, name, sev, "low",
                                    f"opcode 0x{op} in bytecode", why, fix))
    return summarize("evm", findings, meta)


# ------------------------------------------------------------------ Solana
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for c in s:
        if c not in B58:
            raise ValueError("Invalid base58 character.")
        n = n * 58 + B58.index(c)
    pad = len(s) - len(s.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * pad + body


def b58encode(b):
    pad = len(b) - len(b.lstrip(b"\x00"))
    n = int.from_bytes(b, "big") if b.strip(b"\x00") else 0
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * pad + out


SOLANA_RPC = "https://api.mainnet-beta.solana.com"
UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"


def solana_account(address):
    data = http_json(SOLANA_RPC, {"jsonrpc": "2.0", "id": 1,
                                  "method": "getAccountInfo",
                                  "params": [address, {"encoding": "base64"}]})
    return (data.get("result") or {}).get("value")


def scan_solana_address(address):
    raw = b58decode(address or "")
    if len(raw) != 32:
        raise ValueError("Invalid Solana address (expected base58, 32 bytes).")
    meta = {"address": address,
            "source": "Rust source is usually NOT published on-chain — "
                      "authority/upgradeability checks only. Paste source for code checks."}
    findings = []
    try:
        acct = solana_account(address)
    except Exception as e:
        meta["rpc_error"] = str(e)[:200]
        acct = None
    if not acct:
        findings.append(finding(
            "not-found", "Account not found on Solana mainnet", "info", "high", address,
            "Wrong address, wrong cluster, or account was closed.",
            "// Verify the program id on solscan.io / explorer.solana.com."))
        return summarize("solana", findings, meta)
    owner = acct.get("owner")
    meta.update({"owner": owner, "executable": bool(acct.get("executable")),
                 "lamports": acct.get("lamports")})
    if not acct.get("executable"):
        findings.append(finding(
            "not-program", "Account is not an executable program", "medium", "high",
            f"owner={owner}",
            "This is a data account, not a program; scanning it as a program is meaningless.",
            "// Scan the program id instead, or paste the Rust source."))
        return summarize("solana", findings, meta)
    if owner == UPGRADEABLE_LOADER:
        authority = None
        try:
            data = base64.b64decode(acct["data"][0])
            # Program state: u32 discriminator (2) + programdata pubkey (32)
            programdata = b58encode(data[4:36])
            meta["programdata"] = programdata
            pd = solana_account(programdata)
            if pd:
                pdata = base64.b64decode(pd["data"][0])
                # ProgramData: u32 disc (3) + u64 slot + u8 option + 32B authority
                if len(pdata) >= 45 and pdata[12] == 1:
                    authority = b58encode(pdata[13:45])
        except Exception as e:
            meta["parse_error"] = str(e)[:200]
        if authority:
            meta["upgrade_authority"] = authority
            findings.append(finding(
                "upgradeable-program", "Program is upgradeable (authority exists)",
                "high", "high", f"upgrade authority: {authority}",
                "Whoever holds this key can replace the program logic at any time — "
                "users trust that key completely, even if today's code is clean.",
                "// Best: multisig (e.g. Squads) as authority + public timelock process.\n"
                "// Strongest: make immutable:\n"
                "// solana program set-upgrade-authority <PROGRAM_ID> --final"))
        else:
            findings.append(finding(
                "immutable-program", "Upgradeable loader, but no upgrade authority (immutable)",
                "info", "medium", "authority: none",
                "Program cannot be changed; what you see is what runs forever (bugs included).",
                "// No action. Publish + verify source (anchor verify) so users can audit it."))
    else:
        findings.append(finding(
            "loader", f"Program owned by loader {owner}", "info", "high", str(owner),
            "Non-upgradeable loaders cannot be patched after deployment.",
            "// Publish verified source so the immutable code can be audited."))
    findings.append(finding(
        "source-unavailable", "Source code not available from address alone",
        "medium", "high", "",
        "Unlike verified EVM contracts, Solana programs rarely publish source on-chain, "
        "so logic bugs cannot be checked from the address.",
        "// Paste the Rust/Anchor source into this scanner, and use `anchor verify` "
        "to bind source to the deployed program."))
    return summarize("solana", findings, meta)


# ------------------------------------------------------------------- server
def handle_scan(payload):
    kind = payload.get("kind")
    if kind == "evm":
        return scan_evm_address(payload.get("chain", "ethereum"),
                                (payload.get("address") or "").strip())
    if kind == "solana":
        return scan_solana_address((payload.get("address") or "").strip())
    if kind == "solidity":
        return scan_solidity(payload.get("source") or "")
    if kind == "rust":
        return scan_rust(payload.get("source") or "")
    raise ValueError("Unknown scan kind.")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(ROOT, "static", "index.html"), "rb") as fh:
                self._send(200, fh.read(), "text/html; charset=utf-8")
        elif self.path == "/api/health":
            self._send(200, json.dumps({"ok": True, "chains": list(CHAINS),
                                        "mcp": "/mcp"}))
        elif self.path == "/mcp":
            # Streamable HTTP MCP: no server-initiated SSE stream offered.
            self._send(405, json.dumps({"jsonrpc": "2.0", "id": None, "error": {
                "code": -32000,
                "message": "Method Not Allowed: POST JSON-RPC to /mcp."}}))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        if self.path not in ("/api/scan", "/mcp"):
            return self._send(404, json.dumps({"error": "not found"}))
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 2_000_000)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            if self.path == "/mcp":
                return self._send(400, json.dumps({"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": "Parse error: invalid JSON."}}))
            return self._send(400, json.dumps({"error": "Invalid JSON body."}))
        if self.path == "/mcp":
            # Lazy import: mcp_server imports this module for the scanner.
            import mcp_server
            response = mcp_server.handle_mcp(payload)
            if response is None:  # notification: accepted, no body
                self.send_response(202)
                self.send_header("Content-Length", "0")
                return self.end_headers()
            return self._send(200, json.dumps(response))
        try:
            self._send(200, json.dumps(handle_scan(payload)))
        except ValueError as e:
            self._send(400, json.dumps({"error": str(e)}))
        except Exception as e:  # network etc: honest error, no crash
            self._send(502, json.dumps({"error": f"Scan failed: {e}"}))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8788"))
    print(f"Contract scanner on http://127.0.0.1:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
