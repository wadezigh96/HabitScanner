#!/usr/bin/env python3
"""Fork PoC scaffold generator (phase 4).

Turns a HabitScanner finding into a Foundry fork-test scaffold that a
human completes and runs LOCALLY against a fork. The generator only
emits code: scanning stays zero-dependency and never requires Foundry,
never sends a mainnet transaction, and never claims proof by itself.

Evidence tiers:
  L0 pattern        regex/structural pattern matched (scanner finding)
  L1 structural     deep-audit guard/value-flow analysis agrees
  L2 simulation     cockroach local state-model verdict "confirmed"
  L3 fork-proven    generated fork test executed and passing, with the
                    negative control reverting. Only a human-run test
                    earns L3; this module labels scaffolds L0-L2.
"""
import re

TIERS = {
    "L0": "pattern matched only",
    "L1": "structural deep-audit analysis agrees",
    "L2": "cockroach local simulation confirmed (not execution)",
    "L3": "fork test executed and passing + negative control reverts",
}

# finding id -> (class, attack sketch, assertion sketch)
CLASSES = {
    "deep-unguarded-mint": ("unguarded-mint",
        "attacker (non-owner) calls the mint entrypoint",
        "attacker token balance increases with no payment/authorization"),
    "unguarded-mint": ("unguarded-mint",
        "attacker (non-owner) calls the mint entrypoint",
        "attacker token balance increases with no payment/authorization"),
    "deep-unguarded-withdraw": ("unguarded-withdraw",
        "attacker calls the withdraw/rescue entrypoint",
        "attacker balance increases, victim balance decreases"),
    "deep-admin-function-unguarded": ("unguarded-admin",
        "attacker calls the admin-named entrypoint",
        "privileged state changes under attacker control"),
    "deep-config-setter-unguarded": ("unguarded-admin",
        "attacker calls the config setter",
        "config (e.g. withdraw address) now points at attacker"),
    "deep-unguarded-sensitive-write": ("unguarded-admin",
        "attacker calls the sensitive-write entrypoint",
        "ownership/trusted state changes under attacker control"),
    "deep-arbitrary-call": ("arbitrary-call",
        "attacker supplies target+calldata spending a victim approval",
        "victim tokens move to attacker via the victim's allowance"),
    "deep-allowance-spend-third-party": ("arbitrary-call",
        "attacker triggers transferFrom from a victim parameter",
        "victim tokens move to attacker without victim signature"),
    "spot-price-oracle": ("spot-oracle",
        "flash-loan skews the pair, then the priced action executes",
        "action settles at manipulated price; attacker profits after repay"),
    "deep-lp-live-balance-oracle": ("spot-oracle",
        "donate/withdraw skews live LP balances, then priced action",
        "oracle price moves >X% and priced action overpays attacker"),
    "deep-vault-share-inflation": ("share-inflation",
        "attacker donates to vault before victim deposit (or flash-skews)",
        "victim receives ~0 shares / attacker redeems more than deposited"),
    "deep-reentrancy-cei": ("reentrancy",
        "attacker contract re-enters during the external call/hook",
        "attacker withdraws more than deposited"),
    "deep-erc777-hook-reentrancy": ("reentrancy",
        "ERC777/667 hook re-enters before accounting update",
        "attacker borrows/withdraws against stale accounting"),
    "deep-permit-spender-not-bound": ("permit",
        "victim permit signature replayed with attacker as spender",
        "allowance granted to attacker, funds pulled"),
    "deep-permit-token-not-confirmed": ("permit",
        "fake token permit() returns true, then transferFrom victim",
        "victim funds pulled without real permit"),
    "deep-unprotected-initialize": ("initialize",
        "attacker calls initialize() on the live proxy/logic",
        "attacker becomes owner/admin"),
    "unprotected-initialize": ("initialize",
        "attacker calls initialize() on the live proxy/logic",
        "attacker becomes owner/admin"),
    # Rust/Solana (phase 8) — proof path is cockroach_solana
    # LiteSVM, not this Foundry scaffold.
    "deep-rust-authority-not-signer": ("solana-authority-not-signer",
        "attacker passes victim authority account (has_one compares "
        "keys, nobody signs) and withdraws to themselves",
        "attacker lamports increase, vault drained, victim never signed"),
    "deep-rust-cpi-arbitrary-program": ("solana-arbitrary-cpi",
        "attacker supplies fake program as CPI target",
        "fake program returns success / receives signer seeds"),
    "deep-rust-account-confusion": ("solana-account-confusion",
        "attacker swaps same-type accounts (vault <-> user vault)",
        "funds settle against the wrong account"),
    "deep-rust-pda-seed-unchecked-user": ("solana-pda-seed",
        "attacker derives victim PDA by naming victim key in seeds",
        "victim PDA state/funds acted on without victim signature"),
    "deep-rust-close-revive": ("solana-close-revive",
        "close + init_if_needed revives account in same ix",
        "closed account recreated under attacker control"),
}

_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
_FN = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def evidence_tier(finding):
    """Tier a finding has earned so far. Never L3 from scanning."""
    if finding.get("cockroach_verdict") == "confirmed":
        return "L2"
    if str(finding.get("id", "")).startswith(("deep-", "ast-")):
        return "L1"
    return "L0"


def _fn_name(finding):
    for text in (finding.get("title", ""), finding.get("evidence", "")):
        m = _FN.search(text or "")
        if m and m.group(1) not in ("Deep", "audit"):
            return m.group(1)
    return "TODO_entrypoint"


def _sanitize(text, limit=160):
    return re.sub(r"[^A-Za-z0-9 _.,:;()/\-]", "", str(text or ""))[:limit]


def generate_poc(finding, target_address=None, chain="ethereum"):
    """Return {tier, class, filename, solidity, instructions}.

    The scaffold is deliberately incomplete where only a human knows
    the ABI/arguments: TODO markers name exactly what to fill. A
    scaffold that compiles untouched but asserts nothing would be a
    fake proof, so assertions fail until wired to real state reads.
    """
    fid = finding.get("id", "unknown")
    cls, sketch, assertion = CLASSES.get(fid, (
        "generic",
        "attacker calls the flagged entrypoint",
        "privileged state or balances change in attacker's favor"))
    fn = _fn_name(finding)
    tier = evidence_tier(finding)
    addr = target_address if target_address and _ADDR.match(target_address) \
        else "0x0000000000000000000000000000000000000000"
    addr_note = "" if addr != "0x0000000000000000000000000000000000000000" \
        else " // TODO: set the victim contract address"
    title = _sanitize(finding.get("title", fid))
    sol = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// HabitScanner fork PoC scaffold — LOCAL FORK ONLY, never mainnet.
// Finding: {fid} — {title}
// Evidence tier now: {tier} ({TIERS[tier]})
// Earns L3 only when testExploit passes on a fork AND
// testNegativeControl reverts against the guarded/fixed variant.
// Attack sketch: {sketch}
// Assertion to prove: {assertion}

interface Vm {{
    function createSelectFork(string calldata urlOrAlias) external returns (uint256);
    function envString(string calldata name) external view returns (string memory);
    function prank(address msgSender) external;
    function expectRevert() external;
}}

interface ITarget {{
    // TODO: declare the real entrypoint signature from verified source.
    function {fn}() external;
}}

contract HabitScannerPoC {{
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address constant TARGET = {addr};{addr_note}
    address constant ATTACKER = address(0xA77AC6);
    // Chain: {_sanitize(chain, 32)} — set RPC_URL to a fork endpoint for it.

    function setUp() public {{
        vm.createSelectFork(vm.envString("RPC_URL"));
        // TODO: pin a block before any fix: createSelectFork(url, BLOCK).
    }}

    function testExploit() public {{
        // TODO: snapshot victim/attacker balances or privileged state.
        vm.prank(ATTACKER);
        ITarget(TARGET).{fn}(); // TODO: real arguments
        // TODO: assert the impact: {assertion}
        revert("TODO: wire assertions to real state reads");
    }}

    function testNegativeControl() public {{
        // Same call must revert on the guarded/fixed variant (or when
        // the precondition is removed). Without this, a passing
        // testExploit may only prove the function is callable.
        vm.prank(ATTACKER);
        vm.expectRevert();
        ITarget(TARGET).{fn}(); // TODO: point at fixed variant
    }}
}}
"""
    return {
        "tier": tier,
        "tier_meaning": TIERS[tier],
        "class": cls,
        "finding_id": fid,
        "filename": f"HabitScannerPoC_{cls}.t.sol",
        "solidity": sol,
        "instructions": (
            "1) Fill TODOs from verified source (address, signature, "
            "args, assertions). 2) Run locally: RPC_URL=<fork rpc> "
            "forge test --match-contract HabitScannerPoC -vvv. "
            "3) L3 only if testExploit passes and the negative control "
            "reverts on the fixed variant. Never broadcast to mainnet."),
    }


def demo_solidity():
    """Self-contained vulnerable/safe pair proving the scaffold shape
    executes: exploit passes on the vulnerable vault, negative
    control reverts on the guarded one. No fork, no forge-std."""
    return """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface Vm {
    function prank(address msgSender) external;
    function expectRevert() external;
}

contract VulnerableVault {
    mapping(address => uint256) public shares;
    function mint(address to, uint256 amt) external { shares[to] += amt; }
}

contract SafeVault {
    address public owner = msg.sender;
    mapping(address => uint256) public shares;
    function mint(address to, uint256 amt) external {
        require(msg.sender == owner, "not owner");
        shares[to] += amt;
    }
}

contract HabitScannerPoCDemo {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address constant ATTACKER = address(0xA77AC6);

    function testExploitUnguardedMint() public {
        VulnerableVault v = new VulnerableVault();
        vm.prank(ATTACKER);
        v.mint(ATTACKER, 1_000_000);
        require(v.shares(ATTACKER) == 1_000_000, "exploit failed");
    }

    function testNegativeControlGuardedMint() public {
        SafeVault s = new SafeVault();
        vm.prank(ATTACKER);
        vm.expectRevert();
        s.mint(ATTACKER, 1_000_000);
    }
}
"""
