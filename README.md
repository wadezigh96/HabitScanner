# HabitScanner

Paste a contract address, get bugs + misaligned code + a fix for each finding.
Python standard library only — no installs.

## Run
```bash
cd ~/workspace/contract-scanner
python3 app.py            # http://127.0.0.1:8788  (PORT env to change)
python3 -m unittest discover -s tests -v
```

## Modes
1. **EVM address** (Ethereum, Base, Arbitrum, Optimism, Polygon, BNB Chain):
   verified source from Sourcify, then Blockscout (both keyless);
   fallback bytecode-only checks via public RPC, labeled unverified.
2. **Solana address**: executable/loader check + upgrade authority parsing
   via public mainnet RPC. Rust source is usually not on-chain, so this is
   authority risk only — paste source for code checks.
3. **Paste Solidity** / **Paste Rust-Anchor** source for pattern checks.

## Checks (each: severity, confidence, evidence line, why, fix snippet)
- Solidity: reentrancy/no guard, unchecked call & ERC20 returns, tx.origin,
  delegatecall, selfdestruct, unguarded/uncapped mint, unguarded setters,
  upgradeable proxy, unprotected initialize, timestamp/blockhash randomness,
  pre-0.8 overflow, floating pragma, missing zero-address check, approve
  race, inline assembly; misalignment: unused imports/vars, missing
  visibility, pragma-vs-feature mismatch, redundant SafeMath, deprecated syntax.
- Rust/Anchor: missing signer check, UncheckedAccount, missing owner check,
  Anchor accounts without constraint/has_one/seeds, PDA bump issues,
  unchecked arithmetic, unwrap/expect, unsafe/transmute, unchecked CPI,
  close without authority; misalignment: TODO/unimplemented, missing declare_id.

## Honest limits
Pattern scanner, **not an audit**. Regex-level checks can false-positive and
miss logic bugs. A clean score does not guarantee safety. Solana addresses
reveal upgrade authority, not source. EVM contracts without verified source
only get shallow bytecode checks.
