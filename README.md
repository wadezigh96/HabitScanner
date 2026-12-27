# HabitScanner

Paste a contract address, get bugs + misaligned code + a fix for each finding.
Python standard library only — no installs. Version 1.2.0 (see CHANGELOG.md).
Live: https://habitscanner.onrender.com — result links are shareable:
`?kind=ton&address=EQ...` (add `&chain=base` for EVM) opens and scans.

## Run
```bash
cd ~/workspace/contract-scanner
python3 app.py            # http://127.0.0.1:8788  (PORT env to change)
python3 -m unittest discover -s tests -v
```

## Modes
1. **EVM address** (Ethereum, Base, Arbitrum, Optimism, Polygon,
   Ink, X Layer, Injective EVM): verified source from Sourcify, then Blockscout (both keyless;
   Ink — Kraken's OP-Stack L2, $INK, chainId 57073, public RPC
   `rpc-gel.inkonchain.com` — has Sourcify support, but its Blockscout
   explorer API answers 403 to keyless clients, so source comes from
   Sourcify or bytecode fallback; X Layer chainId 196 has Sourcify +
   OKLink explorer, no Blockscout, and accepts the `XKO…` address form;
   Injective EVM chainId 1776 — Sourcify does not list it, but
   Injective's Blockscout serves verified source and the public RPC
   `sentry.evm-rpc.injective.network` answers, both verified live);
   fallback bytecode-only checks via public RPC, labeled unverified.
2. **Solana address**: executable/loader check + upgrade authority parsing
   via public mainnet RPC; SPL/Token-2022 **mint** accounts are parsed too
   (mint/freeze authority, supply, dangerous extensions: permanent
   delegate, transfer hook, default-frozen, mint-close, transfer fee).
   Rust source is usually not on-chain, so this is authority risk only —
   paste source for code checks.
3. **NEAR address** (account id, e.g. `wrap.near`): contract code hash,
   full-access keys that can redeploy it, function-call key allowances,
   locked balance, storage, and privileged Wasm exports
   (mint/withdraw/set_owner/upgrade/pause/...) — via public mainnet RPC.
   Wasm source is not
   on-chain, so this is authority risk only.
4. **Sui address** (package/object id): object type, owner kind
   (shared/immutable/address), UpgradeCap/TreasuryCap/AdminCap detection
   via public mainnet GraphQL (Sui deprecated public JSON-RPC).
   For a package, the UpgradeCap holder is not
   visible from the package id and is flagged as unverified trust;
   package ABI entry functions are listed and privileged-looking ones
   flagged. Generic objects and plain Coin objects get **no score**
   (nothing scannable).
5. **Zcash address**: transparent `t1`/`t3`/`tex1` — balance, tx count,
   address reuse, P2SH multisig/script, single-key risk via public
   explorer API (ZecBlock, Blockchair fallback; keyless). Shielded `zs`
   and Unified `u1` addresses are encrypted on-chain and cannot be
   inspected — reported honestly. Zcash has no smart contracts, so this
   is address hygiene, not a code audit. **Never paste a viewing or
   spending key** — the scanner rejects key material.
6. **Stellar address (XLM/Soroban)** (contract id `C…`, 56 chars):
   executable type (Wasm, built-in Stellar Asset Contract, or external
   reference — CAP-85 external refs are resolved through the owner tag
   to the Wasm hash when possible), instance storage, Wasm sha256
   verification, exported
   function authority risks (upgrade/mint/set_admin/pause/clawback) and
   `contractspecv0` metadata — via public mainnet Soroban RPC
   (`mainnet.sorobanrpc.com`, keyless). Rust source is not on-chain, so
   this is authority/metadata risk only. Account addresses (`G…`) are
   rejected with guidance; **never paste a secret key (`S…`)** — the
   scanner rejects it.
7. **Injective address (INJ/CosmWasm)** (contract `inj1…`): admin who
   can migrate/replace the code (or immutable when no admin),
   code_id/checksum, instantiate permission, migration history
   (paginated), IBC port, and CW20/CW721 token/minter detection via
   read-only smart queries —
   via public mainnet LCD (`lcd.injective.network`, keyless). Injective
   contract addresses are 20 bytes, the same shape as account
   addresses, so an account address honestly returns not-found. Rust
   source is not on-chain. **Never paste a seed phrase/private key** —
   the scanner rejects key material. (Injective EVM `0x…` contracts:
   use EVM mode, chain Injective EVM.)
8. **TON address** (contract `EQ…`/`UQ…` friendly or `0:…` raw):
   account state (active/frozen/uninit), balance, jetton master
   mintable/admin via read-only `get_jetton_data`, jetton-wallet and
   plain-wallet detection (wallets get **no score**), admin/owner
   getter probe for non-jetton contracts; testnet addresses are
   rejected (mainnet only) — via public toncenter API (keyless,
   rate-limited). Tact/FunC source is not verified on-chain.
   **Never paste a seed phrase/private key** — the scanner rejects
   key material.
9. **Aptos address** (package `0x…`): modules (paginated) and entry
   functions, package upgrade policy (arbitrary/compatible/immutable),
   capability/admin resources held at the address, privileged entry
   functions (mint/burn/pause/set_admin/withdraw) —
   via public fullnode REST (`fullnode.mainnet.aptoslabs.com`,
   keyless). Move source is not verified from the address.
   **Never paste a seed phrase/private key.**
10. **Tron address (TRX/TRC20)** (contract `T…` base58, or `41…`/`0x…`
    hex form): ABI privileged surface (mint/pause/blacklist/upgrade/
    fee/withdraw), `owner()`/`paused()`/`totalSupply()` constant calls,
    TRC20 detection, creator, balance — via TronGrid public API
    (`api.trongrid.io`, keyless). Verified source is fetched from
    TronScan when it answers (keyless TronScan is aggressively
    rate-limited, so source-unverified is reported honestly) and
    scanned with the Solidity checks. Wallet/not-found/API-failure
    get **no score**. **Never paste a seed phrase/private key.**
11. **Paste Solidity** / **Paste Rust** (Anchor, near-sdk, Soroban,
    CosmWasm or Zcash, auto-detected) / **Paste Move** (Sui or Aptos,
    auto-detected) / **Paste TON** (Tact/FunC) source for pattern
    checks.

## MCP (Claude, Codex, Grok, ...)
`mcp_server.py` is an MCP server (stdlib only, JSON-RPC 2.0) with tools
`scan_evm_contract(address, chain)`, `scan_solana_program(address)`,
`scan_solidity_source(source)`, `scan_rust_source(source)` (Anchor,
near-sdk, Soroban, CosmWasm or Zcash), `scan_near_contract(address)`, `scan_sui_package(address)`,
`scan_move_source(source)`, `scan_zcash_address(address)`,
`scan_stellar_contract(address)`, `scan_injective_contract(address)`,
`scan_ton_contract(address)`, `scan_ton_source(source)`,
`scan_aptos_contract(address)`, `scan_tron_contract(address)`
(14 tools).
`scan_evm_contract` chains include `ink`, `xlayer` and `injective`
(Injective EVM). It works over
stdio locally, and remotely over Streamable HTTP at `POST /mcp` on the web
app (https://habitscanner.onrender.com/mcp once deployed).

**Claude Code** (local stdio):
```bash
claude mcp add habitscanner -- python3 /path/to/contract-scanner/mcp_server.py
# or remote, no clone needed:
claude mcp add --transport http habitscanner https://habitscanner.onrender.com/mcp
```

**Muse** — add to `claude_desktop_config.json`
(macOS: `~/Library/Application Support/Claude/`,
Windows: `%APPDATA%\Claude\`), then restart Muse:
```json
{
  "mcpServers": {
    "habitscanner": {
      "command": "python3",
      "args": ["/path/to/contract-scanner/mcp_server.py"]
    }
  }
}
```

**Codex** — add to `~/.codex/config.toml`:
```toml
[mcp_servers.habitscanner]
command = "python3"
args = ["/path/to/contract-scanner/mcp_server.py"]
```

**Grok / other MCP clients** — same stdio shape as Muse
(`command` + `args`), or point an HTTP-capable client at
`https://habitscanner.onrender.com/mcp`.

Then ask e.g. *"Scan 0xA0b8...eB48 on ethereum with habitscanner and
explain the fixes."* Verified handshake: `initialize`
(protocol `2024-11-05`/`2025-03-26`/`2025-06-18`) →
`notifications/initialized` → `tools/list` → `tools/call`.

## Scoring (v1.1.0+)
0-100, higher = fewer known risky patterns. Severity weights
(critical 45 / high 30 / medium 14 / low 5 / info 0) are scaled by
finding confidence; **info findings (immutable, fixed supply) never
deduct**. Grade caps keep single findings honest: any critical caps
the score at D (<=54); any high, missing/unverified source, or partial
coverage caps at C (<=74). Every result carries a `coverage` label
(full / address-only / partial) separate from the score, and counts
are computed from all findings before display truncation. Wrong-paste
paths (wallet, not-a-contract, generic object), shielded Zcash, API
failures and unverifiable authority return **no score** — never a
fake "safe" grade. Partial results are never cached.

## Checks (each: severity, confidence, evidence line, why, fix snippet)
- Solidity: reentrancy/no guard, unchecked call & ERC20 returns, tx.origin,
  delegatecall, selfdestruct, unguarded/uncapped mint, unguarded setters,
  upgradeable proxy (EIP-1967 and beacon-proxy implementations are scanned too), unprotected
  initialize, timestamp/blockhash randomness, pre-0.8 overflow, floating
  pragma, missing zero-address check, approve race, inline assembly,
  unchecked ecrecover, encodePacked hash collisions, spot-price oracle reads,
  blacklist/owner-token-rescue centralization, Chainlink
  latestRoundData without staleness check, ERC4626 share-inflation
  surface, permit() without visible nonce/deadline/domain checks,
  reentrancy via token/interface callbacks, owner()/tax/honeypot
  setter surface; EVM address mode also reads the EIP-1967 admin
  slot, detects diamond proxies (loupe facets()) and EIP-1167
  minimal-proxy clones; misalignment: unused
  imports/vars, missing visibility, pragma-vs-feature mismatch, redundant
  SafeMath, deprecated syntax. Comments, string literals and interface declarations do not
  trigger findings; multi-line function headers are checked; a
  reentrancy guard only covers the function it is attached to; bytecode opcode checks skip PUSH data.
- Rust/Anchor: missing signer check, UncheckedAccount, missing owner check,
  Anchor accounts without constraint/has_one/seeds, PDA bump issues,
  unchecked arithmetic, unwrap/expect, unsafe/transmute, unchecked CPI,
  close without authority, init_if_needed reinitialization, truncating
  casts; misalignment: TODO/unimplemented, missing declare_id.
  #[cfg(test)] modules are excluded.
- Rust/near-sdk: signer-based auth (use predecessor), privileged methods
  without predecessor/owner check, #[payable] without attached-deposit check,
  deposit logic without #[payable], storage_deposit without deposit check,
  unprotected initializer, promise callbacks without #[private] or result
  handling, unchecked NEAR transfers, arithmetic/unwrap/unsafe;
  misalignment: missing Borsh derive, TODOs.
- Rust/Zcash: viewing/spending key or seed in code or logs, transparent-only
  flows, memo parsing/length (512-byte cap), unchecked zatoshi arithmetic,
  amount casts, weak RNG near key generation, zero-confirmation acceptance,
  mainnet/testnet misalignment, unwrap/unsafe; misalignment: TODOs.
- Rust/Soroban: privileged functions (set_admin/upgrade/mint/pause/
  clawback/set_*) without require_auth nearby, unguarded
  update_current_contract_wasm, unchecked arithmetic, unwrap/expect;
  misalignment: TODOs.
- Stellar address: SAC issuer/admin control (mint/freeze/clawback),
  external-reference executable (code unverified), upgrade/mint/
  set_admin/pause/clawback/burn/sweep exports, missing contractspecv0
  metadata, source unavailable from contract id.
- Rust/CosmWasm: privileged execute handlers without info.sender check,
  migrate entry point (chain admin-gated), unchecked arithmetic,
  unwrap/expect; misalignment: TODOs.
- Injective address: admin can migrate/replace code (or immutable, no
  admin), migration history, CW20 minter (uncapped = high), IBC port,
  anybody-can-instantiate lookalike note, source unavailable from
  contract address.
- TON address: frozen/suspended account, jetton mintable + admin
  (or renounced/fixed supply), jetton-wallet/plain-wallet detection,
  large balance, source unavailable from address.
- Tact/FunC: set_code upgrade path, drain-all send modes (128/160),
  privileged ops without sender check, missing throw_unless guards;
  misalignment: TODOs.
- Tron address: owner-controlled mint/pause/blacklist/upgrade/
  destroy (high), fee/withdraw/owner-setter (medium), currently
  paused, renounced-owner note, TRC20 detection, verified-source
  scan via TronScan when available, source unavailable otherwise.
- Aptos address: arbitrary/compatible/immutable upgrade policy,
  privileged entry functions exposed, no-package-registry note,
  source unavailable from address.
- Move/Aptos: mint entry without signer/admin check, admin entry
  taking a signer it never checks; misalignment: TODOs.
- Move/Sui: unguarded mint/admin functions without capability, public entry
  transfers, shared capability, copyable assets, unchecked coin split,
  sender-based auth, weak epoch/clock randomness, public init, &mut state
  leaks; misalignment: magic abort codes, capability with `store`, missing
  events, TODOs.

## Service limits (public deployment)
Unauthenticated by design (it only reads public chain data), so abuse is
bounded instead: per-client-IP rate limit (30 scans/min,
`HABIT_RATE_PER_MIN`; client IP from `CF-Connecting-IP`, else
`X-Forwarded-For` second-from-right — the first entry is spoofable —
429s carry `Retry-After`), browser `Origin` must match the host and
`Content-Type: application/json` is required on both `/api/scan` and
`/mcp` (DNS-rebinding / simple-request guard),
max concurrent scans (8, `HABIT_MAX_CONCURRENT_SCANS`), 1 MB request body,
400k-char source (pasted AND verified), 8 MB upstream responses,
https-only upstream calls with same-host redirects only, fallback
upstreams + one transient retry (never on 429), 45s total scan
deadline, 2-minute cache for complete address scans (web and MCP share
it; partial/unscored results are not cached), one log line per scan
(kind/score/ms, never source), `/api/health` reports version/chains,
and security headers (CSP, nosniff, frame-deny, HSTS, COOP).
CI runs the full unittest suite on push/PR (`.github/workflows/tests.yml`). Addresses that
are not found, or scans where the upstream API did not answer, return
**no score** rather than a misleading grade. If an authority check itself
fails (NEAR access keys, Solana programdata), the result says
"authority unverified" — never "locked"/"immutable". MCP tools declare an
`outputSchema` and reject unknown arguments.

## Honest limits
Pattern scanner, **not an audit**. Regex-level checks can false-positive and
miss logic bugs. A clean score does not guarantee safety. Solana addresses
reveal upgrade authority, not source. NEAR addresses reveal code hash and
access keys, not Rust source. Sui package ids do not reveal who holds the
UpgradeCap. EVM contracts without verified source only get shallow bytecode
checks. Stellar contract ids reveal executable type, Wasm exports and
metadata, not Rust source or whether exported functions actually check
require_auth; archived instance/code entries cannot be scanned until
restored. Injective contract addresses reveal admin/code metadata and
CW20 minter, not Rust source or whether execute handlers check
info.sender; account and contract addresses share the inj1… shape, so
only the LCD lookup distinguishes them. TON addresses reveal account
state and standard jetton/wallet get-methods, not Tact/FunC source or
non-standard admin paths; keyless toncenter is rate-limited, so scans
can return api-unavailable under load. Aptos addresses reveal module
ABIs and upgrade policy, not whether entry functions check the signer
inside. Tron addresses reveal ABI surface and owner/pause state, not
whether privileged functions actually check the caller; verified
source depends on TronScan answering (keyless rate limits), and
honeypot transfer rules need source. Zcash shielded (zs/u1) balances and history are encrypted and
cannot be inspected from an address; transparent-address checks are
hygiene only, since Zcash has no general smart contracts.

## License
MIT — see LICENSE.

## Feedback

Use the **Send feedback** button on the website, or email xyzkames@gmail.com.

## Support

HabitScanner is still in its early stage. If you would like to support its long-term development, donations are welcome here: `0x82061dbe1cd647d046f1a9d0da4afdfc73494f34`
