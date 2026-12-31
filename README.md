<div align="center">

<img src="assets/logo.svg" alt="HabitScanner logo — a shield crossed by a scan line" width="96">

# HabitScanner

**Paste a contract address. Get the risky patterns, why they matter,
and a fix for each one.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-brightgreen.svg)](#quick-start)
[![Tests: 696](https://img.shields.io/badge/tests-849%20passing-brightgreen.svg)](#testing)
[![Version 1.8.0](https://img.shields.io/badge/version-1.8.0-orange.svg)](CHANGELOG.md)
[![M8ven Score](https://m8ven.ai/badge/mcp/wadezigh96-habitscanner-tgnmg8?v=33fc27894c7df19784f651fb508e92ff)](https://m8ven.ai/mcp/wadezigh96-habitscanner-tgnmg8?s=readme)

**[Live demo](https://habitscanner.onrender.com)** ·
**[MCP endpoint](https://habitscanner.onrender.com/mcp)** ·
[Scoring](docs/SCORING.md) ·
[Precision](docs/PRECISION.md) ·
[Architecture](docs/ARCHITECTURE.md) ·
[Changelog](CHANGELOG.md)

</div>

HabitScanner is a free, keyless contract risk scanner for **10 address
kinds** (EVM across **9 mainnet chains + Sepolia testnet**, plus Solana, NEAR, Sui, Zcash,
Stellar, Injective, TON, Aptos and Tron) plus **pasted source**
(Solidity, Rust incl. NEAR/Zcash flavors, Move, TON) — 16 scan kinds
in total. Every
finding carries a severity, a confidence, a plain explanation, and
a concrete fix snippet; source findings cite the evidence line,
address-only findings cite the on-chain fact they rest on. Results get a 0–100 score
with a grade — and when a scan cannot actually check anything (wallet
pasted instead of a contract, upstream API down, shielded address),
it says so and returns **no score** instead of a fake "safe" grade.

> **Not an audit.** HabitScanner is a pattern + structural scanner.
> Pasted/verified source also gets Deep Audit (stages 1–2) and
> cockroach-agent simulation verdicts per finding (Solidity, Rust,
> Move and TON): a
> structural per-function and cross-function analysis for Solidity,
> Rust, Move and TON (guards/capabilities/sender checks, state writes,
> mint/withdraw paths, paired-setter asymmetry, access matrix and
> fund-flow summary). It can still false-positive and miss logic
> bugs. A clean score never guarantees a contract is safe. See
> [Honest limits](#honest-limits).

Result links are shareable: `?kind=tron&address=T…` (add `&chain=base`
for EVM) opens the site and runs the scan. Example:
[USDT on Tron](https://habitscanner.onrender.com/?kind=tron&address=TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t).

## Why developers use it

One scan turns a contract address or pasted source into a report you
can act on immediately — before deployment, before integrating a
third-party contract, or when reviewing code you inherited.

- **Bugs and risky control surface, small to critical.** Unguarded
  or uncapped mint, withdraw/sweep paths anyone can call,
  reentrancy, stale oracle reads, re-runnable `initialize`,
  signature replay gaps — plus misaligned controls such as unbounded
  fees, one-sided blacklist/pause switches, and upgrade authority
  that can replace the code under users.
- **Bypasses, not just missing guards.** Guards that look right but
  can be walked around: access checks on a parameter instead of
  `msg.sender`, tautology/`tx.origin` checks, self-call guards
  reachable from a public function, recovered signers that are never
  checked, allowances that are only checked `> 0` or never spent,
  and pause/blacklist/fee/reentrancy protections applied on one
  transfer path but missing on an equivalent one — including direct
  setters that skip the timelock and unguarded role grants.
- **Cockroach agent: defenses tested in simulation.** For Solidity,
  Rust (Anchor/NEAR/Soroban/CosmWasm), Move (Sui/Aptos) and TON
  (Tact/FunC) source, each finding also gets a precise attack plan (actor,
  preconditions, steps, expected impact) replayed against a local
  deterministic state model whose defense gates are re-derived from
  the source: **confirmed** (no defense on the modelled path),
  **blocked** (the defense stops it), or **inconclusive** (not
  claimed either way). It is simulation only — no transaction is
  sent, no deployed contract is attacked, and it is not an audit.
  The cockroach carries Hermes-style agent logic embedded in the
  scanner (Hermes itself is not installed or claimed): one attack
  memory shared across a scan (guards seen, capabilities the
  attacker can acquire, balance assumptions), multi-step chain
  plans (acquire owner/role, then spend it on a guarded mint or
  withdraw; free mint, then own-balance withdraw), and fallback
  entrypoints when the primary path is blocked. Strong-validation
  rule: a critical/high finding or a cockroach "confirmed" verdict
  needs a concrete evidence chain (reachable entrypoint, proven
  guard absence, value flow / complete step proof); anything
  unproven is downgraded to medium/low-confidence or inconclusive
  with honest wording, never asserted as a bug.
  For proxies (minimal/EIP-1967/beacon, and legacy proxies that
  expose `implementation()`) the verdicts are over the
  implementation source and labelled as such, never the proxy
  shell; diamond facets are probed individually (up to 10 verified
  facet sources, labelled per facet). An unverified implementation
  or facet returns an explicit inconclusive verdict, not silence.
- **Evidence, not guesses.** Findings show severity and confidence
  and the evidence behind them — the exact source line when source
  is scanned, the on-chain fact for address-only checks. A
  critical/high claim without a concrete evidence chain is
  downgraded to medium/low-confidence and labelled unproven.
- **A fix for every finding.** Each finding carries a concrete
  remediation snippet, ready to copy and adapt — placeholders such
  as `{ ... }` mark the parts you must fill in for your contract, so
  no snippet is blindly paste-and-deploy. The report is a to-do
  list instead of just a list of warnings.
- **Risk at a glance.** A 0–100 score with a grade and a coverage
  label — and an honest **no score** when a scan cannot actually
  check anything, instead of a reassuring grade it cannot back up.
- **Many networks, one tool.** 10 address kinds — EVM across
  9 mainnet chains (Ethereum, Base, Arbitrum, Optimism, Polygon, Ink,
  X Layer, Injective EVM, Robinhood Chain) plus Sepolia testnet,
  Solana, NEAR, Sui,
  Zcash, Stellar, Injective, TON, Aptos and Tron — and 6 pasted-
  source kinds (Solidity, Rust, NEAR Rust, Zcash Rust, Move, TON):
  16 scan kinds in total.
- **Free, no sign-up, no API key.** Use the website, the CLI in
  your terminal or CI, or the MCP server (16 tools) from your AI
  agent.

HabitScanner is still in its early stage. It is a scanner, **not an
audit**: it cannot catch every bug, and a clean result never
guarantees a contract is safe. Use it to find and fix known risky
patterns fast — then still get a real audit before handling serious
value.

## Why it exists

Most "is this token safe?" tools either need an API key, cover one
chain, or hand out reassuring grades they cannot back up. HabitScanner
is built the other way around:

- **Honest scores.** Grade caps keep single findings honest: any
  critical caps the score at D, any high / missing source / partial
  coverage caps at C. Positive findings (immutable, fixed supply)
  never deduct points. Unverifiable authority is reported as
  unverified — never as "locked". ([Scoring details](docs/SCORING.md))
- **Keyless and free.** All chain data comes from public RPCs and
  explorers; no account, no API key, no wallet connection.
- **Fixes, not just flags.** Each finding explains the risk and shows
  a remediation snippet, so a developer can act on it directly.
- **Agent-ready.** The same scanner is an MCP server (16 tools) for
  Claude, Codex, Grok, and other MCP clients — locally over stdio or
  remotely over HTTP.
- **Zero dependencies.** Python standard library only. Clone, run,
  done.

## Supported networks

### Address scans

| Network | Input | What is checked | Data source (keyless) |
|---|---|---|---|
| EVM — Ethereum, Base, Arbitrum, Optimism, Polygon, Ink, X Layer, Injective EVM, Robinhood Chain | `0x…` (+ chain) | Verified source scan (proxy implementations followed, incl. beacon), EIP-1967 admin slot, diamond facets, EIP-1167 clones, owner/tax surface; bytecode fallback labeled unverified | Sourcify, Blockscout, public RPC |
| Solana | program / mint address | Executable + loader, upgrade authority; SPL / Token-2022 mint & freeze authority, supply, dangerous extensions (permanent delegate, transfer hook, default-frozen, mint-close, transfer fee) | Public mainnet RPC |
| NEAR | account id (`wrap.near`) | Code hash, full-access keys that can redeploy, function-call key allowances, locked balance, privileged Wasm exports | Public mainnet RPC |
| Sui | package / object id | Object type and owner kind, UpgradeCap / TreasuryCap / AdminCap detection, package ABI entry functions | Public mainnet GraphQL |
| Zcash | transparent `t1` / `t3` / `tex1` | Balance, tx count, address reuse, P2SH multisig/script, single-key risk, tex1 transparent-only warning. Shielded `zs` / unified `u1` cannot be inspected and get no score. Pasted Rust/Zcash source also gets deep detectors: viewing-key export, memo logged/as-auth, Sapling-only, Sprout legacy, fixed diversifier, plaintext key file, transparent change | ZecBlock, Blockchair fallback |
| Stellar (Soroban) | contract id `C…` | Executable type (Wasm / Stellar Asset Contract / CAP-85 external reference, resolved via owner tag), Wasm sha256 verification, exported-function authority risks, `contractspecv0` metadata | Public Soroban RPC |
| Injective (CosmWasm) | contract `inj1…` | Admin who can migrate/replace code (or immutable), code id/checksum, instantiate permission, migration history, CW20/CW721 minter | Public LCD |
| TON | `EQ…` / `UQ…` friendly or `0:…` raw | Account state, balance, jetton mintable/admin via `get_jetton_data`, wallet detection (wallets get no score), admin/owner getter probe | toncenter API |
| Aptos | package `0x…` | Modules and entry functions, upgrade policy (arbitrary / compatible / immutable), capability resources, privileged entry functions | Public fullnode REST |
| Tron | `T…` base58 (or `41…` / `0x…` hex) | ABI privileged surface (mint / pause / blacklist / upgrade / fee / withdraw), `owner()` / `paused()` / `totalSupply()` constant calls, TRC20 detection, creator, balance; verified source scanned when TronScan answers | TronGrid, TronScan |

### Pasted source

| Language | Flavors auto-detected | Example checks |
|---|---|---|
| Solidity | — | Reentrancy / missing guard, unchecked calls and ERC20 returns, `tx.origin`, delegatecall, selfdestruct, unguarded or uncapped mint, unprotected `initialize`, weak randomness, floating pragma, approve race, Chainlink staleness, ERC4626 inflation surface, permit nonce/deadline/domain |
| Rust | Anchor, near-sdk, Soroban, CosmWasm, Zcash | Missing signer/owner checks, `UncheckedAccount`, PDA bump issues, privileged methods without auth, unprotected initializers, unchecked arithmetic/CPI, `unwrap`/`unsafe` |
| Move | Sui, Aptos | Unguarded mint/admin without capability, copyable assets, shared capability, sender-based auth, weak randomness |
| TON | Tact, FunC | `set_code` upgrade path, drain-all send modes, privileged ops without sender check, bounced-message and reserve handling |

Comments, string literals, and interface declarations do not trigger
findings; a reentrancy guard only covers the function it is attached
to; `#[cfg(test)]` modules are excluded. **Never paste a private key,
seed phrase, or viewing/spending key** — the scanner rejects
recognized key material, but that rejection is a safety net, not a
guarantee that every secret format is detected. Pasted source is
sent to the server only to be scanned (it is not stored; scan logs
contain kind/score/ms only).

## How a scan works

```mermaid
flowchart LR
    A[Address or source] --> B{Validate input<br/>checksum, kind,<br/>key-material reject}
    B --> C[Fetch public chain data<br/>keyless RPC / explorer<br/>fallback upstream + 1 retry]
    C --> D[Pattern checks<br/>authority, privileged<br/>functions, source rules]
    D --> E[Score 0-100 + grade caps<br/>coverage label<br/>or honest no-score]
    E --> F[Findings: severity,<br/>confidence, evidence,<br/>why, fix snippet]
```

## Example results (real scans, abridged)

Scores reflect centralization and pattern risk at scan time — they are
not scam verdicts, and they change as contracts and upstreams change.

**USDT on Tron** (`TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`) — **0/F**.
The owner account is active and the ABI exposes `issue` (mint),
`pause`/`unpause`, `addBlackList`/`destroyBlackFunds`, `deprecate`,
and `setParams`. That is full issuer control, typical of a
centralized stablecoin — the scanner shows it plainly instead of
calling it safe.

**USDC on Ethereum** (`0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`) —
a legacy AdminUpgradeabilityProxy: the implementation
(`0xfcb19e6a322b27c06842a71e8c725399f049ae3a`, storage slot 0) and
admin are now labelled in the payload. At the last check the
implementation source was not on Sourcify/Blockscout (the keyless
providers used here), so the scan reports it unverified/partial
instead of scoring the proxy shell alone as if it were the token
logic. Again: a regulated, issuer-controlled token scores low on
decentralization-style checks by design.

## Quick start

Python 3.11+, standard library only — nothing to install.

```bash
git clone https://github.com/wadezigh96/HabitScanner.git
cd HabitScanner
python3 app.py            # http://127.0.0.1:8788  (PORT env to change)
```

The hosted demo runs the same code:
**https://habitscanner.onrender.com** (free tier — it may sleep when
idle, so the first load can take a while).

### Command line (CLI)

The same scanner, in your terminal — handy in Termux or CI:

```bash
python3 cli.py kinds        # list scan kinds + EVM chains
python3 cli.py scan --kind tron --address TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t
python3 cli.py scan --kind evm --chain base --address 0x... --json
python3 cli.py scan --kind solidity --file Token.sol
python3 cli.py scan --kind solidity --file Pool.sol --file Vault.sol --entry Pool.sol
python3 cli.py scan --kind solidity --dir contracts/ --entry Pool.sol
python3 cli.py scan --kind rust --file lib.rs --no-color
cat Token.sol | python3 cli.py scan --kind solidity --file -
python3 cli.py quantum --source lib.rs        # Quantum Exposure Graph + Q-Score
python3 cli.py quantum --source lib.rs --json
python3 cli.py quantum --dialect move --source vault.move  # Move Q-Score
python3 cli.py quantum --dialect xlayer --source Token.sol  # EVM/X Layer Q-Score
python3 cli.py quantum --dialect zcash --source wallet.rs   # Zcash Q-Score (or lone address)
python3 cli.py cockroach-move --demo         # Aptos vault demo, local aptos move test (L3)
python3 cli.py cockroach-move --sui-demo     # Sui vault demo, local sui move test (L3)
```

`quantum` scores source for quantum exposure (Solana Rust/Anchor
by default; `--dialect move|sui|aptos|ton|near|soroban|stellar|tron|
evm|xlayer|solidity|zcash` for the other variants — EVM/X Layer
covers owner/proxy-admin/multisig/timelock holder topology,
ecrecover/permit/smart-account curve gates; Zcash covers
transparent-vs-shielded pools, viewing-key/memo exposure and
Sapling/Orchard readiness, from Rust source or a lone address):
an authority-topology exposure graph (keypair upgrade/mint/freeze/
Token-2022 authorities, single-key vault drain, relayed
Ed25519/secp256k1/BLS value gates, WOTS reuse, PQ hash truncation,
harvest-now-decrypt-later ciphertext; PDA-safe and PQ-registry
credits) with a 0-100 Q-Score **separate from the security score**.
Readiness only — no CRQC exists today and it is not an active
vulnerability, except WOTS-reuse / truncation <128-bit, which are
present-day flaws (Q-Score capped at 49). It never claims safety
against a future CRQC, and source cannot show the deployed
authority metadata. Same scan via MCP tool `quantum_scan`;
seeded pairs in `benchmark/quantum_benchmark.py` and
`benchmark/evm_zcash_benchmark.py` (not holdout). Measured against
real exploited source per chain (Wormhole, Cashio, Cetus, CometDEX,
NEAR Intents, Butter, Orchard, EVAA), the scanner as-is named the
root cause in 0 of 7 verified incidents — see
[`docs/HOLDOUT-CHAINS.md`](docs/HOLDOUT-CHAINS.md) before trusting a
score on non-EVM source. On a fresh EVM logic/accounting holdout
(17 scanned DeFiHackLabs incidents, none in prior sets) it named
the root cause in 2 of 17 as-is; phase-5 detectors tuned on those
misses name 9 of 17 on the same set (post-tuning, not recall) —
see [`docs/HOLDOUT5-LOGIC.md`](docs/HOLDOUT5-LOGIC.md). A source
scan that analyzes zero functions (e.g. Vyper pasted as Solidity)
caps at C, and library/math-only source caps at B: absence of
patterns is never a clean A.

Multi-file Solidity bundles (phase C): repeat `--file`, or `--dir`
for a whole tree (sorted, hidden/`node_modules`/build dirs skipped,
max 64 files / 1.2M chars total), with `--entry` and
`--remap @openzeppelin/=lib/oz/` import remappings. Local imports
resolve inside the bundle; a missing local file is partial coverage,
external package imports are recorded in `meta.bundle` and never
fetched. The resolved files run through the same single-file
pipeline (findings carry `file` + per-file `line`), plus a
cross-contract pass over typed receivers (`vault.mint(...)`,
`IVault(v).withdraw(...)`, import aliases): unguarded entrypoints
driving privileged callees that trust a stored caller-contract
identity (confused deputy), reachable unguarded privileged callees,
and caller-controlled target/calldata forwarding. The same bundle
shape works over the HTTP API
(`{"kind":"solidity","files":[{"path":"Pool.sol","source":"..."}],
"entry":"Pool.sol"}`) and the MCP tool `scan_solidity_bundle`.
Single-file scans are unchanged.

Human output shows score/grade, coverage, findings by severity with a
fix for each, and the not-an-audit disclaimer; `--json` prints the
exact result object the web API returns. Exit codes: `0` scored,
`2` bad input, `3` unscored (not found / wrong paste / upstream
failure) — a low score is still `0`, the scan worked. Empty or
whitespace-only address/source is bad input (`2`), matching the web
UI and MCP tools; `--max-findings N` requires `N >= 1`. Colors appear
only on a TTY (`--no-color` or `NO_COLOR` disables them).

### HTTP API

```bash
# Tron address scan
curl -s https://habitscanner.onrender.com/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"kind":"tron","address":"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"}'

# EVM address scan (chain: ethereum, base, arbitrum, optimism,
# polygon, ink, xlayer, injective, robinhood)
curl -s https://habitscanner.onrender.com/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"kind":"evm","chain":"ethereum","address":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"}'

# Pasted Solidity source
curl -s https://habitscanner.onrender.com/api/scan \
  -H 'Content-Type: application/json' \
  -d '{"kind":"solidity","source":"contract C { function f() public { msg.sender.call(\"\"); } }"}'

curl -s https://habitscanner.onrender.com/api/health

# Cockroach fork demo (prebuilt demos only — see below)
curl -s https://habitscanner.onrender.com/api/cockroach-demo
curl -s https://habitscanner.onrender.com/api/cockroach-demo \
  -H 'Content-Type: application/json' \
  -d '{"demo":"unguarded-mint"}'
```

### Cockroach fork demo (hosted, prebuilt only)

The web UI and `POST /api/cockroach-demo` run two fixed demos of the
cockroach fork engine (`unguarded-mint`, `unprotected-initialize`):
the exploit must pass on the vulnerable contract **and revert** on
its guarded twin (negative control) to earn L3. Visitors send a
demo id and nothing else — any `source`/`plan`/`rpc`/`address`
field is rejected with 400, so the endpoint can never execute
visitor code. No keys, no broadcast, no RPC.

Execution is honest about where it happened. If the host has a
forge binary, the fixed demo runs there, sandboxed (`forge test
--offline`, scrubbed environment, tempdir, 30s process-group
timeout, rlimits, single-flight + 10-minute cache, 6 runs/min/IP)
and the tier reads `L3 (executed on this server)`. The hosted
Render free tier has no forge — the Foundry release tarball is
131 MB, so provisioning it per cold start is not feasible there —
so it serves the recorded transcript
(`cockroach_demo_recorded.json`, captured where forge ran) with
tier `L3-recorded` / "not re-executed here", while re-deriving the
plan validation, generated Foundry test, SHA-256 and L2 simulation
live on the server; a stale transcript degrades to inconclusive
instead of claiming proof. Self-hosters can install forge, point
`HABITSCANNER_FORGE` at it, or opt in to a pinned, SHA-256-verified
fetch with `HABITSCANNER_FETCH_FORGE=1` (default off everywhere,
refused on Render); `HABITSCANNER_NO_FORGE=1` forces recorded mode.

Kinds: `evm`, `solana`, `near`, `sui`, `zcash`, `stellar`,
`injective`, `ton`, `aptos`, `tron` (address), and `solidity`,
`rust`, `near_source`, `zcash_source`, `move`, `ton_source` (pasted
source; the `rust` kind also auto-detects Anchor / near-sdk /
Soroban / CosmWasm / Zcash flavors).

## Use it from your AI agent (MCP)

`mcp_server.py` is an MCP server (stdlib only, JSON-RPC 2.0) with
**16 tools**: `scan_evm_contract`, `scan_solana_program`,
`scan_near_contract`, `scan_sui_package`, `scan_zcash_address`,
`scan_stellar_contract`, `scan_injective_contract`,
`scan_ton_contract`, `scan_aptos_contract`, `scan_tron_contract`,
`scan_solidity_source`, `scan_rust_source`, `scan_move_source`,
`scan_ton_source`, `scan_solidity_bundle`, `quantum_scan`. It runs over stdio locally, and remotely over
Streamable HTTP at `POST /mcp` on the web app.

**Claude Code** (local stdio, or remote with no clone):

```bash
claude mcp add habitscanner -- python3 /path/to/HabitScanner/mcp_server.py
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
      "args": ["/path/to/HabitScanner/mcp_server.py"]
    }
  }
}
```

**Codex** — add to `~/.codex/config.toml`:

```toml
[mcp_servers.habitscanner]
command = "python3"
args = ["/path/to/HabitScanner/mcp_server.py"]
```

**Grok / other MCP clients** — same stdio shape as Muse
(`command` + `args`), or point an HTTP-capable client at
`https://habitscanner.onrender.com/mcp`.

Then ask e.g. *"Scan 0xA0b8…eB48 on ethereum with habitscanner and
explain the fixes."* Tools declare an `outputSchema`, reject unknown
arguments, and mark on-chain strings as untrusted data. JSON-RPC
notifications (no `id`) are never executed or answered — including a
notification `tools/call`, which does not run a scan.

## Scoring, briefly

0–100, higher = fewer known risky patterns (a risk score, not a
safety guarantee). Severity weights
(critical 45 / high 30 / medium 14 / low 5 / info 0) are scaled by
finding confidence, and repeat findings of the same class deduct at
0.34× after the first; info findings never deduct. Cockroach
verdicts move the score too: a confirmed simulated attack makes
that finding's penalty 1.5×, a blocked one 0.5×, inconclusive is
neutral, and a confirmed chain/fallback/second-pass discovery with
no finding of its own adds 8 points of penalty each (cap 24). Grade caps: any
critical → at most D (≤54); any high, missing/unverified source, or
partial coverage → at most C (≤74). Every result carries a separate
`coverage` label (full / address-only / partial). Wrong-paste paths,
shielded Zcash, API failures, and unverifiable authority return **no
score**. Full rules: [docs/SCORING.md](docs/SCORING.md).

## Project layout

```text
app.py                  Web server, JSON API, all scanners and scoring
bundle.py               Multi-file bundle input, import resolution,
                        cross-contract call/guard/taint basics
deep_audit.py           Structural per-function/cross-function analysis
cli.py                  Command-line scanner (scan / kinds / version)
mcp_server.py           MCP server (stdio + remote HTTP via app.py)
static/index.html       Mobile-first web UI (grouped tabs, deep links)
assets/logo.svg         Logo
docs/ARCHITECTURE.md    Request flow, upstreams, cache, rate limits
docs/SCORING.md         Score, grade caps, coverage, no-score rules
docs/PRECISION.md       Noise/precision metric, safe-control adjudication
tests/                  849 unittest tests (mocked upstreams, no network)
CHANGELOG.md            Release history
.github/workflows/      CI test workflow (see Testing)
```

## Testing

```bash
python3 -m unittest discover -s tests -v   # 849 tests
```

Tests mock every upstream — no network, no keys. A GitHub Actions
workflow (`.github/workflows/tests.yml`, Python 3.11/3.12) runs the
suite on every push.

## Deployment

The public instance runs on Render as a plain Python web service:
start command `python3 app.py`, port from the `PORT` environment
variable, auto-deploy on push to `main`. No secrets — all upstreams
are keyless. Optional tuning via environment:
`HABIT_RATE_PER_MIN` (default 30 scans/min per client IP) and
`HABIT_MAX_CONCURRENT_SCANS` (default 8).

The solc AST layer runs on the hosted demo too. `render.yaml`
(Blueprint) fetches the pinned solc 0.8.39 at build time into
`.solc/solc` (SHA-256 verified, `HABITSCANNER_SOLC` wired to it);
the existing dashboard-created service needs no settings change —
when Render's `RENDER=true` platform variable is present,
`solc_ast.py` downloads the same pinned, checksum-verified binary
once at startup into `.solc/solc` (temp-cache fallback,
background warm-up, 5-minute
retry backoff on failure). Local/CI runs never download implicitly
(opt in with `HABITSCANNER_FETCH_SOLC=1`, opt out with
`HABITSCANNER_NO_SOLC=1`). If provisioning ever fails, scans keep
working on the regex + structural layers and `meta.solc_ast` /
`/api/health` report the honest unavailable status.

Abuse bounds on the public deployment: per-IP rate limit (client IP
from `CF-Connecting-IP` only when `HABIT_TRUST_PROXY=1` is set,
else the socket peer), a total 10s deadline for the request line +
headers (slowloris drip cannot hold a thread), malformed/duplicate
`Host` rejected and an optional `HABIT_ALLOWED_HOSTS` allowlist,
browser `Origin` must be http(s) and match the host,
`Content-Type: application/json` required, 1 MB request body,
400k-char source cap, 8 MB upstream cap, https-only upstreams with
same-host redirects, a hard 45s scan deadline (a scan that overruns
returns an honest unscored `scan-timeout` result instead of hanging),
a 2-minute cache for complete address scans (partial results are
cached 60s and stay labelled partial; unscored results are never
cached), and security headers (CSP, nosniff, frame-deny, HSTS,
COOP). Details:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Honest limits

- Pattern + structural scanner, **not an audit** and not Slither:
  no compiler AST, no symbolic execution, no formal verification.
  Deep Audit parses Solidity/Rust/Move/TON structure with lightweight
  parsers. Solidity inline assembly (Yul) is analysed for
  delegatecall/call/staticcall/selfdestruct/sstore-to-critical-slots,
  caller() guards and fake Transfer logs, but computed mapping slots
  and complex Yul control flow are not fully resolved. Rust
  `macro_rules!` and Move `macro fun` definitions in the scanned
  source are expanded at invocation sites (bounded depth/size);
  macros defined in other files/crates, proc-macros and Anchor derive
  internals cannot be expanded, and an undefined guard macro is
  never trusted by name. Inheritance/imports outside the scanned
  source are recognised only by common guard/capability names;
  conditional helper calls can hide or invent paths. Business-logic
  bugs can still pass. The cockroach
  now cross-checks Solidity verdicts with an independent second
  reader (own stripper/brace slicer, token-pattern guards) that can
  veto an unproven "confirmed" and add narrow discoveries, but both
  readers are still structural heuristics, not execution. Checks can
  false-positive and miss logic bugs. A clean score does not
  guarantee safety. Accuracy is regression-tested against a
  vulnerable-vs-safe corpus (`tests/test_corpus.py`); passing that
  corpus is evidence for those patterns only, not proof of safety.
- Address scans see authority and metadata, not always source:
  Solana/NEAR/Stellar/Injective/TON/Aptos/Tron addresses reveal who
  *can* act, not whether each function actually checks the caller.
  Paste source for code-level checks.
- Sui package scans resolve the UpgradeCap from the package's last
  publish/upgrade transaction and read its current owner/policy.
  If that lookup fails (cap moved in a way the transaction history
  does not show, made immutable, or burned), the holder is flagged
  unverified rather than assumed away.
- EVM contracts without verified source get shallow bytecode checks
  only, labeled unverified, plus a PUSH4 selector surface hint
  (privileged selectors present; guards unchecked). Ink's explorer
  API rejects keyless clients (403), so Ink source comes from
  Sourcify or bytecode fallback; a second public Ink RPC is used as
  fallback. No second keyless verified-source route for Ink exists
  that we could verify.
- Keyless upstreams rate-limit: toncenter and TronScan especially.
  Under load a scan can honestly return `api-unavailable` (no score)
  or partial coverage instead of guessing.
- Zcash shielded (`zs`/`u1`) balances and history are encrypted and
  cannot be inspected from an address; transparent checks are hygiene
  only — Zcash has no general smart contracts.
- Testnet: TON testnet addresses (kQ.../0Q...) are scanned against
  testnet toncenter and labelled testnet (no real value); Sepolia
  is available as an EVM chain option. Other networks are mainnet
  only. A TON raw-form address carries no testnet flag and is
  treated as mainnet.

## Contributing

Bug reports, false-positive reports, and new checks are welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Security issues:
[SECURITY.md](SECURITY.md). Please keep the honesty rules intact: a
check that cannot verify something must say so, never guess "safe".

## License

MIT — see [LICENSE](LICENSE).

## Feedback

Use the **Send feedback** button on the website, or email xyzkames@gmail.com.

## Support

HabitScanner is free to use and will stay that way — no account, no
API key, no paywall. It is still in its early stage and maintained
in spare time, so if it helped you and you would like to support its
long-term development, a voluntary donation of any amount is warmly
appreciated. Donating is completely optional, it does not buy any
feature, priority, or guarantee, and please only give what you can
comfortably afford. Thank you for considering it.

| Network | Address |
| --- | --- |
| EVM | `0x0ccbe6f3e9f993175172a50c65b644308d8812c1` |
| Solana | `EqWf545EuM9grpHj4gVhckVEAr4qU6vTU5A2nXXYcKvR` |
| Zcash (transparent) | `t1PjGQDziF9ETSzZYLLxmsJacjR9Rw65twZ` |
| Sui | `0x7785118345e88d599bc932569d866b195ba4b6b1da42fe16a2a98d40486dd8f5` |
| NEAR | `ea9122066aeb4076e9c0908a9964c1b3fc049791d0957eab974465188493497c` |
| Stellar (XLM) | `GARLNJ7P2563NA5RV2N5TIVY55AT4O7KENNAXS6GFRIVUYWIOEGAGRL2` |
| TON | `UQCoaUJliLn8MqyMORFkHRk5vCW1nWfF_CDZHMW37CCaGJlR` |
| Aptos | `0xec2c5b4af66add31a70a38f53ef75999c7682d2f6b83594d58a98618e6d59bf6` |
| Tron | `TUFsjs1cKscpZn3cb9CJ65djaEbWwZ8i9h` |

Please double-check the network and address before sending — crypto
transfers cannot be reversed, and sending on the wrong network may
mean the funds are lost.
