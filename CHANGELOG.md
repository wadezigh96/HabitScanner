# Changelog

## Unreleased
- Phase-D hosted cockroach fork demo (870 tests): `GET/POST
  /api/cockroach-demo` + UI section with two prebuilt demos
  (unguarded mint, unprotected initialize), each with a guarded
  negative control. Visitors send only a demo id from a
  server-side allowlist; source/plan/RPC/address fields are
  rejected 400, body cap 4 KB, separate 6/min/IP rate bucket,
  same Origin/Content-Type guards as scans. Where forge exists on
  the host the fixed demo runs sandboxed (tempdir, scrubbed env,
  `forge test --offline`, solc pinned to the provisioned binary,
  30s process-group timeout, CPU/FSIZE/NOFILE/AS/core rlimits,
  truncated path-scrubbed output, single-flight, 10-min cache
  keyed by demo hash, global min interval) and earns
  `L3 (executed on this server)`. On the Render free tier forge
  provisioning is infeasible (131 MB tarball / 115 MB binary per
  cold start), so the endpoint serves the recorded transcript
  (`cockroach_demo_recorded.json`, forge 1.10.1) as tier
  `L3-recorded` with `live_execution: false` and recorded-vs-live
  claims separated, re-deriving plan validation, generated test,
  SHA-256 and the L2 simulation live on the server; a stale
  transcript degrades to inconclusive/L2. Opt-in pinned forge
  fetch (`HABITSCANNER_FETCH_FORGE=1`, tarball + binary SHA-256
  verified, exact-member extraction) is default-off and refused
  on Render; `HABITSCANNER_NO_FORGE=1` forces recorded mode. No
  user code execution, no keys, no broadcast, no RPC. Hermes
  (Simular Box, DeepSeek Flash) adversarial design review
  GO-WITH-FIXES incorporated (recorded-tier labelling, Render
  fetch refusal, binary hash pin, cache keying, output scrubbing,
  RLIMIT_AS; netns/L2-probe-sandbox findings adjudicated with
  reasons in code); spend $0.001942066 estimated, box hibernated
  verified.
- Phase-C cross-contract multi-file/imports (849 tests): Solidity
  source bundles as one system across CLI (repeat `--file`, `--dir`,
  `--entry`, `--remap`), HTTP API (`files`/`entry`/`remappings`,
  source XOR files) and MCP (`scan_solidity_bundle`, 16 tools).
  Import resolution inside the bundle only (relative, remapping
  prefix, unique suffix/basename; ambiguous never guessed), cycles
  reported, missing local imports = partial coverage, external
  package imports recorded never fetched. Resolved files run the
  existing single-file pipeline with findings mapped to file+line,
  plus cross-contract basics: confused-deputy guard bypass
  (unguarded entrypoint driving a privileged callee that trusts a
  stored caller-contract identity; high only with caller-derived
  args), reachable unguarded privileged callee (low), and
  caller-controlled target/calldata taint to call/delegatecall.
  Deep-audit guard propagation no longer crosses typed-receiver
  external calls (`vault.mint(...)` cannot mark the caller
  guarded). Single-file behavior unchanged. Hermes (Simular Box,
  DeepSeek Flash) design/FP review incorporated (taint required
  for high, fixed-target/role/view negatives, remap suffix match,
  duplicate-contract ambiguity); spend $0.001919734 estimated,
  box hibernated verified.
- Phase-B noise/precision (811 tests): measured findings/scan and
  critical/high noise over all seeded safe controls + corpus
  (166 safe / 181 vulnerable scans, `benchmark/precision.py`,
  metric in docs/PRECISION.md). Safe findings/scan 0.663 -> 0.584,
  safe critical/high 15 -> 6 (0.090 -> 0.036/scan); remaining 6
  adjudicated 4 true positives + 2 by-design quantum exposures,
  adjudicated FP crit/high 9 -> 0. Vulnerable findings 353 -> 326
  by root-cause alias dedupe (suppressed ids recorded in
  `aliases`/`meta.alias_suppressed`, locus-scoped), target-class
  FN/FP 0/0 in all 9 benchmarks, corpus103 50/50 + 53/53 retained.
  Gates: unchecked-arithmetic harmonized to medium
  (NEAR/Soroban/CosmWasm), CPI require_keys_eq recognized,
  Soroban debit-auth + bounded own-claim self-service, Tron
  msg.tokenvalue value handling, deadline-only timestamp low
  suppressed, CEI transfer/send + guarded unproven reentrancy
  low, stored-admin unwrap low. Rank: severity, confidence, line.
  Hermes (Simular Box, DeepSeek Flash) adjudicated in 3 slices,
  spend $0.012448442 estimated, box hibernated verified; one
  bench verdict rejected on verification (TON bounced-credit is
  a true positive in the receive handler, kept).
- Holdout #6 miss-class fixes (769 tests): general detectors only,
  no incident names/addresses. EVM phase-6: state-write-after-
  external-call reentrancy (outbound transfer/call/safe-mint/
  flash-loan/721-1155 hooks; 2300-gas send/ETH-transfer = medium)
  + cross-function shared-state reentrancy incl. guard asymmetry,
  claim amount unbound by proof/signature/recorded balance
  (+ proof-not-binding-amount, bound-never-consumed), caller-
  chosen router/facet approve/call target without allowlist
  (struct fields, helper bodies; allowlist/codehash/factory
  suppressors in deep + AST layers), spot-pool price in
  borrow/liquidate path, share price off live unrealized PnL.
  Chains: Move/TON/Soroban amount-or-sender unbound, Zcash
  transparent value/value-balance unchecked; wrong-kind reroutes
  in scan_rust (Move/Solidity-TVM/TON/Soroban-host pasted as Rust
  now scanned as themselves); coverage floor — unknown kind caps
  at C, pattern-only source caps at B, large Zcash node-shaped
  source is partial coverage, never 100/A. Hermes (Simular Box,
  DeepSeek Flash) FP kill-test adjudicated, valid holes fixed;
  spend $0.003931694 estimated, box hibernated verified.
  Benchmark seeds added (EVM/Move/TON/Soroban/Zcash), all FP=0.
  Holdout #6 set is burned for tuning; no holdout #7 run.
- PQ integration (748 tests): shared `quantum_pq` layer on all
  quantum dialects — old-key-still-live check (PQ key beside a
  live classical key = high, cap 59), per-chain scheme registry
  with Dec-2026 live dates (testnet/planned schemes earn no
  credit), ERC-2612/3009 permit-path breakage, unaudited
  verifier credit cap, account vs consensus sub-scores.
- Hosted-demo solc AST provisioning (737 tests): pinned solc
  0.8.39 (latest 0.8.x; 0.9.x would reject `^0.8.x` pragmas),
  SHA-256-verified download from binaries.soliditylang.org.
  `render.yaml` Blueprint fetches it at build time into
  `.solc/solc` + `HABITSCANNER_SOLC` env; the existing
  dashboard-created Render service provisions it at runtime with
  no settings change (gated on Render's `RENDER=true`, background
  warm-up at server start, `.solc/` + temp-cache fallback,
  tampered cache never
  executed, 5-min failure backoff). Local/CI never downloads
  implicitly (`HABITSCANNER_FETCH_SOLC=1` opts in,
  `HABITSCANNER_NO_SOLC=1` opts out). Provisioning failure =
  honest `meta.solc_ast` unavailable status, demo unbroken;
  `/api/health` now reports `solc_ast` availability. Verified in
  a simulated hosted env (clean HOME/PATH, `RENDER=true`): real
  download, health provisioning -> ok, scan meta `ok (solc)` with
  `ast-fake-guard`; blocked-network sim: health ok, regex layers
  answer, status honest. Bench Hermes+DeepSeek Flash reviewed
  the design (project-dir cache + bundled-hash verify adopted;
  build-verify/exact-filename already in place), measured spend
  $0.005400946, box hibernated verified.
- Phase-5 EVM logic/accounting recall (725 tests): fresh
  DeFiHackLabs holdout at 6a53462, 24 attempted / 17 scanned,
  EXACT 2 / PARTIAL 6 / MISS 9 as-is (yETH Vyper 82/B and
  Hedgey 78/B false-reassurance misses); post-tuning re-run of
  the same set (not a holdout) EXACT 9 / PARTIAL 4 / MISS 4.
  New deep detectors: solvency-check-after-payout /
  emergency-withdraw-no-solvency (Platypus),
  liquidity-index-inflation (Hopelend/MahaLend, medium),
  pseudo-pool-share-inflation (Wise, medium),
  claim-epoch-not-marked (Level), unvalidated-market-token
  (Onyx fake oToken), same-token-swap-alias (CometDEX lever,
  medium), rebalance-no-slippage (Jimbo shift, medium;
  amount-min alone is not a price bound),
  fee-multiplier-unbounded (Velocore lever, medium),
  internal-live-balance-mismatch (ElasticSwap). Coverage score
  floor (holdout-chains lever): 0 functions analyzed caps at C
  with partial coverage (Vyper-as-Solidity emits
  coverage-unverified, yETH 82/B→68/C); library/math/circuit-only
  source caps at B (89), never 100/A. Safe controls unchanged
  (WETH 70/C, LINK 80/B, DAI 80/B, no crit/high); benchmark seed
  TP21/FN0/FP0/TN15. Bench Hermes+DeepSeek agreed all 17,
  measured spend $0.00608089, box hibernated verified.
  Detail: `docs/HOLDOUT5-LOGIC.md`.
- Phase-16 Sui cockroach L3 (709 tests): `examples/sui-vault-demo`
  shared Vault + AdminCap, vulnerable `mint_vuln` vs guarded
  `mint_guarded` (AdminCap + sender check), 4 Move unit tests
  (attacker mints vuln, admin positive control, attacker blocked
  guarded expected_failure abort 1, attacker owns no AdminCap).
  Executed for real 2026-12-31 on Colab with sui CLI
  mainnet-v1.86.1 (`sui move test`, 4/4 PASS, rc 0; 1.16 GB
  release tarball fetched there in 18 s after local timeout).
  `cockroach_move.execute_sui_demo()` + CLI
  `cockroach-move --sui-demo` return L3 `sui-move-test-proven`
  only when sui CLI (PATH/`HABITSCANNER_SUI_CLI`) runs all four
  named tests PASS; otherwise honest L2 scaffold, no L3 claimed.
- Phase-15 X Layer/EVM quantum + Zcash parity (704 tests):
  `quantum_evm.py` Quantum Exposure Graph + Q-Score for
  Solidity/EVM incl. X Layer dialect (chain 196 cross-chain key
  note): owner/proxy-admin/AccessControl/multisig/timelock holder
  grouped once, unguarded upgrade/issuer + tx.origin + ecrecover
  zero-signer active capped 49, ecrecover/permit/P-256/BLS and
  ERC-4337/EIP-7702 smart-account curve gates, hash truncation,
  WOTS reuse, HNDL/ECDH ciphertext, multisig/timelock/immutable/
  renounced/rotation/PQ credits; readiness only. `quantum_zcash.py`
  graph + Q-Score from Rust source or a lone address form
  (t1/t3/tex1/zs/u1/zc, form only — no checksum/balance/history
  claim): transparent secp256k1 (hash160 hides pubkey until first
  spend), Sapling/Orchard discrete-log shielded HNDL, Sapling-only,
  Sprout legacy, viewing/spending-key exposure + memo logging
  active capped 49 with redacted evidence, Orchard/Unified/
  shielded/diversified/P2SH credits. Deep Zcash source detectors
  in `scan_zcash_source` (viewing-key export, memo logged/as-auth,
  Sapling-only, Sprout, fixed diversifier, plaintext key file,
  transparent change) + tex1 transparent-only address finding.
  CLI `quantum --dialect evm|xlayer|solidity|zcash`; MCP
  `quantum_scan` gains optional `dialect` (default solana, all CLI
  dialects, still 15 tools). Seeded pairs
  `benchmark/evm_zcash_benchmark.py` TP21/FN0/FP0/TN14 (seed, not
  holdout).

## 1.8.0 — 2026-12-31
Phases 1–14: guard/permit/noise fixes, logic/accounting detectors,
noise gating + proxy source, fork PoC generator + evidence tiers,
solc AST + taint, cockroach real fork execution (Hermes planner,
mainnet fork-state), Rust/Solana + LiteSVM L3, Quantum Exposure
Graph + Q-Score, and Move/TON/NEAR/Soroban/Tron parity each with
quantum variant + cockroach local proof. 696 tests.

- Phase-14 Tron parity + quantum Tron: deep detectors tx.origin-auth,
  ecrecover-no-domain (cross-chain replay), unguarded-issuer-control
  (blacklist/mint/pause/fee), unguarded-freeze-vote, TRC10
  transfer-unguarded, block-randomness, unguarded-selfdestruct,
  infinite-approve-param. New `tron_source` scan kind (Solidity base
  + deep Tron). `quantum_tron.py` Quantum Exposure Graph + Q-Score
  (owner/issuer/upgrade secp256k1 grouped once, tx.origin/unguarded
  issuer active capped 49, renounced/no-upgrade/account-permission
  multisig/timelock/PQ credits; readiness only). CLI
  `quantum --dialect tron`, `cockroach-tron --demo|--plan`: TVM
  vault demo executed via forge test (tx.origin relay drains 4 ether
  vulnerable, guarded msg.sender rejects, owner control) = L3
  forge-proven local only, not Tron mainnet fork. Seeded pairs
  `benchmark/tron_benchmark.py` TP13/FN0/FP0/TN9 (seed, not holdout).
- Phase-13 Soroban/Stellar parity + quantum Soroban: deep detectors
  fake-require-auth (param auth, spender/self-service suppressed),
  transfer-from-unauthenticated, reinitialize (__constructor
  exempt, host runs once), unguarded-upgrade, arbitrary-invoke
  (incl. typed Client::new), persistent-no-ttl, negative-amount,
  check-auth payload-binding. `quantum_soroban.py` Quantum
  Exposure Graph + Q-Score (upgrade/admin/issuer Ed25519 grouped
  once, fake-auth/unguarded-upgrade active capped 49, contract-
  address/no-upgrade/multisig/timelock/PQ credits; readiness
  only). CLI `quantum --dialect soroban|stellar`,
  `cockroach-soroban --demo|--plan`: soroban-sdk vault demo
  executed via cargo test, auth mocked attacker-only (drain 4e9
  vulnerable, guarded rejects, owner control) = L3 unit-proven
  local only. Seeded pairs `benchmark/soroban_benchmark.py`
  TP12/FN0/FP0/TN8 (seed, not holdout).
- Phase-12 NEAR parity + quantum NEAR (681 tests): deep detectors
  fake-predecessor-guard (self-service keyed-state suppressed),
  callback-not-private, ft_on_transfer unchecked token predecessor,
  callback-result-ignored, migrate-unguarded, yocto-deposit
  unchecked, async-state-after-promise, storage-refund-missing.
  `quantum_near.py` Quantum Exposure Graph + Q-Score NEAR variant
  (owner/migrate single curve key grouped once at max, unguarded
  migrate active capped 49, locked/multisig/timelock/PQ credits;
  readiness only, never quantum-proof). CLI `quantum --dialect
  near`, `cockroach-near --demo|--plan`: near-sdk vault demo
  executed via cargo test mocked VM context (attacker drains
  vulnerable, guarded rejects, owner positive control) = L3
  unit-proven local only, not mainnet fork, honest L2 unavailable
  without cargo. Seeded pairs `benchmark/near_benchmark.py`
  TP11/FN0/FP0/TN8 (seed, not holdout).
- Phase-11 TON parity + quantum TON (675 tests): deep detectors
  fake-sender-guard, bounced jetton credit unchecked, recv_external
  unsigned / no-seqno replay, jetton admin change unguarded, mint
  no cap, forward amount unchecked, async state-after-send,
  signature no-domain. `quantum_ton.py` Quantum Exposure Graph +
  Q-Score TON variant (set_code/jetton admin single Ed25519 key,
  unguarded upgrade active capped 49, immutable/admin-burned/
  multisig/timelock/PQ credits; readiness only, never
  quantum-proof). CLI `quantum --dialect ton`,
  `cockroach-ton --demo|--plan`: Tact vault demo executed in
  @ton/sandbox (attacker drains vulnerable ~5 TON, guarded keeps
  funds, owner positive control) = L3 local only, honest L2
  unavailable without node/deps. Seeded pairs
  `benchmark/ton_benchmark.py` TP11/FN0/FP0/TN8.
- Phase-10 Move/Sui/Aptos parity + quantum Move: deep detectors
  cap-copy (drop-only cap still guards), hot-potato drop/store/key
  with outflow, witness reuse/create_currency outside init,
  upgrade authorization without UpgradeCap, shared/frozen cap,
  cap transfer unchecked, dynamic-field unchecked, Aptos signer
  unchecked/tautology/signer-cap leak, shared pooled object with
  no version/access field. `quantum_move.py` Quantum Exposure
  Graph + Q-Score Move variant (UpgradeCap/TreasuryCap/AdminCap
  holder-key exposure grouped once at max, shared/frozen cap
  active capped 49, signer authority, curve/zkLogin value gates,
  hash truncation, HNDL, immutable/multisig/PQ credits; readiness
  only, never quantum-proof). CLI `quantum --dialect move|sui|aptos`,
  `cockroach-move --demo|--plan` (Move test scaffold, local
  sui/aptos CLI execution only, honest L2 unavailable without
  CLI/package, L3 only exploit pass + negative control).
  Seeded pairs `benchmark/move_benchmark.py` TP8/FN0/FP0/TN6.
- Phase-9 Quantum Exposure Graph + Q-Score for Solana source
  (662 tests): `quantum_solana.py` with 12 detectors
  (keypair upgrade/mint/freeze + Token-2022 authorities,
  single-key vault drain, relayed Ed25519/secp256k1/BLS +
  alt_bn128 value gates with dataflow-to-value requirement,
  WOTS reuse and PQ hash truncation <128-bit as present-day
  highs, HNDL ciphertext, no-migration marker, PDA-safe and
  PQ-registry credits). Transitive exposure (PDA inherits
  upgrade/multisig-signer exposure), same key deducted once at
  max, Q-Score 0-100 separate from the security score, capped
  at 49 on a present-day high, credits cannot lift a live
  >=25-point exposure into grade A. Always: quantum-readiness
  only, no CRQC today, not an active vulnerability except
  WOTS-reuse/truncation; never claims safety against a CRQC.
  CLI `habitscanner quantum --source file.rs [--json]`, MCP
  tool `quantum_scan` (15 tools). Seeded pairs
  `benchmark/quantum_benchmark.py`: TP12/FN0/FP0/TN12
  (regression seed, not holdout). Bench kill-test (Hermes on
  Simular Box + DeepSeek direct) fixed helper/sysvar relayed
  verify, uncalled PQ-verify stub credit, renamed drain fn,
  and credit-erasure to grade A before push.
- Phase-8b LiteSVM demo executed for real (628 tests): shipped
  `examples/solana-vault-demo/` — native vault program built
  vulnerable + guarded (`--features guarded` = is_signer check)
  with cargo-build-sbf 4.6.0/platform-tools v1.58, executed in
  LiteSVM 0.18 locally: vulnerable drain ok=true attacker
  +3,999,995,000 lamports, guarded ok=false -5,000 (fee only),
  guarded+legitimate signer ok=true +3,999,990,000 (positive
  control). `habitscanner cockroach-solana --demo` now runs it
  and returns tier L3 / litesvm-proven; honest unavailable
  without cargo/built .so. Scaffold generator updated to
  litesvm 0.18 split crates. Local only, never mainnet.
- Phase-8 Rust/Solana alive like Solidity (625 tests): deep
  Anchor detectors `deep-rust-authority-not-signer` (has_one bound
  to a non-Signer — Anchor's fake guard, critical),
  `deep-rust-cpi-arbitrary-program`,
  `deep-rust-account-confusion`,
  `deep-rust-pda-seed-unchecked-user`, `deep-rust-pda-bump-from-arg`,
  `deep-rust-close-revive`, `deep-rust-close-no-zero`,
  `deep-rust-missing-owner-check`,
  `deep-rust-division-before-multiplication`, each with named
  suppressing guard evidence (Signer/is_signer, keys_eq/address=,
  seeds/has_one/token::, stored bump, data zeroing, owner check,
  checked_*). Seeded pairs benchmark
  `benchmark/rust_benchmark.py`: TP9/FN0/FP0/TN9 (regression seed,
  not holdout). `cockroach_solana.py`: Hermes/cockroach JSON plan
  -> LiteSVM Rust test scaffold, L3 only on executed exploit pass
  + guarded-variant fail, local only, never mainnet; without
  cargo/built .so the verdict is honest unavailable + scaffold.
  CLI: `habitscanner cockroach-solana --demo|--plan plan.json`.
  Hermes-proposed demo plan validated (bench $0.0014); LiteSVM
  execution not yet run — no litesvm crate cached on the box and
  no anchor/solana CLI, so demo is scaffold-only, labeled as such.
- Phase-7 cockroach mainnet fork-state execution (617 tests):
  plan mode `mainnet-fork` with target address + fork block +
  multi-step call chain (pranked attacker, per-step value/expect),
  before/after asserts (ETH profit, getter delta, storage slot),
  and negative control on the same fork state. HARD BOUNDARY:
  local fork EVM only via read-only RPC (`createSelectFork`);
  nothing signed/broadcast, no keys; RPC is operator-supplied
  (`--rpc` / `HABITSCANNER_FORK_RPC`), never from the plan and
  never embedded in generated code. L3 only when exploit asserts
  met AND negative-control asserts not met; RPC/archive failure
  is honest unavailable. CLI: `habitscanner cockroach-fork
  --mainnet-demo --rpc <url>` / `--plan plan.json --rpc <url>`.
  Demo verified live 2026-12-31: Rubixi (2016) at block
  1,200,000 — `DynamicPyramid()` takeover + `collectAllFees()`
  profit >= 1 ETH, creator slot = attacker, control pays
  nothing: fork-proven L3. Hermes-proposed plan for the same
  finding also executed L3 (bench $0.0019).
- Phase-6 cockroach real fork execution + Hermes planner:
  `cockroach_fork.py` takes a structured attack plan (cockroach or
  Hermes/DeepSeek-proposed JSON, validated; model prose is never
  proof), generates a Foundry test embedding the source, executes
  forge LOCALLY (never mainnet), and earns L3 only when the exploit
  passes on the vulnerable variant AND reverts on the guarded
  variant (negative control); no safe variant caps at L2, missing
  forge yields honest unavailable. CLI: `habitscanner
  cockroach-fork --demo` / `--plan plan.json --source Token.sol`.
  Demo end-to-end verified: Hermes-proposed unguarded-mint plan
  executed fork-proven L3; initialize class executed (L2, no
  control). Zero-dependency scan fallback unchanged.
- Phase-5 optional solc AST + taint (597 tests): `solc_ast.py`
  compiles source via solc/solar `--standard-json` when a compiler
  binary exists (env `HABITSCANNER_SOLC`, PATH, `~/.svm`,
  `~/.foundry/bin/solar`) and analyses resolved identifiers —
  state variables tracked by declaration id, so renaming `owner`
  to `x1` no longer evades guard analysis. Detectors:
  `ast-fake-guard` (sender comparison computed, never enforced),
  `ast-taint-config-write`, `ast-taint-arbitrary-call`,
  `ast-taint-transferfrom`, `ast-taint-selfdestruct`; taint from
  parameters through assignments to sinks; param-comparison,
  role-mapping, revert-style, bool-enforced and once-flag
  initializer guards recognised. Evidence tier L1. No compiler /
  compile error / `HABITSCANNER_NO_SOLC=1` -> zero AST findings,
  status in `meta.solc_ast`, regex+structural layers unchanged
  (hosted demo safe). Benchmark seed unchanged TP17/FN0/FP0/TN13.
- Phase-4 fork PoC generator + evidence tiers + status beside score
  (574 tests): `poc_generator.py` emits Foundry fork-test scaffolds
  per finding class (unguarded mint/withdraw/admin, arbitrary-call,
  spot/LP oracle, share inflation, reentrancy, permit, initialize)
  with attack sketch, assertion TODOs and a negative-control test;
  local fork only, generator emits code and scanning stays
  zero-dependency. Evidence tiers L0 pattern / L1 structural / L2
  cockroach simulation / L3 fork-proven (only a human-run passing
  fork test + reverting negative control earns L3). Every result
  now carries `status` beside the score ("pattern-scan only, not
  proof of safety...") and per-finding `evidence_tier`. CLI:
  `habitscanner poc --id deep-unguarded-mint --function mint
  --address 0x...` and `poc --demo` (self-contained vulnerable/safe
  pair, forge-verified). Fresh holdout 3 (pre-change, be8421e):
  exact 3/21, partial 6, miss 12, HundredFinance 82/B and bZx 79/B
  false-reassurance misses, controls WETH 70/C LINK 80/B DAI 70/C.
- Phase-3 fresh-holdout fixes (567 tests): view-function LP
  live-balance oracle (`deep-lp-live-balance-oracle`, Balancer
  read-only-reentrancy class), `latestAnswer()` staleness
  (`deep-latest-answer-no-staleness`), ERC777/callback-token
  transfer-before-accounting (`deep-erc777-hook-reentrancy`),
  pasted proxy shell without implementation is partial coverage
  (`proxy-initialize-unverified`, grade capped). Noise gating:
  backed mint/burn (asset pull, own-balance/allowance burn,
  market-accounting share/debt mint), accounting-path sensitive
  writes, paired-setter and timelock-bypass now require
  caller-controlled privileged writes; governance/self-call
  guards bind (self-call still bypass-flagged when a public
  `this.` caller exists); exact-duplicate findings dedupe before
  counts/score. Source cap 400k -> 1.2M chars (SocketGateway
  702k class), deep-audit caps raised. Fresh holdout 2
  (pre-change): exact 4/26, partial 8, miss 14, 528 findings /
  220 critical+high, Sentiment 100/A and Sturdy 92/A misses.
  Post-tuning re-run of the same set (not a holdout): exact 6/26,
  partial 9, miss 11 (Hermes-adjudicated, Sturdy partial),
  448 findings / 146 critical+high, no A/B false reassurance
  (worst miss Qubit 66/C), safe controls WETH 70/C, LINK 80/B,
  DAI 80/B with no critical/high.
- Phase-2 logic/accounting + precision (558 tests): new deep
  detectors for arbitrary caller-chosen call target+calldata
  (`deep-arbitrary-call`, route/step arrays incl. tuple
  destructuring; denylist reverts do not suppress), third-party
  allowance spend (`deep-allowance-spend-third-party`), admin-named
  and bare config setters (`deep-admin-function-unguarded`,
  `deep-config-setter-unguarded`; trusted-forwarder/relayer/ward
  state is sensitive, inherited base-contract writes included),
  ERC4626 share inflation / balance-based accounting /
  withdraw-without-share-burn / rounding-favours-exiter /
  Curve virtual-price valuation / burn-on-transfer-sync, and
  permit on a caller-chosen token (`deep-permit-token-not-confirmed`).
  Precision: DAI-shape permit (`holder == ecrecover(...)`, expiry
  via `now`, allowance spent via `sub()`, burn via
  `totalSupply = sub(...)`) no longer false-positives; pre-0.8
  pragma is medium (low with SafeMath), missing-visibility and
  deprecated-var are info; display dedupes exact id+title repeats.
  Benchmark seed set grows to 30 samples (TP 17/FN 0/FP 0/TN 13).
  Post-tuning re-run of the 2026-12-31 DeFiHackLabs holdout set
  (not a holdout anymore): exact root cause 5/23 -> 10/23,
  safe controls WETH 51/D -> 70/C, LINK 41/D -> 80/B,
  DAI 0/F -> 70/C with no critical/high.
- Phase-1 guard/permit/noise fixes + benchmark (542 tests): a bare
  sender comparison that is never enforced (`bool isOwner =
  msg.sender == owner;` then the write) no longer counts as an auth
  guard in either layer; enforcement after an external call does
  not count either. Reversed-operand revert guards
  (`if (owner != msg.sender) revert();`) are recognised. Permit
  signatures that omit the spender from the signed hash flag
  critical (`deep-permit-spender-not-bound`). Noise diet: ^0.8.x
  floating pragma is info, missing zero-address check is low and
  only for key-address setters, uncapped mint is low. New seeded
  FP/FN benchmark harness (`benchmark/benchmark.py`, 17 samples:
  TP 5/FN 4/FP 1/TN 7 before, TP 9/FN 0/FP 0/TN 8 after — seed
  set, not a holdout accuracy claim). `pyproject.toml` added with
  `habitscanner-mcp` / `habitscanner` entry points (still stdlib
  only, zero dependencies).
- Assembly + macro level-up (526 tests): Solidity/Yul inline
  assembly analysis (delegatecall/call/staticcall/selfdestruct,
  sstore to EIP-1967/owner slots and caller-chosen slots, caller()
  guard recognition incl. switch/positive-if forms, origin() guard
  flagged, fake Transfer log, create/create2, unchecked call
  success; benign math assembly no longer accused; guarded paths
  medium/blocked, unguarded proven paths critical/confirmed).
  Rust macro_rules! and Move macro fun expansion at invocation
  sites (statement + item-generating, repetition, hygiene rename,
  bounded); undefined/empty guard macros no longer trusted by name;
  guard-after-action no longer counts. Anchor Accounts parser:
  nested seeds=[...] attributes, order-insensitive constraint
  binding, self-equality/!=/|| rejected, close-to-named-signer no
  longer bound, token::authority/mint::authority own-asset CPI
  recognised, access_control local check evaluated by body.
  Tact/FunC: nativeThrowUnless/throw_if polarity fixed, Ownable
  onlyOwner() recognised, SendRemainingBalance/myBalance drain,
  FunC asm SENDRAWMSG/SETCODE/SETDATA facts. Screenshot gaps:
  Sui UpgradeCap owner/policy resolved via publish/upgrade
  transaction; TON testnet routing; Sepolia testnet chain; Ink
  second RPC + bytecode PUSH4 selector surface on unverified path.
  Zcash shielded and keyless TON/Tron API dependence remain
  inherent and labelled, not faked.
- Audit-7 remaining gaps closed (490 tests): cockroach verdicts now
  move the score (confirmed 1.5x finding penalty, blocked 0.5x,
  inconclusive neutral, confirmed chain/fallback/second-pass
  discovery without a finding +8 capped at 24; grade caps still
  apply; documented in docs/SCORING.md). Independent cockroach
  second pass for Solidity (own comment/string stripper, brace-
  matching slicer, token-pattern guard/sink classification -- not
  the deep-audit parser): vetoes a "confirmed" verdict when it
  independently finds a bound guard (downgrade to inconclusive,
  never upgrades), records blocked disagreements, and adds narrow
  discoveries (public unguarded mint/delegatecall sink, vault-
  shaped excluded). Server hardening: total 10s header deadline
  (slowloris drip), malformed/duplicate Host rejected, optional
  HABIT_ALLOWED_HOSTS allowlist, Origin must be http(s) without
  userinfo and match Host, fee-bound cockroach gate no longer
  confirms an unprivileged attack on a guarded setter (owner
  centralization finding stands, verdict blocked), strict MCP
  JSON-RPC envelope (jsonrpc
  2.0, string method, string/integer id, tools/call params shape;
  batches and notifications unchanged). UI: "Safety score" renamed
  to risk score with not-a-guarantee wording, cockroach attack plan
  shown per finding, MCP header link anchor fixed. README honesty:
  evidence-line and key-material claims qualified.
- Audit-6 remaining findings fixed (478 tests): Solidity FN
  burnFrom without allowance, unguarded flash-loan callback,
  merkle claim replay/unbound account, initializer-flag reset,
  open grant/set-minter -> guarded mint chain (cockroach learns
  body-guard minter capability), ERC721-hook reentrancy, empty
  whenNotPaused modifier, oracle staleness bound > 7 days.
  Move/Tact FN: Aptos pooled-vault claim at a constant address,
  Sui composable take_all, Tact sender() == msg.admin (message
  field binds nobody). Own-balance FPs removed: Aptos signer-
  address resource, Sui owned-object withdraw, NEAR predecessor
  alias, rate-limited fixed faucet, Anchor init_if_needed on a
  signer-seeded own PDA. Cockroach: CosmWasm log-only sender
  check no longer blocks, direct allowance decrement (>=0.8
  underflow revert) no longer confirms, shared TreasuryCap mint
  confirms. Each fix has positive + negative tests
  (tests/test_audit6_fixes.py, 31 tests); corpus103 unchanged
  50/50 vulnerable, 53/53 safe.
- Cockroach agent logic + strong validation: Hermes-style logic
  embedded in cockroach_agent.py (Hermes itself is not installed
  and is never claimed as used) -- persistent attack memory across
  one scan (guards seen, acquirable capabilities, balance
  assumptions), multi-step chain planning (acquire owner/role ->
  guarded mint/withdraw; free mint -> own-balance withdraw), and
  fallback alternate entrypoints when a primary path is blocked.
  Local simulation only, never mainnet. Strong-validation rule:
  critical/high findings need a concrete evidence chain and
  cockroach "confirmed" needs complete step proof; unproven
  claims downgrade to medium/low-confidence or inconclusive.
  Proven false positives fixed against the 0xD11c... example
  source: onlyMinters via EnumerableSet.contains(msg.sender) is a
  real guard (no timelock-bypass), permit signer != owner revert
  binds the signer, stateless internal sendValue helper is not a
  high reentrancy drain, _spendAllowance spender alias is correct,
  and a constructor is not an acquirable owner capability.
  Example scan: 1 critical + 5 high and cockroach 7 confirmed
  before, 0 critical/high and 0 confirmed after (score stays 0/F
  on 12 medium centralization/coverage findings). Negative tests
  assert look-alike safe patterns produce no critical/high and no
  confirmed verdict. Test suite: 438 tests.
- ERC4626 vault + delegatecall false-critical fix: deposit/mint
  whose shares are minted against assets pulled from the caller
  (vault markers + transferFrom/super) and withdraw/redeem whose
  owner-share burn is allowance-bound are no longer critical
  "mints/withdraws without access control"; a vault-shaped free
  mint or no-allowance exit still flags critical. Delegatecall
  severity now follows caller control: guarded or fixed-
  implementation proxy paths are medium centralization risk,
  critical only for unguarded caller-chosen target/calldata.
  Cockroach gates mirror this (vault mint/exit and guarded
  delegatecall blocked, proxy inconclusive, fake vault confirmed).
  Test suite: 420 tests.
## 1.8.0
- MCP tool hints (v1.8.0): all 14 tools now declare explicit
  boolean annotations on both stdio and remote /mcp —
  readOnlyHint true, destructiveHint false, idempotentHint
  true, and openWorldHint true for address scans that read
  public chains / false for pasted-source scans. Regression
  tests assert the complete hint set on tools/list over the
  shared handler, stdio, and HTTP. Test suite: 408 tests.
## 1.7.3
- POST watchdog + queue observability (v1.7.3): live diagnosis
  29 Dec 2026 — health GET 0.95s, small Solidity paste POST no
  TTFB at 60s (TLS done in 0.39s), past handle_scan's own 46s
  bound, while the same payloads answer locally in 11-17ms; so
  the block sits outside the scan wait (lock/log/CPU starvation
  by stragglers on the small instance), not in Rust vs Solidity,
  Origin/Content-Type, body read, or the source pool. The HTTP
  layer now bounds the whole scan call (deadline + 10s) and
  fails honestly with 503 + Retry-After instead of hanging to
  the client timeout, logs POST phase timing, never flushes
  stderr on the response path, exposes queue free-counts in
  /api/health, and lowers straggler worker caps (address
  24->12, source 12->6) for the small instance. Test suite:
  408 tests.
## 1.7.2
- HTTP connection-layer fix (v1.7.2): live evidence 29 Dec 2026
  showed a small pasted-source scan timing out client-side at
  100.5s with no response (its own pool idle) while an address
  scan finished in 55.3s. The remaining queue was the stdlib
  HTTP defaults: `request_queue_size=5` left new connections in
  the TCP accept backlog behind SYN retransmits once a few
  handlers were busy, and handler threads were unbounded for
  hanging/slow connections. `HabitHTTPServer` now sets an accept
  backlog of 128 (`HABIT_HTTP_BACKLOG`), bounds handler threads
  (`HABIT_MAX_HTTP_THREADS`, 64) with fast-fail 503 instead of a
  silent queue, sets daemon threads on the class, closes each
  connection explicitly after one request with bounded flushed
  writes, and handles vanished clients quietly. Local
  reproduction: 50 slow connections opened in 6.18s against the
  default backlog vs 0.01s after; health and paste scans answer
  immediately during 30 hanging connections and during slow
  address scans. Render free-tier cold start / single-instance
  CPU limits remain outside this fix. Test suite: 404 tests.
## 1.7.1
- Scan queue clog fix (v1.7.1): live evidence 29 Dec 2026 showed
  health answering in 1.2s while scans timed out client-side at
  100-150s and a small scan waited 35s in the queue — the
  concurrency slot was held by the worker until the upstream
  finished, long past the response deadline, so abandoned workers
  clogged every slot. Response slots are now released by the caller
  when its response returns (deadline at the latest); a separate
  bounded worker cap (24 address / 12 source) limits total live
  threads including stragglers; pasted-source scans have their own
  pools (4 waiting) and never queue behind slow address scans;
  genuine saturation still refuses honestly with 503 and
  same-address in-flight dedupe is unchanged. Local reproduction
  (10 concurrent slow scans, 0.5s deadline): pasted-source scan
  during the clog went from ScanBusyError to 0.02s, and a new scan
  after the deadline from busy to accepted. Test suite: 400 tests.
## 1.7.0
- Cockroach everywhere + corpus103 (v1.7.0): the cockroach agent now
  simulates Rust (Anchor/NEAR/Soroban/CosmWasm), Move (Sui/Aptos)
  and TON (Tact/FunC) source, not only Solidity — cap/signer/admin
  gates, initialize, mint/withdraw and pause paths, with
  parameter-shadow guards and copyable/publicly-factored caps
  confirmed as bypasses and unlocatable targets inconclusive.
  Wired into every source scan kind (web/CLI/MCP meta). Diamond
  facets are fetched, scanned and probed per facet (max 10,
  labelled, unverified facets inconclusive, truncation labelled);
  legacy non-EIP-1967 proxies (e.g. USDC FiatTokenProxy) are
  labelled via `implementation()` only with independent
  delegatecall evidence, so ordinary contracts are not mislabelled.
  Corpus: the original audit-4 103-case corpus was not preserved, so
  an equivalent labelled 103-case corpus (50 vulnerable / 53 safe,
  all languages) was rebuilt and measured through the full scan
  path: 48/50 vulnerable detected and 47/53 safe clean before this
  batch, **50/50 and 53/53 after** fixing the proven FN/FP classes
  (Aptos public AdminCap claim, FunC unguarded set_code branch,
  deadline-vs-randomness, bound timelock execute, NEAR assert_eq
  stored-owner guard, CosmWasm chain-admin migrate, Sui own-coin
  split). Solidity cockroach on that corpus: 23/23 vulnerable
  confirmed, 0/24 safe confirmed. Test suite: 395 tests.
- Python 3.11 compatibility (v1.6.5): two f-strings used nested
  same-quote syntax (PEP 701, Python 3.12+) that made `app.py` a
  SyntaxError on Python 3.11, failing CI import; rewritten with
  single quotes. Suite verified green on Python 3.11 and 3.12.
- Audit fixes (v1.6.4, comprehensive audit — surface, server and
  accuracy): the web severity-filter bar now
  lives permanently outside the report container, so filtering and
  second scans no longer destroy it; the scan payload sends only the
  fields for the active mode (an address scan never sends stale
  pasted source and vice versa); the severity filter resets on each
  new scan; invalid deep-link kind/chain values are rejected with a
  plain message instead of a silent fallback; NEAR Rust and Zcash
  Rust paste tabs added; tab/filter `aria-pressed` states, timer
  hidden from assistive tech, 16px inputs with autocapitalize/
  autocorrect off, and copy buttons fall back to text selection when
  the clipboard API is unavailable; cockroach scope note and
  per-finding verdicts are shown when present. CLI `--max-findings`
  now requires a positive integer (exit 2 otherwise) and empty/
  whitespace address or source is bad input, matching web/MCP. MCP
  notifications (no `id`) are never executed or answered — a
  notification `tools/call` runs no scan — echoed method/tool/
  argument names are capped at 64 chars, and stdio lines are capped.
  Docs aligned with the code: partial results cached 60s (labelled
  partial; unscored never cached), repeat-finding discount 0.34x,
  hard 45s scan deadline, Deep Audit stages 1-2 plus cockroach,
  10 address kinds / 9 EVM chains wording, recognized-key-material
  rejection wording, and remediation placeholders (`{ ... }`) must
  be filled in rather than pasted blindly. MCP handshake traffic
  (`initialize`/`tools/list`/`ping`/notifications) no longer burns
  the per-IP scan rate limit or a scan concurrency slot — only
  `tools/call` with an id (and `/api/scan`) is charged. Proxy
  deep-audit meta now merges shell + implementation consistently:
  `functions_total`/`functions_skipped`/`partial`/`coverage` cover
  both sides (total is `None`, never smaller than
  `functions_analyzed`, when either side is unknown). Test suite:
  318 tests, all passing (~19 seconds, mocked upstreams).
- Cockroach on proxies (v1.6.3): proxy results now carry
  `meta.cockroach` from the implementation scan, labelled
  `target: implementation` with a scope note that verdicts are over
  the implementation source, not the proxy shell (minimal clone,
  EIP-1967 and beacon paths; a verified shell's own verdicts are
  kept and labelled `proxy shell`). Live gap fixed: the reported
  Base minimal proxy returned `meta.cockroach = null` although its
  implementation had been probed. An unverified implementation —
  or diamond facets, which are not probed — now returns an
  explicit inconclusive cockroach verdict instead of null.
- Cockroach agent: local defense-testing simulation for Solidity
  source. Per finding it builds a precise attack plan (actor,
  preconditions, steps, expected impact) and replays it against a
  deterministic state model whose defense gates are re-derived from
  the source structure, returning confirmed / blocked / inconclusive
  with step evidence and the finding's remediation. Simulation only:
  no transaction, no live attack on deployed contracts, not an
  audit. Corpus-verified: vulnerable patterns confirm, safe patterns
  block, unlocatable targets stay inconclusive.
- Hard scan deadline (v1.6.2): the first live scan after the v1.6.1
  deploy still took 87s against the 45s deadline. Cause, reproduced
  locally: socket timeouts bound each recv, not DNS/TLS/a trickling
  response body, and parallel provider batches were joined without
  a bound, so sequential batches multiplied the overrun. Now the
  scan runs in a worker under a hard deadline (45s + 1s grace) and
  returns an honest unscored partial result instead of holding the
  response; response bodies are read under a total time budget;
  parallel joins are deadline-bounded; no retry starts once the
  deadline is spent; a retry for the same address waits on the same
  in-flight scan instead of fanning out again, and the finished
  result is cached for the next retry. Mocked all-slow upstreams:
  12.0s -> 2.2s at a 2s deadline. Real scans unchanged: reported
  Base address 0/F (33 findings), USDC Ethereum 45/D, WETH
  Robinhood 0/F. Free-host wake-up still happens before the scan
  starts and cannot be removed on the free tier; the page now says
  so next to the elapsed timer.
- Scan timeout fix (v1.6.1): independent upstream calls now run in
  parallel instead of sequentially — Sourcify + Blockscout + eth_getCode
  and the three proxy-slot RPCs on EVM, the three NEAR queries (fastnear
  is now primary, measured ~2x faster), Sui object + package-ABI
  GraphQL, and Tron getcontract/getaccount/TronScan plus constant
  calls. Per-provider timeouts shortened (8s source, 10s EVM RPC, 12s
  Tron, 15s NEAR/Sui) with the parallel provider/fallback as the retry
  instead of a sequential second attempt. Partial results are cached
  for 60s (still labelled partial) so a retry after a timeout reads
  the finished result instead of re-running every upstream call; the
  page also pings /api/health on load to overlap free-host wake-up
  with typing, and auto-retries once after a browser timeout.
  Measured live, every scan kind completes: slowest NEAR 26s -> 9s,
  Tron 33s -> 2s, Polygon 11s -> 4s, Sui 10s -> 1s; the reported Base
  minimal-proxy address 7.6s -> 3.6s (retry instant from cache).
  Benchmarks unchanged: USDC Ethereum 45/D, WETH Robinhood 0/F.
  Remaining partial labels are real upstream failures (Blockscout
  Cloudflare challenge, TronScan keyless 429), stated in the finding.
- EVM donation address updated in the website footer and README Support table to
  `0x0ccbe6f3e9f993175172a50c65b644308d8812c1`.
- Bypass detection (Solidity Deep Audit): guards that look like access
  control but can be walked around are now flagged with specific
  remediation — parameter guards called with something other than
  msg.sender, tautology (msg.sender != address(0)) / tx.origin guards,
  self-call guards (msg.sender == address(this)) reachable via a
  public function, recovered signers never bound to an expected
  identity, transferFrom allowance bypasses (only > 0 checked, wrong
  allowance key, or allowance never spent), pause/blacklist/fee and
  reentrancy-guard protections missing on an equivalent balance-moving
  path, oracle constant/spot-price fallbacks, unguarded role/admin
  grants, and direct sensitive setters that skip an existing
  timelock/queue. Corpus vulnerable/safe pairs added for each pattern;
  specific bypass findings replace the generic unguarded finding for
  the same function (no double count). Benchmarks unchanged: USDC
  Ethereum 45/D, WETH Robinhood 0/F, no new bypass findings on either.
  README "Why developers use it" now mentions bypass detection.
  Still a scanner, not an audit; it cannot catch every bypass.
- README: added a "Why developers use it" section near the top —
  one-scan benefits (bugs and risky controls from small to critical,
  evidence line + severity + explanation per finding, a
  copy-ready fix/remediation for every finding, 0–100 risk score,
  9 EVM chains / 16 scan kinds, free with no sign-up or API key,
  website + CLI + MCP), with the honest limits stated in the same
  section: early stage, not an audit, cannot catch every bug, a
  clean result never guarantees safety.
- README/docs numbers aligned with v1.6.0: test count 216/229 -> 232
  (badge, layout, testing, architecture), USDC example updated to the
  verified Deep Audit benchmark 45/D (was 27/F), CI described as
  running on every push.

## 1.6.0 — 2026-12-28
- Corpus accuracy pass (vulnerable vs safe pairs per language in
  `tests/test_corpus.py`, now permanent): fixed real false negatives —
  empty locally-defined `onlyOwner`/`nonReentrant` modifiers were
  trusted by name; Chainlink `updatedAt` destructured but never
  compared passed; public free-credit `claim(amount)`, `transferFrom`
  without allowance, payable functions ignoring `msg.value`, unbounded
  fee setters, unchecked arithmetic on parameters, access check after
  an external call, and Tact `receive("mint")` handlers were missed.
  Fixed false positives — own-balance CEI withdraw (any mapping name)
  flagged critical; Anchor unchecked-arithmetic downgraded high→medium
  and suppressed when `overflow-checks=true` is visible. A `payable`
  flag that was always reset in the parser constructor is fixed, and
  view functions are now analysed (oracle reads live there).
  Benchmarks unchanged: USDC Ethereum 45/D, WETH Robinhood 0/F.
  Still a pattern+structural scanner, not an audit; a clean result
  does not guarantee safety.
- Remediation audit: Chainlink fix now checks round completeness and
  future `updatedAt` (no subtraction underflow); unguarded-setter fix
  names the actual function; initialize fixes add the zero-owner
  check; Move/Soroban/NEAR/TON/Zcash snippets corrected to APIs that
  exist. Key Solidity remediation snippets compile-checked locally.
- CI flake root-caused and fixed: early POST rejects (413/429/403/
  415/503/404) now drain the unread request body (bounded to just
  past the 1MB cap, 2s timeout) after responding. Closing the
  socket while a client was still sending a >1MB body raced into
  client-side BrokenPipe instead of a readable 413.
- README Support section: polite voluntary-donation wording (free
  forever, optional, no feature/priority promised) with a
  per-network address table (EVM, Solana, Zcash transparent, Sui,
  NEAR, Stellar, TON, Aptos, Tron), each address format-verified before
  publishing.
- Flaky-test fix: performance tests now measure CPU time
  (`time.process_time`) instead of wall clock, which failed under
  loaded CI runners; deep-audit writer iteration is sorted for
  deterministic finding order across processes.

## 1.5.0 — 2026-12-27
- Deep Audit stage 2 (`deep_audit.py`, stdlib only): structural
  analysis extended beyond Solidity.
  - Rust (Anchor/native + NEAR/Soroban/CosmWasm idioms): pub/extern
    functions, Anchor accounts structs (bound Signer via
    has_one/constraint, init vs init_if_needed), signer/owner guards
    (require_keys_eq!, predecessor, require_auth, info.sender),
    CPI/mint/burn/withdraw, sensitive state writes, paired-setter
    asymmetry, re-runnable initialize, upgrade-authority paths.
  - Move (Sui/Aptos): public entry functions, capability parameters
    (AdminCap/TreasuryCap, copy/drop "caps" rejected), checked
    signer, mint/withdraw from shared state, sensitive writes,
    paired asymmetry, public init.
  - TON (Tact/FunC): receive handlers / per-op recv_internal
    branches, sender checks, mint/burn/withdraw, set_code upgrade,
    sensitive writes, paired asymmetry.
  - Solidity: multi-level internal call graph (guard in a helper or
    caller closes the callee path), access-matrix and fund-flow
    summaries in result meta (also for Rust/Move/TON).
  Structural findings dedupe against regex findings for the same bug
  and suppress regex findings inside proven-guarded functions.
  Benchmarks unchanged: USDC Ethereum 45/D, WETH Robinhood 0/F.
  Honest limits: lightweight parsers, not compiler ASTs; macros not
  expanded. Still not an audit. 229 tests.

## 1.4.0 — 2026-12-27
- Deep Audit stage 1 for Solidity/EVM (`deep_audit.py`, stdlib only):
  lightweight structural parser (contracts, state variables, modifiers
  incl. custom guard bodies, functions with visibility/mutability/
  modifiers/body ranges) plus per-function and cross-function checks —
  unguarded sensitive state writes (owner/fee/pause/blacklist/supply/
  oracle/recipient), paired-setter guard asymmetry, CEI/reentrancy
  (external call before state write in the same function), re-callable
  initialize(), unguarded upgrade/_authorizeUpgrade, mint paths with
  no cap anywhere, unguarded withdraw/sweep and burn-of-others,
  per-function Chainlink staleness and signature nonce/deadline.
  Structural findings dedupe against regex findings for the same bug
  (not double-counted in the score). Applies automatically to pasted
  Solidity and verified EVM source (incl. proxy implementations);
  result meta gains `deep_audit` (functions analyzed etc.), shown in
  the web verdict, CLI and MCP. Honest limits: not a compiler AST,
  external inheritance recognised by common guard names only, inline
  assembly not analysed. Still not an audit. 216 tests.

## 1.3.0 — 2026-12-27
- Robinhood Chain added to EVM chains (9 EVM chains; network tabs
  unchanged at 10): mainnet chainId 4663 verified live via public
  RPC `rpc.mainnet.chain.robinhood.com` (rate-limited), verified
  source via Sourcify (WETH proxy proven live); Blockscout explorer
  API answers 403 keyless, so unverified contracts fall back to
  bytecode checks labeled unverified. UI dropdown, CLI `--chain`,
  and MCP chain enum pick it up from the shared chain registry.
- Website redesign, Astra-led "Contract Inspector" (no scanner
  behavior change): tool-first layout with no hero/stats/gradients/
  pill chips — ink-blue (#193652) scanner panel on pale-blue
  (#e8eff6) work surface, segmented Address/Paste mode, rectangular
  network selector, navy verdict panel with safety score, explicit
  risk label and segmented severity distribution, finding panels
  with rectangular severity badges, evidence blocks and copyable
  recommended fixes, empty "Ready for inspection" state, desktop
  sticky scanner + report column, maroon reserved for critical,
  17px readable body, 44px touch targets, visible focus,
  `prefers-reduced-motion` respected, system fonts only (CSP
  unchanged). Concept + critique by GPT-6.3 Astra via OpenRouter,
  applied selectively. Logo redrawn white/maroon on ink blue.
- CLI (`cli.py`, stdlib only): `scan` / `kinds` / `version` subcommands
  reusing the exact web/MCP scanner (`handle_scan`). Address kinds via
  `--address` (+ `--chain` for EVM), source kinds via `--file`
  (`-` = stdin), human output (score/grade/coverage, findings by
  severity with fixes, disclaimer) or `--json`; colors only on a TTY
  (`--no-color`/`NO_COLOR`). Exit codes: 0 scored, 2 bad input,
  3 unscored. 12 new tests (198 total).
- Repository polish (docs only, no scanner behavior change): rewritten
  README with logo, honest badges, network table, API examples and
  example results; `docs/ARCHITECTURE.md` and `docs/SCORING.md`;
  `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`; GitHub issue
  and pull-request templates; fuller `.gitignore`.

## 1.2.0 — 2026-12-27
- Tron (TRX/TRC20) address scanner: base58check `T…` (plus `41…`/`0x…`
  hex forms, checksum validated, key material rejected), ABI
  privileged surface (mint/pause/blacklist/upgrade/destroy/fee/
  withdraw), `owner()`/`paused()` constant calls, TRC20 detection,
  creator/balance via TronGrid keyless; verified source via TronScan
  best-effort (keyless 429s reported as coverage-unverified, never
  faked). UI tab + example + deep link, MCP `scan_tron_contract`
  (14 tools). Wallet/not-found/API-failure are unscored.

## 1.1.0 — 2026-12-27
Full audit fix release (batches 1-7):
- Honest scoring: no fake "safe" scores — Solana authority-unverified,
  generic Sui objects, Zcash API failure/shielded, wrong-paste paths
  (wallet/not-contract) are now unscored; grade caps (critical max D,
  high/missing-source/partial max C); info findings no longer deduct;
  confidence-weighted penalties; coverage label separate from score.
- Anti-abuse: Solidity scan no longer quadratic (7k mint functions:
  ~26s -> <1s); verified source capped at 400k chars; rate-limit IP via
  CF-Connecting-IP / X-Forwarded-For second-from-right; Origin +
  Content-Type checks on /api/scan; per-kind cache keys; scan deadline.
- CI: GitHub Actions workflow added (`.github/workflows/tests.yml`)
  to run the full unittest suite on push/PR. Note: the workflow file
  itself is still pending push — the GitHub App needs Workflows
  permission enabled before GitHub accepts it, so CI is not live yet.
- Partial failures are explicit findings and are never cached.
- Product: shareable result links (?kind=&address=&chain=), compact
  grouped tabs for phones, one-click examples, severity filter,
  OG/Twitter cards, favicon, GitHub/MCP links, LICENSE (MIT).
- Reliability: fallback upstreams + one transient retry (never on 429),
  45s scan deadline, MCP shares the web cache, one-line scan logs,
  /api/health version, HSTS/COOP headers.
- Detection: Solana mint/Token-2022 extensions, NEAR wasm exports,
  Sui package ABI entry functions, TON admin getters, Aptos capability
  resources + pagination, EVM EIP-1967 admin slot / diamond facets /
  EIP-1167 clones / owner-tax surface, Stellar CAP-85 external-ref
  resolution, Injective CW721, per-function guard windows in source
  scanners, Chainlink staleness / ERC4626 / permit checks.

## 1.0.0 — 2026-12-26/27
Initial release: EVM, Solana, NEAR, Sui, Zcash, Stellar, Injective,
TON, Aptos address scanners + Solidity/Rust/Move/TON source scanners,
web UI + MCP server (13 tools).
