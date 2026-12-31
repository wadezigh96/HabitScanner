# EVM logic/accounting holdout (point 5) + post-tuning re-run

Run 2026-12-31. Scanner as-is at commit `6a53462`, no tuning before
or during the first pass. 24 fresh DeFiHackLabs logic/accounting
incidents, none in the three prior EVM holdout sets (23 + 26 + 21
incidents) or the per-chain set. Victim/root cause from
DeFiHackLabs PoC headers; verified source from Sourcify v2
(proxy implementation followed; ElasticSwap via Snowtrace),
files concatenated, scanned `cli.py scan --kind solidity --json`.
Current verified source may differ from pre-exploit implementation
for upgradeable victims — same limitation as prior holdouts.
7 source-unavailable (Level, Radiant impl, MIMSpell, Velocore,
Minterest, Kashi, ChannelsFinance), **17 scanned**.
EXACT = finding names root-cause function + mechanism;
PARTIAL = related warning, wrong/incomplete mechanism;
MISS = otherwise (generic noise/FP alone = MISS).

## Headline (as-is, fresh holdout)

- **EXACT 2/17, PARTIAL 6/17, MISS 9/17** — exact+partial 8/17.
- False reassurance: **yETH 82/B** (Vyper pool scanned as
  Solidity, root unnamed) and **Hedgey 78/B** outright miss;
  OnyxDAO 64/C miss. No A-grade miss this set.
- Logic/accounting is still the blind spot in specific shapes:
  solvency-after-payout, Aave-fork liquidity-index inflation,
  pseudo-pool share conversion, unvalidated fake oToken, and
  rebalance-at-spot-price all missed or only generic.

## Post-tuning re-run (same set, NOT a holdout)

Phase-5 detectors added targeting the miss classes (below).
Re-scanned same 17, labelled post-tuning, not accuracy:

- **EXACT 9/17, PARTIAL 4/17, MISS 4/17** — exact+partial 13/17.
- New exact: ElasticSwap (internal-vs-live reserve mismatch),
  Platypus (solvency check after payout), Jimbo (shift()
  rebalance, no price-deviation bound), WiseLending
  (pseudo-pool share inflation), Hopelend + MahaLend
  (liquidity-index inflation), OnyxDAO (unvalidated oToken).
- yETH root still MISS, but Vyper-as-Solidity now emits
  `coverage-unverified` and caps at C (82/B → 68/C).
- Remaining miss: Penpie (fake Pendle market registered outside
  the scanned contract), BalancerV2 (batchSwap rounding in pool
  math, Vault scanned), yETH (Vyper invariant math), Hedgey
  (campaign claim accounting). Partial: Yearn iEarn
  (misconfiguration unnamed), Cork, ResupplyFi, Zunami/Bedrock
  boundary cases (bench: Zunami EXACT, Bedrock PARTIAL).

| Incident | Root cause | As-is | Post-tuning |
|---|---|---|---|
| ElasticSwap 2022 | removeLiquidity live balance vs internal K accounting | 39/D PARTIAL | 17/F EXACT |
| Platypus 2023 | emergencyWithdraw solvency check after payout | 15/F MISS | 0/F EXACT |
| Jimbo 2023 | shift() rebalance at spot bin, no deviation bound | 0/F PARTIAL | 0/F EXACT |
| Yearn iEarn 2023 | yUSDT wired to iUSDC, share accounting mismatch | 8/F PARTIAL | 8/F PARTIAL |
| WiseLending 2023 | pseudoTotalPool share-price inflation/rounding | 0/F MISS | 0/F EXACT |
| Hopelend 2023 | liquidity-index inflation + rayDiv truncation | 0/F MISS | 0/F EXACT |
| MahaLend 2023 | empty-reserve index inflation + rounding | 0/F MISS | 0/F EXACT |
| Sonne 2024 | cToken exchange-rate donation inflation | 0/F EXACT | 0/F EXACT |
| OnyxDAO 2024 | fake oToken/underlying in NFT liquidation | 64/C MISS | 34/F EXACT |
| Penpie 2024 | fake Pendle market reward accounting | 0/F MISS | 0/F MISS |
| Cork 2025 | exchange-rate/redemption accounting | 0/F PARTIAL | 0/F PARTIAL |
| ResupplyFi 2025 | exchange-rate donation/rounding | 0/F PARTIAL | 0/F PARTIAL |
| BalancerV2 2025 | batchSwap stable-pool rounding | 12/F MISS | 12/F MISS |
| yETH 2025 | Vyper pool invariant/weight accounting | 82/B MISS | 68/C MISS (coverage capped) |
| Zunami 2023 | donation-inflated share price | 0/F EXACT | 0/F EXACT |
| Bedrock 2024 | uniBTC mint without deposit verification | 0/F PARTIAL | 0/F PARTIAL |
| Hedgey 2024 | claim-campaign accounting | 78/B MISS | 78/B MISS |

## Phase-5 detectors

`deep-solvency-check-after-payout`,
`deep-emergency-withdraw-no-solvency`,
`deep-liquidity-index-inflation` (medium),
`deep-pseudo-pool-share-inflation` (medium),
`deep-claim-epoch-not-marked`,
`deep-unvalidated-market-token`,
`deep-same-token-swap-alias` (medium, CometDEX lever),
`deep-rebalance-no-slippage` (medium; amount-min slippage alone
does not count as a price bound),
`deep-fee-multiplier-unbounded` (medium, Velocore lever),
`deep-internal-live-balance-mismatch`.
Each ships with a concrete fix and vuln/safe regression pairs
(`tests/test_phase5_logic_accounting.py`, 16 tests; benchmark
seed pairs for the high-severity shapes).

## Coverage score floor (holdout-chains lever)

- Structural pass analyzed **0 functions** (wrong language,
  e.g. Vyper as Solidity): score caps at C (≤74), coverage
  labelled partial. Vyper source additionally emits an explicit
  `coverage-unverified` finding.
- **Library/math/circuit-only** source (≥3 functions analyzed,
  no value-moving or sensitive entrypoint): score caps at B
  (≤89) with `meta.coverage_floor` explaining why — zero
  findings in a math library no longer reads 100/A
  (Cetus/Orchard class).

## Safe controls

WETH 70/C, LINK 80/B, DAI (Optimism) 80/B — no critical/high,
unchanged by phase 5. Benchmark seed: TP21/FN0/FP0/TN15
(seed, not holdout). Full suite: 725 tests OK (1 skipped).

## Bench adjudication

Same strict prompt (root cause + critical/high/medium finding
titles, pre and post) to both routes; per-item verdicts agreed
on all 17.

- DeepSeek Flash direct (`deepseek/deepseek-v4.1-flash`):
  PRE 2/6/9, POST 9/4/4. Spend **$0.00370205** (usage.cost).
- Hermes on Simular Box (same model): PRE 2/6/9, POST 9/4/4.
  Spend **$0.00237884** estimated (provider models API).
  Box hibernated, verified `hibernated` after. Two earlier
  Hermes attempts failed at the box-agent/MCP layer before a
  completed run; the second may have started Hermes before
  hibernate, so that attempt's spend, if any, is unmeasured.
- **Measured bench total $0.00608089.** No top-up.

Honest reading: on a logic/accounting-focused fresh set the
scanner named the root cause in 2 of 17 as-is; after tuning on
those misses it names 9 of 17 on the same set — that second
number is a regression check, not recall. The next untouched
holdout is the measurement that counts.
