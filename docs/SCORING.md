# Scoring

HabitScanner scores are designed to be hard to game and honest about
what was actually checked. This document describes the rules as
implemented in `app.py` (v1.1.0 calibration, cockroach factors added after v1.7.4; current v1.8.0).

## The score

- Range **0–100**, higher = fewer known risky patterns found.
- Each finding deducts by severity, scaled by its confidence:

  | Severity | Base deduction |
  |---|---|
  | critical | 45 |
  | high | 30 |
  | medium | 14 |
  | low | 5 |
  | info | 0 |

  Confidence multipliers: high 1.0, medium 0.75, low 0.45.
- **Repeat discount:** the first finding of a class (same finding id)
  deducts in full; each repeat of that class deducts at **0.34×**, so
  one pattern repeated in many functions cannot zero the score by
  volume alone.
- **Info findings never deduct.** "Immutable", "fixed supply", and
  "owner renounced" are reported as facts, not penalties.
- Score and finding counts are computed from **all** findings before
  any display truncation.
- **Cockroach verdict factor:** when a source scan carries cockroach
  simulation verdicts, each matched finding's deduction is scaled —
  **confirmed ×1.5** (the simulated attack got through), **blocked
  ×0.5** (a modelled defense stopped it), **inconclusive ×1.0**
  (neutral; nothing was proven either way). The worst verdict wins
  when several results map to one finding. A confirmed chain,
  fallback, or second-pass discovery with no finding of its own adds
  a flat **8-point** deduction each, capped at 24, so an
  acquire-role → mint chain cannot hide behind the guarded mint
  finding's blocked discount. Plain defense probes do not add this
  (they duplicate a finding's own verdict). Grade caps below still
  apply on top: a blocked critical still caps at D, because the
  risky pattern is present even if this modelled attack was stopped.
  Each finding is annotated `cockroach_verdict` and the result
  carries `meta.scoring` with the factors used.

## Grade caps

A single serious finding cannot hide behind an otherwise clean scan:

- Any **critical** finding caps the score at **D (≤ 54)**.
- Any **high** finding, **missing/unverified source**, or **partial
  coverage** caps the score at **C (≤ 74)**.
- A source scan whose structural pass analyzed **0 functions**
  (wrong language, e.g. Vyper pasted as Solidity) caps at **C
  (≤ 74)** with partial coverage; Vyper source also emits an
  explicit `coverage-unverified` finding.
- **Library/math/circuit-only** source (≥3 functions analyzed, no
  value-moving or sensitive entrypoint) caps at **B (≤ 89)** with
  `meta.coverage_floor` set — zero findings in a math library is
  not a clean A (Cetus/Orchard holdout class).

So one critical is never a "C", and an address-only scan with no
verified source can never grade above C, however clean it looks.

## Coverage label

Every scored result carries a `coverage` label, separate from the
score:

- **full** — source (or complete on-chain metadata) was checked.
- **address-only** — authority/metadata checked, source unavailable.
- **partial** — at least one sub-check failed (upstream error,
  rate limit, pagination cut). Partial (but scored) address results
  are cached for **60 seconds** and stay labelled partial — a retry
  inside that window may read the same partial result, after which
  it re-scans and can do better. Unscored results are never cached.

Failed sub-checks surface as explicit `coverage-unverified` findings.
A provider outage is distinguished from "source not verified" — the
scanner does not report an outage as if the contract were unverified.

## No-score results

These return `score: null` instead of a grade, because grading them
would be a lie:

- Address not found, or the upstream API did not answer.
- Scan deadline exceeded (`scan-timeout`): the hard 45s deadline
  returned an unscored result rather than a partial guess.
- Wrong paste: a wallet / plain account / generic object / plain Coin
  where a contract was expected.
- Shielded Zcash (`zs…`) and unified (`u1…`) addresses — encrypted
  on-chain, not inspectable.
- Authority that could not be read (e.g. Solana programdata missing
  or truncated, NEAR access keys unreadable): reported as
  **authority unverified**, never as "locked" or "immutable".
- Testnet addresses where detectable (mainnet only).

## What the score is not

- Not a safety guarantee and not an audit verdict.
- Not a scam detector: centralized-but-legitimate tokens (USDT, USDC)
  score low because issuer control is exactly what several checks
  measure.
- Not comparable across coverage levels without reading the label: a
  74/C address-only result and a 74/C full-source result mean
  different things.

## Deep Audit + cockroach findings (v1.4.0 Solidity, v1.5.0 Rust/Move/TON, v1.6.0 corpus accuracy)

Source scans add structural findings (`deep-*` ids) from
`deep_audit.py`. They score like any other finding, but a structural
finding **replaces** the regex finding for the same bug in the same
function, so one bug is never deducted twice; regex findings inside
a function proven guarded are suppressed. Structural evidence
usually carries higher confidence than the pattern it replaces, so
some scores can move between versions — that is the same risk being
counted with better evidence, not a new risk appearing. The
access-matrix / fund-flow summaries in meta do not affect the
score. Cockroach-agent verdicts (Solidity, Rust, Move and TON source,
local simulation:
confirmed / blocked / inconclusive per finding, with a scope note
when verdicts cover a proxy implementation rather than the shell)
are reported in meta and likewise add no extra deduction — they
describe whether the modelled defense stops the modelled attack,
not a second penalty for the same finding.
