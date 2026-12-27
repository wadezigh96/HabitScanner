# Scoring

HabitScanner scores are designed to be hard to game and honest about
what was actually checked. This document describes the rules as
implemented in `app.py` (v1.1.0 calibration, current in v1.6.0).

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
- **Info findings never deduct.** "Immutable", "fixed supply", and
  "owner renounced" are reported as facts, not penalties.
- Score and finding counts are computed from **all** findings before
  any display truncation.

## Grade caps

A single serious finding cannot hide behind an otherwise clean scan:

- Any **critical** finding caps the score at **D (≤ 54)**.
- Any **high** finding, **missing/unverified source**, or **partial
  coverage** caps the score at **C (≤ 74)**.

So one critical is never a "C", and an address-only scan with no
verified source can never grade above C, however clean it looks.

## Coverage label

Every scored result carries a `coverage` label, separate from the
score:

- **full** — source (or complete on-chain metadata) was checked.
- **address-only** — authority/metadata checked, source unavailable.
- **partial** — at least one sub-check failed (upstream error,
  rate limit, pagination cut). Partial results are **never cached**,
  so a retry can do better.

Failed sub-checks surface as explicit `coverage-unverified` findings.
A provider outage is distinguished from "source not verified" — the
scanner does not report an outage as if the contract were unverified.

## No-score results

These return `score: null` instead of a grade, because grading them
would be a lie:

- Address not found, or the upstream API did not answer.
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

## Deep Audit findings (v1.4.0 Solidity, v1.5.0 Rust/Move/TON, v1.6.0 corpus accuracy)

Source scans add structural findings (`deep-*` ids) from
`deep_audit.py`. They score like any other finding, but a structural
finding **replaces** the regex finding for the same bug in the same
function, so one bug is never deducted twice; regex findings inside
a function proven guarded are suppressed. Structural evidence
usually carries higher confidence than the pattern it replaces, so
some scores can move between versions — that is the same risk being
counted with better evidence, not a new risk appearing. The
access-matrix / fund-flow summaries in meta do not affect the
score.
