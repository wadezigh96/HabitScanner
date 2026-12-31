# Precision / noise metric (phase B)

Seeded regression measurement, **not** a holdout accuracy claim.
Reproduce with `python3 benchmark/precision.py [--json]`.

## Metric definition

Rosters are fixed: every seeded benchmark safe/vulnerable half
(`benchmark/*.py`) plus corpus (`tests/test_corpus.py`) and
corpus103 (`tests/test_corpus103.py`) cases — 166 safe scans,
181 vulnerable scans at phase B. Denominators never come from
post-suppression emissions, so suppressing a detector everywhere
cannot improve the score: it shows up as recall 0 in that
benchmark's target-class TP/FN/FP/TN and as vulnerable scans
losing critical/high here.

Reported per roster:

- **findings/scan** — total findings ÷ scans (noise volume).
- **critical/high per scan** and **scans with critical/high** —
  the alarming-noise rate on safe controls; the detection
  context on vulnerable cases.
- **medium** and **low/info** totals — severity honesty: a gate
  that merely relabels high→medium is visible here, not hidden.
- **target-class TP/FN/FP/TN** from each benchmark's own `run()`
  (safe = the labelled class's finding id absent; vulnerable =
  present). This is the recall guard.
- **safe crit/high detail list** — every remaining critical/high
  on a safe control, for adjudication. "Safe" means safe for the
  labelled class; a snippet may contain a different real risk.
  Remaining items are classified true positive / by-design
  exposure / false positive by hand; the goal is zero
  adjudicated false positives, not zero findings. Suppressing a
  true positive to clean this list is gaming and is rejected.

Quantum exposure findings (single-key authority, no migration
path) are by-design reporting, not bug claims; they stay in the
raw counts and are classified separately in adjudication.

## Before / after (c8e41dd → phase B)

| roster | metric | before | after |
|---|---|---|---|
| safe (166) | findings | 110 | 97 |
| safe | findings/scan | 0.663 | 0.584 |
| safe | critical/high | 15 (0.090/scan, 14 scans) | 6 (0.036/scan, 6 scans) |
| safe | medium | 58 | 47 |
| safe | low/info | 37 | 44 |
| vulnerable (181) | findings | 353 (1.950/scan) | 326 (1.801/scan) |
| vulnerable | critical/high | 217 (151 scans) | 190 (150 scans) |
| target-class | FN / FP, all 9 benchmarks | 0 / 0 | 0 / 0 |
| corpus103 | detected / safe-clean | 50/50, 53/53 | 50/50, 53/53 |

The one vulnerable scan that lost critical/high is corpus103
"near payable deposit ignores attached deposit": its only high
was `unchecked-arithmetic`, harmonized to medium (below); the
medium detection and the case's expected ids are retained.
Vulnerable findings fell by alias dedupe (same bug, several
detectors), not by lost detections: every removed vulnerable id
is either recorded in the primary finding's `aliases` /
`meta.alias_suppressed`, or is a gated false positive /
deadline-only low (see below).

## Remaining safe critical/high: adjudication (6)

| case | finding | verdict |
|---|---|---|
| near callback-not-private | deep-near-callback-result-ignored high | **true positive** — `#[private]` callback credits without matching `callback_result`; failed promise still credits |
| ton bounced-credit | deep-ton-unguarded-sensitive-write high | **true positive** — `receive(TransferNotification)` credits balance with no sender/jetton-wallet check; the empty `bounced<>` handler does not guard the credit path |
| tron ecrecover-domain | deep-signature-nonce-not-consumed high | **true positive** — nonce is read into the hash but never incremented; same-domain replay |
| evm evm-zero-signer | deep-signature-replay high | **true positive** — raw-hash ecrecover, no nonce/domain; zero-signer check does not stop replay |
| quantum no-migration-path | quantum-upgrade-authority-keypair high | by-design exposure |
| quantum pda-safe-credit | quantum-single-key-vault-drain high | by-design exposure |

Adjudicated false-positive critical/high on safe controls:
**9 before → 0 after** (5 severity-inflated + 4 false positives;
the 4 true positives and 2 by-design exposures above were
already present before and are kept deliberately).

## What changed

Gate hygiene (each with positive + negative controls in
`tests/test_phaseB_precision.py`):

- `unchecked-arithmetic` NEAR/Soroban/CosmWasm: high-if-money-word
  → medium, harmonized with Anchor. The overflow-checks profile
  is not visible in pasted source, so wrap-vs-panic is unproven;
  high overstated it (5 of 15 safe crit/high were this one id).
- `cpi-unchecked`: a `require_keys_eq!`/`assert_keys_eq!`/
  program-id equality check before `invoke` counts; the old
  ±4-line window missed the canonical guard.
- Soroban debit-auth: `transfer(&from, …)` with
  `from.require_auth()` is the debited account consenting —
  no longer `deep-rust-unguarded-withdraw` critical. Auth by a
  different party still fires (debit-auth mismatch).
- Soroban bounded own-claim: `recipient.require_auth()` +
  `amount <=` stored balance keyed by recipient + transfer to
  recipient is self-service, not `deep-soroban-fake-require-auth`.
  The unbounded variant still fires.
- Tron TRC10: `msg.tokenvalue`/`msg.tokenid` is value handling;
  no longer `deep-payable-ignores-value`.
- `timestamp-dependence` low: suppressed when every
  `block.timestamp` use is a deadline/staleness comparison
  (9 → 1 on safe controls); assignment/arithmetic uses keep it.
- `reentrancy-risk`: CEI + gas-stipend `transfer`/`send`, or an
  unproven call behind an owner/allowlist guard, is low.
  Unguarded CEI `.call` stays medium (cross-function risk).
- `unwrap-in-program`: unwrap only on stored admin/config is
  low; unwrap reachable by attacker-influenced input stays
  medium.

Dedupe/rank hygiene (`summarize`):

- Root-cause alias groups: chain-specific deep + generic deep +
  regex detectors reporting the same bug at the same locus
  collapse to the most specific primary; suppressed ids are
  recorded on the primary (`aliases`) and in
  `meta.alias_suppressed`. Locus-scoped (same line, or no-line
  generic marker) so distinct sites never merge. Examples:
  Soroban unguarded upgrade 4 findings → 1; Tron block
  randomness 3 highs → 1; NEAR generic predecessor marker beside
  a specific deep-near critical/high is dropped.
- Rank order: severity, then confidence, then line, then id
  (was severity, then line — a low-confidence high at line 1
  outranked a high-confidence high).

Kept deliberately (honest signal, not noise): `deep-unbounded-fee`
medium (owner fee with no cap is a real rug surface),
`unchecked-erc20` medium, `near-no-predecessor-check` medium
when no specific detector covers it, `ton-source-bounced`
medium, hygiene infos (`no-declare-id`, `move-no-events`,
`missing-visibility`) at info severity where they cost no score.

Bench: Hermes on Simular Box + DeepSeek Flash
(`deepseek/deepseek-v4.1-flash`) adjudicated the safe crit/high
list, medium noise, and dedupe/rank design in 3 slices;
spend $0.012448442 estimated (usage files), box hibernated
verified. One bench verdict was rejected on verification: it
called the TON bounced-credit finding a false positive inside a
`bounced<>` handler; the write is in the unguarded `receive`
handler, so it is kept as a true positive above.
