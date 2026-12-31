# Per-chain holdout: real incidents vs scanner as-is

Run 2026-12-31 at commit `8664cd4`, no tuning before or during the
test. Real exploited source at pinned commits/tags, file-level scans,
each incident paired with its patched version as safe control.
EXACT = a finding names the root-cause mechanism; PARTIAL = related
warning, wrong/incomplete mechanism; MISS = no related finding.

**Result: EXACT 0/7, PARTIAL 3/7, MISS 4/7** verified-source
incidents (0/4/4 of 8 including EVAA/TON, whose public source may
predate the deployed code).

| Chain | Incident | Score | Verdict |
|---|---|---|---|
| Solana | Wormhole 2022, unchecked sysvar `load_instruction_at` | 90/A | MISS |
| Solana | Cashio 2022, missing bank/crate-mint assert | 41/D | PARTIAL |
| Move (Sui) | Cetus 2025, `checked_shlw` overflow mask | 100/A | MISS |
| Soroban | CometDEX 2026, same-token aliased record overwrite | 74/C | MISS |
| NEAR | NEAR Intents 2026, refund/ledger ghost funds | 69/C | PARTIAL |
| Tron | Butter Router V3 2026, assembly offset wrap | 46/D | PARTIAL |
| Zcash | Orchard CVE-2026-54496, under-constrained ecc base | 100/A | MISS |
| TON | EVAA 2026, deposit-accounting desync (source caveat) | 50/D | PARTIAL |

Safe controls: in 5 of 7 patched pairs the scanner gives the
vulnerable and fixed files identical scores/findings (Wormhole,
Cashio, Cetus, Orchard identical; NEAR fixed scores worse). Only
Butter V2 and Comet main separate, and Comet separates via removal of
an unrelated function, not the same-token guard.

Honest reading: per-chain support is surface parity, not detection
parity. The A-grade misses are account-validation semantics,
shift-overflow bounds and circuit constraints — classes the current
pattern set does not model, and zero findings in a math/circuit
library currently scores 100/A. Treat scores as pattern-density
leads, not safety evidence. Full methodology, provenance pins and
bench adjudication are kept with the audit records; this page is the
summary that ships with the code.
