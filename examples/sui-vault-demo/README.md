# Sui vault cockroach demo

Shared `Vault` + `AdminCap` held by the admin. Vulnerable
`mint_vuln` (no cap/sender check) vs guarded `mint_guarded`
(AdminCap object + `sender == vault.admin`), 4 Move unit tests:
attacker mints vuln, admin positive control, attacker blocked
guarded (expected_failure abort 1), attacker owns no AdminCap
(expected_failure).

Run: `sui move test --path .` (Sui CLI mainnet-v1.86.1 verified
on Colab, 2026-12-31). Local only, no keys, no network after the
implicit Sui framework is resolved by the CLI.
`habitscanner cockroach-move --sui-demo` runs this and returns L3
when the sui CLI is on PATH or HABITSCANNER_SUI_CLI is set;
otherwise honest L2 scaffold, no L3 claimed.
