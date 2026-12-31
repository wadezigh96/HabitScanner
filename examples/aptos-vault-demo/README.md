# Aptos vault cockroach demo

Vulnerable `mint_vuln` (no cap check) vs guarded `mint_guarded`
(AdminCap exists check), 3 Move unit tests: attacker mints vuln,
attacker blocked guarded (expected_failure), admin positive control.

Run: `aptos move test --package-dir .` (Aptos CLI 9.7.0 verified).
Local only, no keys, no network after MoveStdlib dep fetch.
`habitscanner cockroach-move --demo` runs this and returns L3
when aptos CLI is on PATH or HABITSCANNER_APTOS_CLI is set.
