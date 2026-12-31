# Cockroach Solana demo — LiteSVM execution (local only)

Proves the `deep-rust-authority-not-signer` finding class by
execution: a vault program whose `withdraw` checks the authority
key (`has_one` shape) but never `authority.is_signer`. Anyone can
drain it. The guarded build adds the signer check (negative
control). **L3 only if the drain succeeds on the vulnerable
program AND is rejected on the guarded one, both executed in
LiteSVM locally. Never mainnet, no keys.**

Verified 2026-12-31: vulnerable `ok=true
attacker_delta=3999995000` lamports (4 SOL drain minus fee),
guarded `ok=false attacker_delta=-5000` (fee only).

## Build + run

Needs Rust + `cargo-build-sbf` (platform-tools with cargo >= 1.85;
older Agave-bundled cargo 1.84 cannot parse current crates):

```sh
cargo install cargo-build-sbf
cd program
cargo build-sbf && cp target/deploy/vault_demo.so target/deploy/vulnerable.so
cargo build-sbf --features guarded && cp target/deploy/vault_demo.so target/deploy/guarded.so
cd ../litesvm-test && cargo test -- --nocapture
```

Or from the repo root, once built: `habitscanner cockroach-solana --demo`.
