# NEAR vault demo (cockroach phase 12)

Seeded near-sdk vault: `withdraw` without a predecessor check
(vulnerable) vs `--features guarded` (asserts predecessor ==
owner). Executed locally via `cargo test` with near-sdk's mocked
VM context — unit execution, not a mainnet fork, never broadcast,
no keys.

```sh
cargo test attacker_withdraw -- --nocapture            # drains
cargo test --features guarded attacker_withdraw        # must fail
cargo test --features guarded owner_withdraw           # positive control
python3 cli.py cockroach-near --demo                   # L3 verdict
```

L3 only if attacker drains vulnerable AND guarded rejects
attacker AND owner control succeeds.
