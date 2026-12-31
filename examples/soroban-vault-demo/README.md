# Soroban vault demo (cockroach L3)

Seeded fake-require-auth vault. Vulnerable variant calls
`admin.require_auth()` on a caller-supplied parameter; guarded
variant (`--features guarded`) loads stored admin and requires
its auth. Tests mock auth for the attacker only (negative
control) and owner only (positive control).

    cargo test attacker_withdraw -- --nocapture
    cargo test --features guarded attacker_withdraw   # must fail
    cargo test --features guarded owner_withdraw      # must pass

Local soroban-sdk unit execution only. Never mainnet.
