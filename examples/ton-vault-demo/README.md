# TON vault demo (phase 11)

Seeded vulnerable/guarded Tact vault pair. `demo.js` compiles both
variants with @tact-lang/compiler, deploys each in @ton/sandbox
(local blockchain, never mainnet, no keys), then:

1. attacker sends Withdraw to the vulnerable vault -> drains ~5 TON
2. attacker sends Withdraw to the guarded vault -> funds stay
3. owner sends Withdraw to the guarded vault -> succeeds

Run: `npm install && node demo.js` (exit 0 + `"proven":true` = L3).
Or via HabitScanner: `python3 cli.py cockroach-ton --demo`.
