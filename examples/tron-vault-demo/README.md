# Tron vault demo (cockroach local proof)
TVM is Solidity-like; demo executes locally in forge EVM (not a
Tron mainnet fork, never broadcast). Vulnerable: tx.origin auth
relayed by intermediary. Guarded: msg.sender.
Run: forge test -vv
