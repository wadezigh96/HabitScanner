#!/usr/bin/env python3
"""Seeded vulnerable/safe pairs EVM/X Layer quantum + Zcash deep
(phase 15). Seed, not holdout."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, quantum_evm, quantum_zcash  # noqa

HDR = ('pragma solidity 0.8.24;\ncontract Vault {\n'
       ' address public owner;\n'
       ' modifier onlyOwner() { require(msg.sender == owner); _; }\n')
ZEC = 'use zcash_primitives::transaction::components::Amount;\n'

def zids(src):
    return {f["id"] for f in app.scan_zcash_source(src)["findings"]}

def eids(src, dialect="evm"):
    return {f["id"] for f in
            quantum_evm.scan_quantum_evm(src, dialect)["findings"]}

def qzids(src):
    return {f["id"] for f in
            quantum_zcash.scan_quantum_zcash(src)["findings"]}

# (name, finding id, vuln src, safe src, scanner)
PAIRS = [
 ("zec-viewing-key-export", "deep-zec-viewing-key-export",
  ZEC + 'fn f(fvk: FullViewingKey) { let b = fvk.to_bytes(); '
        'send_to_server(b); }\n',
  ZEC + 'fn f(fvk: FullViewingKey) { let a = fvk.address(); }\n',
  zids),
 ("zec-memo-logged", "deep-zec-memo-logged",
  ZEC + 'fn f(memo: MemoBytes) { log::info!("memo: {:?}", memo); }\n',
  ZEC + 'fn f(txid: Txid) { log::info!("txid: {:?}", txid); }\n',
  zids),
 ("zec-memo-as-auth", "deep-zec-memo-as-auth",
  ZEC + 'fn f(memo: String) { if memo == "order-42" { credit_deposit(); } }\n',
  ZEC + 'fn f(memo: String) { store_label(memo); }\n',
  zids),
 ("zec-sapling-only", "deep-zec-sapling-only",
  ZEC + 'use sapling_crypto::keys::ViewingKey;\nfn f() {}\n',
  ZEC + 'use orchard::keys::FullViewingKey;\n'
        'use zcash_address::UnifiedAddress;\nfn f() {}\n',
  zids),
 ("zec-sprout", "deep-zec-sprout-legacy",
  ZEC + 'fn f() { let js = JoinSplit::new(); }\n',
  ZEC + 'use orchard::bundle::Bundle;\nfn f() {}\n',
  zids),
 ("zec-fixed-diversifier", "deep-zec-fixed-diversifier",
  ZEC + 'fn f() { let d = Diversifier([0u8; 11]); }\n',
  ZEC + 'fn f() { let d = Diversifier::random(&mut OsRng); }\n',
  zids),
 ("zec-plaintext-key-file", "deep-zec-plaintext-key-file",
  ZEC + 'fn f(seed: Seed) { std::fs::write("seed.txt", seed); }\n',
  ZEC + 'fn f(seed: Seed) { let enc = encrypt(seed); '
        'std::fs::write("seed.age", enc); }\n',
  zids),
 ("zec-transparent-change", "deep-zec-transparent-change",
  ZEC + 'use orchard::builder::Builder;\n'
        'fn f() { builder.set_change_to_transparent(addr); }\n',
  ZEC + 'use orchard::builder::Builder;\n'
        'fn f() { builder.set_change_to_orchard(addr); }\n',
  zids),
 ("evm-unguarded-upgrade", "quantum-evm-unguarded-upgrade",
  'contract T { function upgradeTo(address i) public {} }\n',
  HDR + ' function upgradeTo(address i) public onlyOwner {} }\n',
  eids),
 ("evm-unguarded-issuer", "quantum-evm-unguarded-issuer",
  'contract T { function mint(address t, uint a) public {} }\n',
  HDR + ' function mint(address t, uint a) public onlyOwner {} }\n',
  eids),
 ("evm-tx-origin", "quantum-evm-tx-origin-auth",
  HDR + ' function withdraw() public { require(tx.origin == owner); } }\n',
  HDR + ' function withdraw() public onlyOwner {} }\n',
  eids),
 ("evm-zero-signer", "quantum-evm-ecrecover-zero-signer",
  'contract T { function claim(bytes32 h, uint8 v, bytes32 r, '
  'bytes32 s, address signer) public { '
  'require(ecrecover(h, v, r, s) == signer); '
  'payable(msg.sender).transfer(1); } }\n',
  HDR + ' function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) '
        'public { address rec = ecrecover(h, v, r, s); '
        'require(rec != address(0) && rec == owner); '
        'payable(msg.sender).transfer(1); } }\n',
  eids),
 ("zec-quantum-viewing-key", "quantum-zec-viewing-key-exposed",
  ZEC + 'fn f(fvk: FullViewingKey) { log::info!("{:?}", fvk); }\n',
  ZEC + 'use orchard::keys::FullViewingKey;\n'
        'fn f(fvk: FullViewingKey) { let a = fvk.address(); }\n',
  qzids),
 ("zec-quantum-transparent", "quantum-zec-transparent-curve",
  ZEC + 'fn f(a: TransparentAddress) { pay(a); }\n',
  ZEC + 'use orchard::Address;\nfn f(a: Address) { pay(a); }\n',
  qzids),
]

PAIRS += [
 ("zec-transparent-value-unchecked",
  "deep-zec-transparent-value-unchecked",
  ZEC + 'fn f(mut value_balance: i64, amount: u64) -> i64 { '
        'value_balance += amount as i64; value_balance }\n',
  ZEC + 'fn f(value_balance: i64, amount: i64) -> Option<i64> { '
        'value_balance.checked_add(amount) }\n',
  zids),
]

QPAIRS = [
 ("quantum-evm-upgrade-single-key", "xlayer",
  HDR + ' function upgradeTo(address i) public onlyOwner {} }\n'),
 ("quantum-evm-owner-single-key", "evm",
  HDR + ' function withdraw() public onlyOwner {} }\n'),
 ("quantum-evm-issuer-controls", "solidity",
  HDR + ' function mint(address t, uint a) public onlyOwner {} }\n'),
 ("quantum-evm-curve-verify-value", "xlayer",
  HDR + ' function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) '
        'public { require(ecrecover(h, v, r, s) == owner); '
        'payable(msg.sender).transfer(1); } }\n'),
 ("quantum-evm-smart-account-curve", "evm",
  'contract A { function validateUserOp(bytes calldata op) '
  'public returns (uint) { return 0; } }\n'),
 ("quantum-zec-shielded-curve-hndl", "zcash",
  'zs1' + 'q' * 75),
 ("quantum-zec-sapling-only", "zcash", 'zs1' + 'q' * 75),
]

def run():
    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    for name, fid, vuln, safe, scan in PAIRS:
        hit, clean = fid in scan(vuln), fid not in scan(safe)
        tp += hit; fn += not hit; fp += not clean; tn += clean
        rows.append({"class": name, "id": fid, "hit": hit,
                     "safe_clean": clean})
    for fid, dialect, src in QPAIRS:
        hit = fid in (qzids(src) if dialect == "zcash"
                      else eids(src, dialect))
        tp += hit; fn += not hit
        rows.append({"class": fid, "id": fid, "hit": hit,
                     "safe_clean": None})
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "rows": rows}

if __name__ == "__main__":
    r = run(); print(json.dumps(r, indent=2) if "--json" in sys.argv else
          f"TP{r['TP']}/FN{r['FN']}/FP{r['FP']}/TN{r['TN']}")
