#!/usr/bin/env python3
"""Seeded vulnerable/safe pairs Soroban (phase 13). Seed, not holdout."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, quantum_soroban  # noqa

HDR = ('use soroban_sdk::{contract, contractimpl, Address, Env};\n'
       '#[contract] pub struct Vault;\n#[contractimpl] impl Vault {\n')

def ids(src):
    return {f["id"] for f in app.scan_soroban_source(src)["findings"]}

PAIRS = [
 ("fake-require-auth", "deep-soroban-fake-require-auth",
  HDR + ' pub fn withdraw(env: Env, admin: Address, amount: i128) { if amount <= 0 { panic!(); } admin.require_auth(); } }\n',
  HDR + ' pub fn withdraw(env: Env, amount: i128) { if amount <= 0 { panic!(); } let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap(); admin.require_auth(); } }\n'),
 ("transfer-from", "deep-soroban-transfer-from-unauthenticated",
  HDR + ' pub fn sweep(env: Env, from: Address, to: Address, amount: i128) { if amount <= 0 { panic!(); } token.transfer(&from, &to, &amount); } }\n',
  HDR + ' pub fn sweep(env: Env, from: Address, to: Address, amount: i128) { if amount <= 0 { panic!(); } from.require_auth(); token.transfer(&from, &to, &amount); } }\n'),
 ("reinitialize", "deep-soroban-reinitialize",
  HDR + ' pub fn initialize(env: Env, admin: Address) { env.storage().instance().set(&DataKey::Admin, &admin); } }\n',
  HDR + ' pub fn initialize(env: Env, admin: Address) { if env.storage().instance().has(&DataKey::Admin) { panic!("already initialized"); } env.storage().instance().set(&DataKey::Admin, &admin); } }\n'),
 ("unguarded-upgrade", "deep-soroban-unguarded-upgrade",
  HDR + ' pub fn upgrade(env: Env, hash: BytesN<32>) { env.deployer().update_current_contract_wasm(hash); } }\n',
  HDR + ' pub fn upgrade(env: Env, hash: BytesN<32>) { let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap(); admin.require_auth(); env.deployer().update_current_contract_wasm(hash); } }\n'),
 ("arbitrary-invoke", "deep-soroban-arbitrary-invoke",
  HDR + ' pub fn call(env: Env, target: Address) { env.invoke_contract::<()>(&target, &Symbol::new(&env, "run"), vec![&env]); } }\n',
  HDR + ' pub fn call(env: Env, target: Address) { assert!(target == stored_target); env.invoke_contract::<()>(&target, &Symbol::new(&env, "run"), vec![&env]); } }\n'),
 ("persistent-no-ttl", "deep-soroban-persistent-no-ttl",
  HDR + ' pub fn set(env: Env, user: Address, amount: i128) { env.storage().persistent().set(&user, &amount); } }\n',
  HDR + ' pub fn set(env: Env, user: Address, amount: i128) { env.storage().persistent().set(&user, &amount); env.storage().persistent().extend_ttl(&user, 100, 1000); } }\n'),
 ("negative-amount", "deep-soroban-negative-amount",
  HDR + ' pub fn mint(env: Env, to: Address, amount: i128) { let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap(); admin.require_auth(); } }\n',
  HDR + ' pub fn mint(env: Env, to: Address, amount: i128) { if amount <= 0 { panic!(); } let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap(); admin.require_auth(); } }\n'),
 ("check-auth-no-nonce", "deep-soroban-check-auth-no-nonce",
  HDR + ' pub fn __check_auth(env: Env, sig: Bytes) { env.crypto().ed25519_verify(&key, &payload, &sig); } }\n',
  HDR + ' pub fn __check_auth(env: Env, sig: Bytes, nonce: i64) { let stored_nonce = 1; assert!(nonce == stored_nonce); env.crypto().ed25519_verify(&key, &payload, &sig); } }\n'),
]

PAIRS += [
 ("amount-unbound", "deep-soroban-amount-unbound",
  HDR + ' pub fn claim(env: Env, recipient: Address, amount: i128) { recipient.require_auth(); token.transfer(&env.current_contract_address(), &recipient, &amount); } }\n',
  HDR + ' pub fn claim(env: Env, recipient: Address, amount: i128) { recipient.require_auth(); let balance: i128 = env.storage().persistent().get(&recipient).unwrap_or(0); assert!(amount <= balance); token.transfer(&env.current_contract_address(), &recipient, &amount); } }\n'),
]

QPAIRS = [
 ("quantum-soroban-upgrade-single-key",
  HDR + ' pub fn upgrade(env: Env, hash: BytesN<32>) { let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap(); admin.require_auth(); env.deployer().update_current_contract_wasm(hash); } }\n'),
 ("quantum-soroban-unguarded-upgrade",
  HDR + ' pub fn upgrade(env: Env, hash: BytesN<32>) { env.deployer().update_current_contract_wasm(hash); } }\n'),
 ("quantum-soroban-fake-require-auth",
  HDR + ' pub fn withdraw(env: Env, admin: Address) { admin.require_auth(); } }\n'),
 ("quantum-soroban-admin-single-key",
  HDR + ' pub fn withdraw(env: Env) { let a = DataKey::Admin; } }\n'),
]

def run():
    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    for name, fid, vuln, safe in PAIRS:
        hit, clean = fid in ids(vuln), fid not in ids(safe)
        tp += hit; fn += not hit; fp += not clean; tn += clean
        rows.append({"class": name, "id": fid, "hit": hit, "safe_clean": clean})
    for fid, src in QPAIRS:
        hit = fid in {f["id"] for f in
                      quantum_soroban.scan_quantum_soroban(src)["findings"]}
        tp += hit; fn += not hit
        rows.append({"class": fid, "id": fid, "hit": hit, "safe_clean": None})
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "rows": rows}

if __name__ == "__main__":
    r = run(); print(json.dumps(r, indent=2) if "--json" in sys.argv else
          f"TP{r['TP']}/FN{r['FN']}/FP{r['FP']}/TN{r['TN']}")
