#!/usr/bin/env python3
"""Seeded vulnerable/safe pairs NEAR near-sdk (phase 12). Seed, not holdout."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, quantum_near  # noqa

HDR = ('use near_sdk::{env, near, AccountId, Promise};\n'
       '#[near(contract_state)] pub struct Vault { owner: AccountId, '
       'token_id: AccountId, balance: u128 }\n#[near] impl Vault {\n')

def ids(src):
    return {f["id"] for f in app.scan_near_source(src)["findings"]}

PAIRS = [
 ("fake-predecessor", "deep-near-fake-predecessor-guard",
  HDR + ' pub fn withdraw(&mut self, admin: AccountId, amount: u128) { assert_eq!(env::predecessor_account_id(), admin); self.balance -= amount; } }\n',
  HDR + ' pub fn withdraw(&mut self, amount: u128) { assert_eq!(env::predecessor_account_id(), self.owner); self.balance -= amount; } }\n'),
 ("callback-not-private", "deep-near-callback-not-private",
  HDR + ' pub fn on_withdraw(&mut self, amount: u128) { self.balance += amount; } }\n',
  HDR + ' #[private] pub fn on_withdraw(&mut self, amount: u128) { self.balance += amount; } }\n'),
 ("ft-on-transfer", "deep-near-ft-on-transfer-unchecked",
  HDR + ' pub fn ft_on_transfer(&mut self, sender_id: AccountId, amount: u128, msg: String) -> u128 { self.balance += amount; 0 } }\n',
  HDR + ' pub fn ft_on_transfer(&mut self, sender_id: AccountId, amount: u128, msg: String) -> u128 { assert_eq!(env::predecessor_account_id(), self.token_id); self.balance += amount; 0 } }\n'),
 ("callback-result", "deep-near-callback-result-ignored",
  HDR + ' #[private] pub fn on_done(&mut self, amount: u128) { self.balance += amount; } }\n',
  HDR + ' #[private] pub fn on_done(&mut self, #[callback_result] result: Result<u128, PromiseError>, amount: u128) { match result { Ok(_) => { self.balance += amount; } Err(_) => {} } } }\n'),
 ("migrate-unguarded", "deep-near-migrate-unguarded",
  HDR + ' pub fn migrate(&mut self) { self.balance = 0; } }\n',
  HDR + ' #[private] pub fn migrate(&mut self) { self.balance = 0; } }\n'),
 ("yocto-unchecked", "deep-near-yocto-deposit-unchecked",
  HDR + ' #[payable] pub fn buy(&mut self) { ext_ft::ext(self.token_id.clone()).ft_transfer(receiver.clone(), amount.into(), None); } }\n',
  HDR + ' #[payable] pub fn buy(&mut self) { assert_one_yocto(); ext_ft::ext(self.token_id.clone()).ft_transfer(receiver.clone(), amount.into(), None); } }\n'),
 ("async-state", "deep-near-async-state-after-promise",
  HDR + ' pub fn withdraw(&mut self, amount: u128) { assert_eq!(env::predecessor_account_id(), self.owner); Promise::new(self.owner.clone()).transfer(amount); self.balance -= amount; } }\n',
  HDR + ' pub fn withdraw(&mut self, amount: u128) { assert_eq!(env::predecessor_account_id(), self.owner); self.balance -= amount; Promise::new(self.owner.clone()).transfer(amount).then(Self::ext(env::current_account_id()).on_done(amount)); } #[private] pub fn on_done(&mut self, #[callback_result] result: Result<(), PromiseError>, amount: u128) { if result.is_err() { self.balance += amount; } } }\n'),
 ("storage-refund", "deep-near-storage-refund-missing",
  HDR + ' pub fn storage_unregister(&mut self, force: Option<bool>) -> bool { self.balance = 0; true } }\n',
  HDR + ' pub fn storage_unregister(&mut self, force: Option<bool>) -> bool { let refund = self.balance; self.balance = 0; Promise::new(env::predecessor_account_id()).transfer(refund); true } }\n'),
]

QPAIRS = [
 ("quantum-near-upgrade-single-key",
  HDR + ' #[private] pub fn migrate(&mut self) { self.balance = 0; } }\n'),
 ("quantum-near-unguarded-upgrade",
  HDR + ' pub fn migrate(&mut self) { self.balance = 0; } }\n'),
 ("quantum-near-owner-single-key",
  HDR + ' pub fn withdraw(&mut self, amount: u128) { assert_eq!(env::predecessor_account_id(), self.owner); self.balance -= amount; } }\n'),
]

def run():
    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    for name, fid, vuln, safe in PAIRS:
        hit, clean = fid in ids(vuln), fid not in ids(safe)
        tp += hit; fn += not hit; fp += not clean; tn += clean
        rows.append({"class": name, "id": fid, "hit": hit, "safe_clean": clean})
    for fid, src in QPAIRS:
        hit = fid in {f["id"] for f in quantum_near.scan_quantum_near(src)["findings"]}
        tp += hit; fn += not hit
        rows.append({"class": fid, "id": fid, "hit": hit, "safe_clean": None})
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "rows": rows}

if __name__ == "__main__":
    r = run(); print(json.dumps(r, indent=2) if "--json" in sys.argv else
          f"TP{r['TP']}/FN{r['FN']}/FP{r['FP']}/TN{r['TN']}")
