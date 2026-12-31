#!/usr/bin/env python3
"""Seeded vulnerable/safe pairs Move/Sui/Aptos (phase 10). Seed, not holdout."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, quantum_move  # noqa

SUI = "module vault::vault { use sui::tx_context::{Self, TxContext}; use sui::transfer; use sui::object::{Self, UID}; use sui::coin::{Self, Coin}; use sui::balance::Balance; use sui::sui::SUI;\n"
APT = "module 0x1::vault { use std::signer; use aptos_framework::coin;\n"

def ids(src):
    return {f["id"] for f in app.scan_move(src)["findings"]}

PAIRS = [
 ("cap-copy-drop", "deep-move-cap-copy-drop",
  SUI + "public struct AdminCap has key, copy { id: UID } }",
  SUI + "public struct AdminCap has key { id: UID } }"),
 ("hot-potato", "deep-move-hot-potato-drop",
  SUI + "public struct FlashReceipt has drop { amount: u64 } }",
  SUI + "public struct FlashReceipt { amount: u64 } }"),
 ("witness-reuse", "deep-move-witness-reuse",
  SUI + "public entry fun issue(ctx: &mut TxContext) { let (cap, meta) = coin::create_currency(VAULT {}, 9, b\"V\", b\"V\", b\"\", option::none(), ctx); transfer::public_transfer(cap, tx_context::sender(ctx)); transfer::public_freeze_object(meta); } }",
  SUI + "fun init(witness: VAULT, ctx: &mut TxContext) { let (cap, meta) = coin::create_currency(witness, 9, b\"V\", b\"V\", b\"\", option::none(), ctx); transfer::public_transfer(cap, tx_context::sender(ctx)); transfer::public_freeze_object(meta); } }"),
 ("upgrade-exposed", "deep-move-upgrade-cap-exposed",
  SUI + "public entry fun upgrade(ticket: sui::package::UpgradeTicket) { let receipt = sui::package::authorize_upgrade(ticket); sui::package::commit_upgrade(receipt); } }",
  SUI + "public entry fun upgrade(cap: &mut sui::package::UpgradeCap, ticket: sui::package::UpgradeTicket) { let receipt = sui::package::authorize_upgrade(cap, ticket); sui::package::commit_upgrade(cap, receipt); } }"),
 ("signer-unchecked", "deep-move-signer-unchecked",
  APT + "struct Vault has key { amount: u64 } public entry fun drain(s: &signer) acquires Vault { let v = borrow_global_mut<Vault>(@0x1); v.amount = 0; } }",
  APT + "struct Vault has key { amount: u64 } public entry fun drain(s: &signer) acquires Vault { assert!(signer::address_of(s) == @0x1, 1); let v = borrow_global_mut<Vault>(@0x1); v.amount = 0; } }"),
 ("shared-pool", "deep-move-shared-object-unguarded",
  SUI + "public struct Pool has key { id: UID, funds: Balance<SUI> } fun init(ctx: &mut TxContext) { transfer::share_object(Pool { id: object::new(ctx), funds: balance::zero() }); } }",
  SUI + "public struct Pool has key { id: UID, funds: Balance<SUI>, version: u64, admin: address } fun init(ctx: &mut TxContext) { transfer::share_object(Pool { id: object::new(ctx), funds: balance::zero(), version: 1, admin: tx_context::sender(ctx) }); } }"),
]

PAIRS += [
 ("amount-unbound", "deep-move-amount-unbound",
  SUI + "public struct Pool has key { id: UID, balance: Balance<SUI> } public entry fun claim(pool: &mut Pool, amount: u64, ctx: &mut TxContext) { let c = coin::take(&mut pool.balance, amount, ctx); transfer::public_transfer(c, tx_context::sender(ctx)); } }",
  APT + "struct Vault has key { coins: Coin } public entry fun withdraw(account: &signer, amount: u64) acquires Vault { let addr = signer::address_of(account); let v = borrow_global_mut<Vault>(addr); let c = coin::extract(&mut v.coins, amount); coin::deposit(addr, c); } }"),
]

QPAIRS = [
 ("quantum-move-upgrade-cap-single-key",
  SUI + "public entry fun upgrade(cap: &mut sui::package::UpgradeCap) {} }"),
 ("quantum-move-shared-frozen-cap",
  SUI + "public struct AdminCap has key { id: UID } fun init(ctx: &mut TxContext) { transfer::share_object(AdminCap { id: object::new(ctx) }); } }"),
]

def run():
    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    for name, fid, vuln, safe in PAIRS:
        hit, clean = fid in ids(vuln), fid not in ids(safe)
        tp += hit; fn += not hit; fp += not clean; tn += clean
        rows.append({"class": name, "id": fid, "hit": hit, "safe_clean": clean})
    for fid, src in QPAIRS:
        hit = fid in {f["id"] for f in quantum_move.scan_quantum_move(src)["findings"]}
        tp += hit; fn += not hit
        rows.append({"class": fid, "id": fid, "hit": hit, "safe_clean": None})
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "rows": rows}

if __name__ == "__main__":
    r = run(); print(json.dumps(r, indent=2) if "--json" in sys.argv else
          f"TP{r['TP']}/FN{r['FN']}/FP{r['FP']}/TN{r['TN']}")
