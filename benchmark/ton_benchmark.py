#!/usr/bin/env python3
"""Seeded vulnerable/safe pairs TON Tact/FunC (phase 11). Seed, not holdout."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, quantum_ton  # noqa

TACT = 'import "@stdlib/deploy";\ncontract Vault {\n owner: Address;\n admin: Address;\n total_supply: Int;\n max_supply: Int;\n balance: Int;\n init(owner: Address) { self.owner = owner; self.admin = owner; self.total_supply = 0; self.max_supply = 1000; self.balance = 0; }\n'
FUNC = "() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {\n slice cs = in_msg_full.begin_parse(); int flags = cs~load_uint(4); slice sender_address = cs~load_msg_addr(); int op = in_msg_body~load_uint(32);\n"

def ids(src):
    return {f["id"] for f in app.scan_ton_source(src)["findings"]}

PAIRS = [
 ("fake-sender", "deep-ton-fake-sender-guard",
  TACT + ' receive(msg: Withdraw) { require(ctx.sender == msg.admin, "x"); send(SendParameters{to: sender(), value: 0, mode: SendRemainingBalance, bounce: false}); } }\nmessage Withdraw { admin: Address; }\n',
  TACT + ' receive(msg: Withdraw) { require(ctx.sender == self.owner, "x"); send(SendParameters{to: sender(), value: 0, mode: SendRemainingBalance, bounce: false}); } }\nmessage Withdraw { }\n'),
 ("bounced-credit", "deep-ton-bounced-credit-unchecked",
  TACT + ' receive(msg: TransferNotification) { self.balance += msg.amount; } }\nmessage TransferNotification { amount: Int; }\n',
  TACT + ' receive(msg: TransferNotification) { self.balance += msg.amount; } bounced(msg: bounced<TransferNotification>) { } }\nmessage TransferNotification { amount: Int; }\n'),
 ("external-replay", "deep-ton-external-no-seqno",
  FUNC + ' return (); }\n() recv_external(slice in_msg) impure { slice signature = in_msg~load_bits(512); int hash = slice_hash(in_msg); throw_unless(401, check_signature(hash, signature, public_key)); accept_message(); send_raw_message(msg, 0); }\n',
  FUNC + ' return (); }\n() recv_external(slice in_msg) impure { int seqno = in_msg~load_uint(32); int valid_until = in_msg~load_uint(32); slice signature = in_msg~load_bits(512); int hash = slice_hash(in_msg); throw_unless(401, check_signature(hash, signature, public_key)); throw_unless(402, seqno == stored_seqno); accept_message(); }\n'),
 ("external-unsigned", "deep-ton-external-unsigned",
  FUNC + ' return (); }\n() recv_external(slice in_msg) impure { accept_message(); send_raw_message(msg, 128); }\n',
  FUNC + ' return (); }\n() recv_external(slice in_msg) impure { int seqno = in_msg~load_uint(32); slice signature = in_msg~load_bits(512); throw_unless(401, check_signature(slice_hash(in_msg), signature, public_key)); throw_unless(402, seqno == stored_seqno); accept_message(); }\n'),
 ("jetton-admin-change", "deep-ton-jetton-admin-change-unguarded",
  TACT + ' receive(msg: ChangeAdmin) { self.admin = msg.new_admin; } }\nmessage ChangeAdmin { new_admin: Address; }\n',
  TACT + ' receive(msg: ChangeAdmin) { require(ctx.sender == self.admin, "x"); self.admin = msg.new_admin; } }\nmessage ChangeAdmin { new_admin: Address; }\n'),
 ("forward-unchecked", "deep-ton-forward-amount-unchecked",
  TACT + ' receive(msg: Transfer) { send(SendParameters{to: msg.to, value: msg.forward_ton_amount, mode: SendIgnoreErrors, bounce: true}); } }\nmessage Transfer { to: Address; forward_ton_amount: Int; }\n',
  TACT + ' receive(msg: Transfer) { require(ctx.value >= msg.forward_ton_amount, "value"); send(SendParameters{to: msg.to, value: msg.forward_ton_amount, mode: SendIgnoreErrors, bounce: true}); } }\nmessage Transfer { to: Address; forward_ton_amount: Int; }\n'),
 ("async-after-send", "deep-ton-async-state-after-send",
  TACT + ' receive(msg: Withdraw) { require(ctx.sender == self.owner, "x"); send(SendParameters{to: sender(), value: 100, mode: SendIgnoreErrors, bounce: true}); self.balance -= 100; } }\nmessage Withdraw { }\n',
  TACT + ' receive(msg: Withdraw) { require(ctx.sender == self.owner, "x"); self.balance -= 100; send(SendParameters{to: sender(), value: 100, mode: SendIgnoreErrors, bounce: true}); } bounced(msg: bounced<Withdraw>) { self.balance += 100; } }\nmessage Withdraw { }\n'),
 ("sig-no-domain", "deep-ton-signature-no-domain",
  FUNC + ' return (); }\n() recv_external(slice in_msg) impure { int seqno = in_msg~load_uint(32); slice signature = in_msg~load_bits(512); throw_unless(401, check_signature(slice_hash(in_msg), signature, public_key)); throw_unless(402, seqno == stored_seqno); accept_message(); }\n',
  FUNC + ' return (); }\n() recv_external(slice in_msg) impure { int seqno = in_msg~load_uint(32); slice signature = in_msg~load_bits(512); throw_unless(401, check_signature(slice_hash(begin_cell().store_slice(my_address()).store_slice(in_msg).end_cell().begin_parse()), signature, public_key)); throw_unless(402, seqno == stored_seqno); accept_message(); }\n'),
]

PAIRS += [
 ("sender-amount-unbound", "deep-ton-sender-amount-unbound",
  FUNC + ' if (op == op::swap) { int amount_in = in_msg_body~load_coins(); var msg = begin_cell().store_uint(0x18, 6).store_slice(sender_address).store_coins(amount_in * 2); send_raw_message(msg.end_cell(), 1); } }\n',
  FUNC + ' throw_unless(401, equal_slices(sender_address, jetton_wallet)); if (op == op::swap) { int amount_in = in_msg_body~load_coins(); throw_unless(402, amount_in <= msg_value); var msg = begin_cell().store_uint(0x18, 6).store_slice(sender_address).store_coins(amount_in); send_raw_message(msg.end_cell(), 1); } }\n'),
]

QPAIRS = [
 ("quantum-ton-upgrade-single-key",
  FUNC + ' throw_unless(401, equal_slices(sender_address, admin_address)); set_code(new_code); }\n'),
 ("quantum-ton-unguarded-upgrade",
  FUNC + ' set_code(new_code); }\n'),
 ("quantum-ton-jetton-admin-single-key",
  TACT + ' receive(msg: Mint) { require(ctx.sender == self.admin, "x"); self.total_supply += 1; } }\nmessage Mint { }\n'),
]

def run():
    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    for name, fid, vuln, safe in PAIRS:
        hit, clean = fid in ids(vuln), fid not in ids(safe)
        tp += hit; fn += not hit; fp += not clean; tn += clean
        rows.append({"class": name, "id": fid, "hit": hit, "safe_clean": clean})
    for fid, src in QPAIRS:
        hit = fid in {f["id"] for f in quantum_ton.scan_quantum_ton(src)["findings"]}
        tp += hit; fn += not hit
        rows.append({"class": fid, "id": fid, "hit": hit, "safe_clean": None})
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "rows": rows}

if __name__ == "__main__":
    r = run(); print(json.dumps(r, indent=2) if "--json" in sys.argv else
          f"TP{r['TP']}/FN{r['FN']}/FP{r['FP']}/TN{r['TN']}")
