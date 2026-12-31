#[test_only]
module demo::vault_tests;

use demo::vault::{Self, AdminCap, Vault};
use sui::test_scenario;

const ADMIN: address = @0xAD;
const ATTACKER: address = @0xA77AC;

/// Exploit: attacker (no cap, not admin) mints into the shared vault.
#[test]
fun test_attacker_mints_vuln() {
    let mut sc = test_scenario::begin(ADMIN);
    vault::init_for_test(sc.ctx());
    sc.next_tx(ATTACKER);
    let mut v = sc.take_shared<Vault>();
    vault::mint_vuln(&mut v, 1000);
    assert!(vault::balance(&v) == 1000);
    test_scenario::return_shared(v);
    sc.end();
}

/// Positive control: admin with AdminCap mints via the guarded path.
#[test]
fun test_admin_mints_guarded() {
    let mut sc = test_scenario::begin(ADMIN);
    vault::init_for_test(sc.ctx());
    sc.next_tx(ADMIN);
    let cap = sc.take_from_sender<AdminCap>();
    let mut v = sc.take_shared<Vault>();
    vault::mint_guarded(&cap, &mut v, 500, sc.ctx());
    assert!(vault::balance(&v) == 500);
    test_scenario::return_shared(v);
    sc.return_to_sender(cap);
    sc.end();
}

/// Negative control: even presenting the admin's cap object (only
/// possible inside the test harness), a non-admin sender aborts.
#[test, expected_failure(abort_code = 1, location = demo::vault)]
fun test_attacker_blocked_guarded() {
    let mut sc = test_scenario::begin(ADMIN);
    vault::init_for_test(sc.ctx());
    sc.next_tx(ATTACKER);
    let cap = sc.take_from_address<AdminCap>(ADMIN);
    let mut v = sc.take_shared<Vault>();
    vault::mint_guarded(&cap, &mut v, 1000, sc.ctx());
    test_scenario::return_shared(v);
    test_scenario::return_to_address(ADMIN, cap);
    sc.end();
}

/// Negative control: attacker owns no AdminCap to present at all
/// (on-chain an owned object can only be passed by its owner).
#[test, expected_failure]
fun test_attacker_has_no_cap() {
    let mut sc = test_scenario::begin(ADMIN);
    vault::init_for_test(sc.ctx());
    sc.next_tx(ATTACKER);
    let cap = sc.take_from_sender<AdminCap>();
    sc.return_to_sender(cap);
    sc.end();
}
