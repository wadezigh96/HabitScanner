module demo::vault;

/// Cockroach Sui demo: shared Vault, AdminCap held by the admin.
/// `mint_vuln` has no capability/sender check (anyone mints into the
/// shared vault); `mint_guarded` requires the AdminCap object AND
/// sender == vault.admin. Local `sui move test` only, never mainnet.

const E_NOT_ADMIN: u64 = 1;

public struct AdminCap has key {
    id: UID,
}

public struct Vault has key {
    id: UID,
    balance: u64,
    admin: address,
}

fun init(ctx: &mut TxContext) {
    transfer::transfer(
        AdminCap { id: object::new(ctx) },
        ctx.sender(),
    );
    transfer::share_object(Vault {
        id: object::new(ctx),
        balance: 0,
        admin: ctx.sender(),
    });
}

/// VULNERABLE: anyone can mint into the shared vault, no cap/sender check.
public fun mint_vuln(vault: &mut Vault, amount: u64) {
    vault.balance = vault.balance + amount;
}

/// GUARDED: caller must present the AdminCap and be the vault admin.
public fun mint_guarded(
    _cap: &AdminCap,
    vault: &mut Vault,
    amount: u64,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == vault.admin, E_NOT_ADMIN);
    vault.balance = vault.balance + amount;
}

public fun balance(vault: &Vault): u64 {
    vault.balance
}

#[test_only]
public fun init_for_test(ctx: &mut TxContext) {
    init(ctx)
}
