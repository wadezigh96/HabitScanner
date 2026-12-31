module demo::vault {
    use std::signer;

    struct Vault has key { balance: u64 }
    struct AdminCap has key {}

    const E_NOT_ADMIN: u64 = 1;

    public entry fun init(admin: &signer) {
        move_to(admin, Vault { balance: 0 });
        move_to(admin, AdminCap {});
    }

    /// VULNERABLE: anyone can mint into the vault, no capability/sender check.
    public entry fun mint_vuln(_anyone: &signer, vault_addr: address, amount: u64) acquires Vault {
        let v = borrow_global_mut<Vault>(vault_addr);
        v.balance = v.balance + amount;
    }

    /// GUARDED: caller must hold AdminCap.
    public entry fun mint_guarded(admin: &signer, amount: u64) acquires Vault {
        let addr = signer::address_of(admin);
        assert!(exists<AdminCap>(addr), E_NOT_ADMIN);
        let v = borrow_global_mut<Vault>(addr);
        v.balance = v.balance + amount;
    }

    public fun balance(addr: address): u64 acquires Vault {
        borrow_global<Vault>(addr).balance
    }

    #[test(admin = @0x1, attacker = @0x2)]
    fun test_attacker_mints_vuln(admin: signer, attacker: signer) acquires Vault {
        init(&admin);
        mint_vuln(&attacker, @0x1, 1000);
        assert!(balance(@0x1) == 1000, 100);
    }

    #[test(admin = @0x1)]
    fun test_admin_mints_guarded(admin: signer) acquires Vault {
        init(&admin);
        mint_guarded(&admin, 500);
        assert!(balance(@0x1) == 500, 101);
    }

    #[test(admin = @0x1, attacker = @0x2)]
    #[expected_failure(abort_code = 1)]
    fun test_attacker_blocked_guarded(admin: signer, attacker: signer) acquires Vault {
        init(&admin);
        mint_guarded(&attacker, 1000);
    }
}
