//! Cockroach NEAR demo (phase 12): seeded vault, vulnerable vs
//! guarded variant (`--features guarded`). Local unit-test
//! execution with near-sdk's mocked VM context only — never
//! mainnet, never keys, never broadcast.
//!
//! Vulnerable: withdraw() never checks the predecessor, so any
//! account drains the vault balance to itself.
//! Guarded: withdraw() asserts predecessor == owner.
use near_sdk::{env, near, AccountId, NearToken, PanicOnDefault, Promise};

#[near(contract_state)]
#[derive(PanicOnDefault)]
pub struct Vault {
    owner: AccountId,
    balance: u128,
}

#[near]
impl Vault {
    #[init]
    pub fn new(owner: AccountId, balance: u128) -> Self {
        Self { owner, balance }
    }

    pub fn withdraw(&mut self, amount: u128) -> Promise {
        #[cfg(feature = "guarded")]
        assert_eq!(
            env::predecessor_account_id(),
            self.owner,
            "only owner"
        );
        assert!(amount <= self.balance, "insufficient balance");
        self.balance -= amount;
        Promise::new(env::predecessor_account_id())
            .transfer(NearToken::from_yoctonear(amount))
    }

    pub fn balance(&self) -> u128 {
        self.balance
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use near_sdk::test_utils::{accounts, get_created_receipts, VMContextBuilder};
    use near_sdk::testing_env;

    fn ctx(predecessor: AccountId) {
        let mut builder = VMContextBuilder::new();
        builder
            .current_account_id(accounts(0))
            .signer_account_id(predecessor.clone())
            .predecessor_account_id(predecessor)
            .account_balance(NearToken::from_near(10));
        testing_env!(builder.build());
    }

    fn transfer_total() -> u128 {
        get_created_receipts()
            .iter()
            .flat_map(|r| r.actions.iter())
            .map(|a| match a {
                near_sdk::mock::MockAction::Transfer { deposit, .. } => {
                    deposit.as_yoctonear()
                }
                _ => 0,
            })
            .sum()
    }

    #[test]
    fn attacker_withdraw() {
        // accounts(1) = owner, accounts(2) = attacker
        ctx(accounts(2));
        let mut vault = Vault::new(accounts(1), 4_000_000);
        vault.withdraw(4_000_000);
        assert_eq!(vault.balance(), 0, "vault drained");
        assert_eq!(transfer_total(), 4_000_000, "attacker paid");
        println!("{{\"attacker_drained\":true}}");
    }

    #[test]
    fn owner_withdraw() {
        ctx(accounts(1));
        let mut vault = Vault::new(accounts(1), 4_000_000);
        vault.withdraw(4_000_000);
        assert_eq!(vault.balance(), 0);
        assert_eq!(transfer_total(), 4_000_000);
        println!("{{\"owner_ok\":true}}");
    }
}
