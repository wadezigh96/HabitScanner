#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey { Admin, Balance }

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn initialize(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Balance, &4_000_000_000i128);
    }
    pub fn withdraw(env: Env, admin: Address, amount: i128) -> i128 {
        #[cfg(feature = "guarded")]
        {
            let stored: Address = env.storage().instance()
                .get(&DataKey::Admin).unwrap();
            stored.require_auth();
            let _ = &admin;
        }
        #[cfg(not(feature = "guarded"))]
        {
            // VULNERABLE: require_auth on caller-supplied param.
            admin.require_auth();
        }
        let bal: i128 = env.storage().instance()
            .get(&DataKey::Balance).unwrap_or(0);
        let paid = if amount > bal { bal } else { amount };
        env.storage().instance().set(&DataKey::Balance, &(bal - paid));
        paid
    }
    pub fn balance(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::Balance).unwrap_or(0)
    }
}

#[cfg(test)]
mod test {
    extern crate std;
    use super::*;
    use soroban_sdk::testutils::{Address as _, MockAuth, MockAuthInvoke};
    use soroban_sdk::{IntoVal, Symbol, vec};

    fn setup() -> (Env, VaultClient<'static>, Address, Address) {
        let env = Env::default();
        let id = env.register(Vault, ());
        let client = VaultClient::new(&env, &id);
        let owner = Address::generate(&env);
        let attacker = Address::generate(&env);
        client.initialize(&owner);
        (env, client, owner, attacker)
    }

    #[test]
    fn attacker_withdraw() {
        let (env, client, _owner, attacker) = setup();
        env.mock_auths(&[MockAuth {
            address: &attacker,
            invoke: &MockAuthInvoke {
                contract: &client.address,
                fn_name: "withdraw",
                args: vec![&env, attacker.clone().into_val(&env),
                           4_000_000_000i128.into_val(&env)],
                sub_invokes: &[],
            },
        }]);
        let paid = client.withdraw(&attacker, &4_000_000_000i128);
        assert_eq!(paid, 4_000_000_000i128);
        assert_eq!(client.balance(), 0);
        // marker for cockroach runner
        #[cfg(not(feature = "guarded"))]
        std::println!("{{\"attacker_drained\":true}}");
    }

    #[test]
    fn owner_withdraw() {
        let (env, client, owner, _attacker) = setup();
        env.mock_auths(&[MockAuth {
            address: &owner,
            invoke: &MockAuthInvoke {
                contract: &client.address,
                fn_name: "withdraw",
                args: vec![&env, owner.clone().into_val(&env),
                           4_000_000_000i128.into_val(&env)],
                sub_invokes: &[],
            },
        }]);
        let paid = client.withdraw(&owner, &4_000_000_000i128);
        assert_eq!(paid, 4_000_000_000i128);
        std::println!("{{\"owner_ok\":true}}");
    }
}
