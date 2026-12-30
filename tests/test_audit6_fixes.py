"""Audit-6 remaining findings: FN families + own-balance FPs.

Every fix has a positive (bug flagged/confirmed) and a negative
(safe shape not flagged/confirmed) case. Strong validation: a
finding is only claimed when the shape proves it.
"""
import unittest

import app


def ids(r):
    return {(f["severity"], f["id"]) for f in r["findings"]}


def cock(r):
    return r["meta"]["cockroach"]["summary"]


class SolidityFn(unittest.TestCase):
    def test_burnfrom_no_allowance(self):
        r = app.scan_solidity(
            "contract T{mapping(address=>uint) bal;"
            "function burnFrom(address from,uint a) external "
            "{bal[from]-=a;}}")
        self.assertIn(("critical", "burnfrom-no-allowance"), ids(r))
        self.assertGreaterEqual(cock(r)["confirmed"], 1)

    def test_burnfrom_with_allowance_clean(self):
        r = app.scan_solidity(
            "contract T{mapping(address=>uint) bal;"
            "mapping(address=>mapping(address=>uint)) allowance;"
            "function burnFrom(address from,uint a) external {"
            "require(allowance[from][msg.sender]>=a);"
            "allowance[from][msg.sender]-=a;bal[from]-=a;}}")
        self.assertNotIn(("critical", "burnfrom-no-allowance"), ids(r))

    def test_flashloan_callback_unguarded(self):
        r = app.scan_solidity(
            "contract T{function onFlashLoan(address i,address t,"
            "uint a,uint f,bytes calldata d) external "
            "returns(bytes32){token.transfer(msg.sender,a);"
            "return keccak256('x');}}")
        self.assertIn(("critical", "flashloan-callback-unguarded"),
                      ids(r))

    def test_flashloan_callback_guarded_clean(self):
        r = app.scan_solidity(
            "contract T{address lender;"
            "function onFlashLoan(address i,address t,uint a,"
            "uint f,bytes calldata d) external returns(bytes32){"
            "require(msg.sender==lender);"
            "token.transfer(msg.sender,a);return keccak256('x');}}")
        self.assertNotIn(("critical", "flashloan-callback-unguarded"),
                         ids(r))

    def test_merkle_claim_replay(self):
        r = app.scan_solidity(
            "contract T{bytes32 root;"
            "function claim(bytes32[] calldata proof,uint amount) "
            "external {bytes32 leaf=keccak256(abi.encodePacked("
            "msg.sender,amount));require(MerkleProof.verify("
            "proof,root,leaf));token.transfer(msg.sender,amount);}}")
        self.assertIn(("critical", "merkle-claim-replay"), ids(r))

    def test_merkle_claim_unbound_account(self):
        r = app.scan_solidity(
            "contract T{bytes32 root;"
            "function claim(address account,uint amount,"
            "bytes32[] calldata proof) external {"
            "bytes32 leaf=keccak256(abi.encodePacked(account,amount));"
            "require(MerkleProof.verify(proof,root,leaf));"
            "token.transfer(msg.sender,amount);}}")
        self.assertIn(("critical", "merkle-claim-unbound"), ids(r))

    def test_merkle_claim_bound_and_marked_clean(self):
        r = app.scan_solidity(
            "contract T{bytes32 root;mapping(address=>bool) claimed;"
            "function claim(uint amount,bytes32[] calldata proof) "
            "external {require(!claimed[msg.sender]);"
            "claimed[msg.sender]=true;"
            "bytes32 leaf=keccak256(abi.encodePacked(msg.sender,"
            "amount));require(MerkleProof.verify(proof,root,leaf));"
            "token.transfer(msg.sender,amount);}}")
        self.assertFalse([f for f in r["findings"]
                          if f["id"].startswith("merkle-claim")])

    def test_reset_initializer(self):
        r = app.scan_solidity(
            "contract T{address owner;bool initialized;"
            "function initialize(address o) external {"
            "require(!initialized);initialized=true;owner=o;}"
            "function reset() external {initialized=false;}}")
        self.assertIn(("critical", "reset-initializer"), ids(r))

    def test_guarded_reset_clean(self):
        r = app.scan_solidity(
            "contract T{address owner;bool initialized;"
            "function initialize(address o) external {"
            "require(!initialized);initialized=true;owner=o;}"
            "function reset() external onlyOwner "
            "{initialized=false;}}")
        self.assertNotIn(("critical", "reset-initializer"), ids(r))

    def test_open_grant_minter_chain_confirmed(self):
        r = app.scan_solidity(
            "contract T{mapping(address=>bool) _minters;"
            "function grantMinter(address m) external "
            "{_minters[m]=true;}"
            "function mint(address to,uint a) external {"
            "require(_minters[msg.sender]);_mint(to,a);}}")
        self.assertTrue([f for f in r["findings"]
                         if f["severity"] == "critical"])
        self.assertGreaterEqual(cock(r)["confirmed"], 2)  # + chain

    def test_guarded_grant_minter_no_chain(self):
        r = app.scan_solidity(
            "contract T{mapping(address=>bool) _minters;"
            "function grantMinter(address m) external onlyOwner "
            "{_minters[m]=true;}"
            "function mint(address to,uint a) external {"
            "require(_minters[msg.sender]);_mint(to,a);}}")
        self.assertEqual(cock(r)["confirmed"], 0)

    def test_open_set_minter_chain_confirmed(self):
        r = app.scan_solidity(
            "contract T{address minter;"
            "function setMinter(address m) external {minter=m;}"
            "function mint(address to,uint a) external {"
            "require(msg.sender==minter);_mint(to,a);}}")
        self.assertGreaterEqual(cock(r)["confirmed"], 2)

    def test_erc721_hook_reentrancy(self):
        r = app.scan_solidity(
            "contract T{mapping(address=>uint) bal;"
            "function withdraw() external {uint a=bal[msg.sender];"
            "nft.safeTransferFrom(address(this),msg.sender,1);"
            "bal[msg.sender]=0;}}")
        self.assertIn(("high", "erc721-hook-reentrancy"), ids(r))

    def test_erc721_hook_cei_clean(self):
        r = app.scan_solidity(
            "contract T{mapping(address=>uint) bal;"
            "function withdraw() external nonReentrant {"
            "bal[msg.sender]=0;"
            "nft.safeTransferFrom(address(this),msg.sender,1);}}")
        self.assertNotIn(("high", "erc721-hook-reentrancy"), ids(r))

    def test_empty_when_not_paused(self):
        r = app.scan_solidity(
            "contract T{modifier whenNotPaused(){_;} "
            "function withdraw() external whenNotPaused "
            "{payable(msg.sender).transfer(address(this).balance);}}")
        self.assertIn(("high", "empty-pause-modifier"), ids(r))

    def test_real_pause_modifier_clean(self):
        r = app.scan_solidity(
            "contract T{bool paused;"
            "modifier whenNotPaused(){require(!paused);_;} "
            "function withdraw() external whenNotPaused "
            "{payable(msg.sender).transfer(1);}}")
        self.assertNotIn(("high", "empty-pause-modifier"), ids(r))

    def test_oracle_huge_staleness_bound(self):
        r = app.scan_solidity(
            "contract T{function price() external view returns(int){"
            "(,int p,,uint updatedAt,)=feed.latestRoundData();"
            "require(block.timestamp-updatedAt<365 days);return p;}}")
        self.assertIn(("high", "oracle-staleness-bound-huge"), ids(r))

    def test_oracle_fresh_bound_clean(self):
        r = app.scan_solidity(
            "contract T{function price() external view returns(int){"
            "(,int p,,uint updatedAt,)=feed.latestRoundData();"
            "require(block.timestamp-updatedAt<3600);return p;}}")
        self.assertNotIn(("high", "oracle-staleness-bound-huge"),
                         ids(r))
        self.assertNotIn(("high", "deep-oracle-staleness"), ids(r))

    def test_transferfrom_direct_allowance_decrement_blocked(self):
        r = app.scan_solidity(
            "contract T{mapping(address=>uint) bal;"
            "mapping(address=>mapping(address=>uint)) allowance;"
            "function transferFrom(address from,address to,uint a) "
            "external returns(bool){allowance[from][msg.sender]-=a;"
            "bal[from]-=a;bal[to]+=a;return true;}}")
        self.assertEqual(cock(r)["confirmed"], 0)
        self.assertGreaterEqual(cock(r)["blocked"], 1)


class MoveTactRust(unittest.TestCase):
    def test_aptos_vault_claim_flagged(self):
        r = app.scan_aptos_move_source(
            "module 0x1::vault { struct Vault has key { coins: Coin }"
            " public entry fun claim(account: &signer, amount: u64) "
            "acquires Vault { let v = borrow_global_mut<Vault>(@0x1);"
            " let c = coin::extract(&mut v.coins, amount);"
            " coin::deposit(signer::address_of(account), c); } }")
        self.assertIn(("critical", "deep-move-unguarded-withdraw"),
                      ids(r))
        self.assertGreaterEqual(cock(r)["confirmed"], 1)

    def test_aptos_own_withdraw_clean(self):
        r = app.scan_aptos_move_source(
            "module 0x1::vault { struct Vault has key { coins: Coin }"
            " public entry fun withdraw(account: &signer, amount: u64) "
            "acquires Vault { let addr = signer::address_of(account);"
            " let v = borrow_global_mut<Vault>(addr);"
            " let c = coin::extract(&mut v.coins, amount);"
            " coin::deposit(addr, c); } }")
        self.assertFalse([f for f in r["findings"]
                          if f["severity"] in ("critical", "high")])
        self.assertEqual(cock(r)["confirmed"], 0)

    def test_sui_take_all_flagged(self):
        r = app.scan_move(
            "module pkg::vault { public struct Vault has key "
            "{ id: UID, balance: Balance<SUI> }"
            " public fun take_all(vault: &mut Vault, "
            "ctx: &mut TxContext): Coin<SUI> {"
            " let amount = balance::value(&vault.balance);"
            " coin::take(&mut vault.balance, amount, ctx) } }")
        self.assertIn(("critical", "deep-move-unguarded-withdraw"),
                      ids(r))
        self.assertGreaterEqual(cock(r)["confirmed"], 1)

    def test_sui_owned_account_withdraw_clean(self):
        r = app.scan_move(
            "module pkg::bank { public struct Account has key "
            "{ id: UID, balance: Balance<SUI> }"
            " public entry fun withdraw(account: Account, "
            "ctx: &mut TxContext) {"
            " let Account { id, balance } = account;"
            " object::delete(id);"
            " transfer::public_transfer("
            "coin::from_balance(balance, ctx),"
            " tx_context::sender(ctx)); } }")
        self.assertFalse([f for f in r["findings"]
                          if f["severity"] in ("critical", "high")])
        self.assertEqual(cock(r)["confirmed"], 0)

    def _tact(self, guard):
        return app.scan_ton_source(
            "contract Token { admin: Address; totalSupply: Int;"
            " init(admin: Address){self.admin=admin;"
            "self.totalSupply=0;}"
            " receive(msg: Mint){ " + guard +
            " self.totalSupply=self.totalSupply+msg.amount; } }"
            " message Mint { amount: Int; admin: Address; }")

    def test_tact_mint_msg_admin_flagged(self):
        r = self._tact(
            "nativeThrowUnless(401, sender() == msg.admin);")
        self.assertIn(("critical", "deep-ton-unguarded-handler"),
                      ids(r))
        self.assertGreaterEqual(cock(r)["confirmed"], 1)

    def test_tact_mint_self_admin_clean(self):
        for guard in (
                "nativeThrowUnless(401, sender() == self.admin);",
                "if (sender() != self.admin) { throw(401); }",
                "require(sender() == self.admin, \"only admin\");"):
            r = self._tact(guard)
            self.assertFalse(
                [f for f in r["findings"]
                 if f["severity"] in ("critical", "high")], guard)
            self.assertEqual(cock(r)["confirmed"], 0, guard)

    def test_near_predecessor_alias_clean(self):
        r = app.scan_near_source(
            "use near_sdk::{near_bindgen, env, AccountId, Promise};"
            "#[near_bindgen] struct Vault { owner: AccountId }"
            "#[near_bindgen] impl Vault {"
            " pub fn withdraw(&mut self, amount: u128) -> Promise {"
            "  let caller = env::predecessor_account_id();"
            "  assert_eq!(caller, self.owner);"
            "  Promise::new(caller).transfer(amount) } }")
        self.assertFalse([f for f in r["findings"]
                          if f["severity"] in ("critical", "high")])
        self.assertEqual(cock(r)["confirmed"], 0)

    def test_anchor_faucet_rate_limited_clean(self):
        r = app.scan_rust(
            "use anchor_lang::prelude::*;"
            "#[program] pub mod faucet { use super::*;"
            " pub fn claim(ctx: Context<Claim>) -> Result<()> {"
            "  let state = &mut ctx.accounts.state;"
            "  require!(Clock::get()?.unix_timestamp"
            "   - state.last_claim >= 86400, ErrorCode::TooSoon);"
            "  state.last_claim = Clock::get()?.unix_timestamp;"
            "  **ctx.accounts.vault.to_account_info()"
            "   .try_borrow_mut_lamports()? -= 1000;"
            "  **ctx.accounts.user.to_account_info()"
            "   .try_borrow_mut_lamports()? += 1000; Ok(()) } }"
            "#[derive(Accounts)] pub struct Claim<'info> {"
            " #[account(mut, seeds=[b\"vault\"], bump)]"
            " pub vault: Account<'info, Vault>,"
            " #[account(mut)] pub state: Account<'info, State>,"
            " #[account(mut)] pub user: Signer<'info>, }")
        self.assertFalse([f for f in r["findings"]
                          if f["severity"] in ("critical", "high")])
        self.assertEqual(cock(r)["confirmed"], 0)

    def test_anchor_init_if_needed_own_pda_clean(self):
        r = app.scan_rust(
            "use anchor_lang::prelude::*;"
            "#[derive(Accounts)] pub struct Init<'info> {"
            " #[account(init_if_needed, payer=user, space=8+32,"
            "  seeds=[b\"user\", user.key().as_ref()], bump)]"
            " pub profile: Account<'info, Profile>,"
            " #[account(mut)] pub user: Signer<'info>,"
            " pub system_program: Program<'info, System>, }")
        self.assertNotIn(("high", "init-if-needed"), ids(r))

    def test_anchor_init_if_needed_shared_still_flagged(self):
        r = app.scan_rust(
            "use anchor_lang::prelude::*;"
            "#[derive(Accounts)] pub struct Init<'info> {"
            " #[account(init_if_needed, payer=user, space=8+32,"
            "  seeds=[b\"config\"], bump)]"
            " pub config: Account<'info, Config>,"
            " #[account(mut)] pub user: Signer<'info>,"
            " pub system_program: Program<'info, System>, }")
        self.assertIn(("high", "init-if-needed"), ids(r))

    def test_cosmwasm_log_only_check_flagged(self):
        r = app.scan_cosmwasm_source(
            "use cosmwasm_std::{DepsMut, MessageInfo, Response, Env};"
            "pub fn execute(deps: DepsMut, env: Env, "
            "info: MessageInfo, msg: ExecuteMsg) "
            "-> Result<Response, ContractError> {"
            " let cfg = CONFIG.load(deps.storage)?;"
            " if info.sender != cfg.admin "
            "{ deps.api.debug(\"not admin\"); }"
            " CONFIG.save(deps.storage, "
            "&Config{admin: info.sender.clone()})?;"
            " Ok(Response::new()) }")
        self.assertTrue([f for f in r["findings"]
                         if f["severity"] in ("critical", "high")])
        self.assertGreaterEqual(cock(r)["confirmed"], 1)

    def test_sui_shared_treasury_cap_mint_confirmed(self):
        r = app.scan_move(
            "module pkg::token {"
            " public struct TreasuryCap has key, store { id: UID }"
            " fun init(ctx: &mut TxContext) {"
            "  transfer::public_share_object("
            "TreasuryCap{id: object::new(ctx)}); }"
            " public entry fun mint(cap: &mut TreasuryCap, "
            "amount: u64, ctx: &mut TxContext) {"
            "  coin::mint(cap, amount, ctx); } }")
        mint = [x for x in r["meta"]["cockroach"]["results"]
                if x["family"] == "mint"]
        self.assertTrue(mint and mint[0]["verdict"] == "confirmed")


if __name__ == "__main__":
    unittest.main()
