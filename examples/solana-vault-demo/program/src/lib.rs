//! HabitScanner cockroach Solana demo program (LOCAL ONLY).
//!
//! Vault account data: [authority: Pubkey (32 bytes)].
//! Instruction 0 = initialize(authority): accounts [vault(w), authority]
//! Instruction 1 = withdraw(amount u64 LE):
//!   accounts [vault(w), authority, destination(w)]
//!
//! Vulnerable build (default): withdraw checks only that the passed
//! authority key equals vault.authority (Anchor `has_one` shape) —
//! it never checks `authority.is_signer`, so anyone can drain.
//! Guarded build (`--features guarded`): also requires the
//! authority to have signed. This is the negative control.
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    program_error::ProgramError,
    pubkey::Pubkey,
};

entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let (tag, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match tag {
        0 => initialize(program_id, accounts),
        1 => withdraw(program_id, accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

fn initialize(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let it = &mut accounts.iter();
    let vault = next_account_info(it)?;
    let authority = next_account_info(it)?;
    if vault.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    let mut d = vault.try_borrow_mut_data()?;
    if d.len() < 32 {
        return Err(ProgramError::AccountDataTooSmall);
    }
    d[..32].copy_from_slice(authority.key.as_ref());
    Ok(())
}

fn withdraw(program_id: &Pubkey, accounts: &[AccountInfo], rest: &[u8]) -> ProgramResult {
    let amount = u64::from_le_bytes(
        rest.get(..8)
            .ok_or(ProgramError::InvalidInstructionData)?
            .try_into()
            .unwrap(),
    );
    let it = &mut accounts.iter();
    let vault = next_account_info(it)?;
    let authority = next_account_info(it)?;
    let destination = next_account_info(it)?;
    if vault.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    // has_one: the passed authority key must match the stored one.
    let stored = Pubkey::new_from_array(
        vault.try_borrow_data()?[..32].try_into().unwrap(),
    );
    if stored != *authority.key {
        return Err(ProgramError::InvalidAccountData);
    }
    // THE FIX (guarded build only): authenticate the authority.
    #[cfg(feature = "guarded")]
    if !authority.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if **vault.lamports.borrow() < amount {
        return Err(ProgramError::InsufficientFunds);
    }
    **vault.lamports.borrow_mut() -= amount;
    **destination.lamports.borrow_mut() += amount;
    Ok(())
}
