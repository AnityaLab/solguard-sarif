use anchor_lang::prelude::*;
use anchor_lang::solana_program::system_program;

#[derive(Accounts)]
pub struct CloseManual<'info> {
    #[account(mut, close = destination)]
    pub target_vault: Account<'info, VaultData>,
    #[account(mut)]
    pub destination: Signer<'info>,
}

pub fn close_manual(ctx: Context<CloseManual>) -> Result<()> {
    let vault_info = ctx.accounts.target_vault.to_account_info();
    let dest_lamports = ctx.accounts.destination.lamports();
    **ctx.accounts.destination.lamports.borrow_mut() = dest_lamports.checked_add(vault_info.lamports()).unwrap();
    **vault_info.lamports.borrow_mut() = 0;
    vault_info.try_borrow_mut_data()?.fill(0);
    vault_info.assign(&system_program::ID);
    Ok(())
}

#[account]
pub struct VaultData {
    pub authority: Pubkey,
}
