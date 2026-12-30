use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct CloseManual<'info> {
    #[account(mut)]
    pub target_vault: Account<'info, VaultData>,
    #[account(mut)]
    pub destination: Signer<'info>,
}

pub fn close_manual(ctx: Context<CloseManual>) -> Result<()> {
    let dest_lamports = ctx.accounts.destination.lamports();
    let vault_info = ctx.accounts.target_vault.to_account_info();
    **ctx.accounts.destination.lamports.borrow_mut() = dest_lamports.checked_add(vault_info.lamports()).unwrap();
    **vault_info.lamports.borrow_mut() = 0;
    Ok(())
}

#[account]
pub struct VaultData {
    pub authority: Pubkey,
}
