use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct UpdateVaultAuthority<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}

pub fn update_authority(ctx: Context<UpdateVaultAuthority>, new_authority: Pubkey) -> Result<()> {
    ctx.accounts.vault.authority = new_authority;
    Ok(())
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
}
