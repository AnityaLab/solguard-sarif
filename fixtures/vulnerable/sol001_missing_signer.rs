use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct UpdateVaultAuthority<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    /// CHECK: Missing signer enforcement on privileged authority
    pub authority: AccountInfo<'info>,
}

pub fn update_authority(ctx: Context<UpdateVaultAuthority>, new_authority: Pubkey) -> Result<()> {
    ctx.accounts.vault.authority = new_authority;
    Ok(())
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
}
