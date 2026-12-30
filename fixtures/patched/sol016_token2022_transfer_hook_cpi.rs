use anchor_lang::prelude::*;
use spl_transfer_hook_interface::onchain;

#[derive(Accounts)]
pub struct ExecuteHookedTransfer<'info> {
    /// CHECK: Validated strictly against approved_hook allowlist prior to invoke_execute
    pub hook_program: AccountInfo<'info>,
    /// CHECK: Source account forwarded to hook
    pub source_info: AccountInfo<'info>,
    /// CHECK: Mint account forwarded to hook
    pub mint_info: AccountInfo<'info>,
    /// CHECK: Destination account forwarded to hook
    pub destination_info: AccountInfo<'info>,
    pub config: Account<'info, HookConfig>,
    pub owner: Signer<'info>,
}

pub fn execute_hooked_transfer(ctx: Context<ExecuteHookedTransfer>, qty: u64) -> Result<()> {
    require_keys_eq!(ctx.accounts.hook_program.key(), ctx.accounts.config.approved_hook);
    onchain::invoke_execute(
        ctx.accounts.hook_program.key,
        ctx.accounts.source_info.to_account_info(),
        ctx.accounts.mint_info.to_account_info(),
        ctx.accounts.destination_info.to_account_info(),
        ctx.accounts.owner.to_account_info(),
        &[],
        qty,
    )?;
    Ok(())
}

#[account]
pub struct HookConfig {
    pub approved_hook: Pubkey,
}
