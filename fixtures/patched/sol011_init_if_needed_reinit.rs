use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct InitializeConfig<'info> {
    #[account(
        init_if_needed,
        payer = payer,
        space = 8 + 1 + 32 + 8,
        seeds = [b"protocol-config"],
        bump
    )]
    pub config: Account<'info, ProtocolConfig>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

pub fn initialize_config(ctx: Context<InitializeConfig>, fee_cap: u64) -> Result<()> {
    require!(!ctx.accounts.config.is_initialized, ErrorCode::AlreadyInitialized);
    ctx.accounts.config.is_initialized = true;
    ctx.accounts.config.admin = ctx.accounts.payer.key();
    ctx.accounts.config.fee_cap = fee_cap;
    Ok(())
}

#[account]
pub struct ProtocolConfig {
    pub is_initialized: bool,
    pub admin: Pubkey,
    pub fee_cap: u64,
}

#[error_code]
pub enum ErrorCode {
    #[msg("Account already initialized")]
    AlreadyInitialized,
}
