use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct RecordOracleFeed<'info> {
    #[account(mut)]
    pub config: Account<'info, OracleConfig>,
    pub oracle_feed: UncheckedAccount<'info>,
    pub admin: Signer<'info>,
}

#[account]
pub struct OracleConfig {
    pub feed: Pubkey,
}
