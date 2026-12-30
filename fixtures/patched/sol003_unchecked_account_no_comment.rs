use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct RecordOracleFeed<'info> {
    #[account(mut)]
    pub config: Account<'info, OracleConfig>,
    /// CHECK: Only the public key is persisted as feed identifier; account data is never read.
    pub oracle_feed: UncheckedAccount<'info>,
    pub admin: Signer<'info>,
}

#[account]
pub struct OracleConfig {
    pub feed: Pubkey,
}
