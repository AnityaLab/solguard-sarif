use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct AccrueReward<'info> {
    #[account(mut)]
    pub stake_pool: Account<'info, StakePool>,
    pub authority: Signer<'info>,
}

pub fn accrue_reward(ctx: Context<AccrueReward>, deposit_amount: u64, fee_bps: u64) -> Result<()> {
    let fee_amount = deposit_amount * fee_bps / 10_000;
    let net_amount = deposit_amount - fee_amount;
    ctx.accounts.stake_pool.total_balance += net_amount;
    Ok(())
}

#[account]
pub struct StakePool {
    pub total_balance: u64,
}
