use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct AccrueReward<'info> {
    #[account(mut)]
    pub stake_pool: Account<'info, StakePool>,
    pub authority: Signer<'info>,
}

pub fn accrue_reward(ctx: Context<AccrueReward>, deposit_amount: u64, fee_bps: u64) -> Result<()> {
    let fee_amount = deposit_amount
        .checked_mul(fee_bps)
        .and_then(|v| v.checked_div(10_000))
        .ok_or(ErrorCode::MathOverflow)?;
    let net_amount = deposit_amount.checked_sub(fee_amount).ok_or(ErrorCode::MathOverflow)?;
    ctx.accounts.stake_pool.total_balance = ctx
        .accounts
        .stake_pool
        .total_balance
        .checked_add(net_amount)
        .ok_or(ErrorCode::MathOverflow)?;
    Ok(())
}

#[account]
pub struct StakePool {
    pub total_balance: u64,
}

#[error_code]
pub enum ErrorCode {
    #[msg("Arithmetic overflow")]
    MathOverflow,
}
