use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct TransferPoints<'info> {
    #[account(mut, constraint = source_user.key() != destination_user.key())]
    pub source_user: Account<'info, UserLedger>,
    #[account(mut)]
    pub destination_user: Account<'info, UserLedger>,
    pub authority: Signer<'info>,
}

pub fn transfer_points(ctx: Context<TransferPoints>, delta: u64) -> Result<()> {
    ctx.accounts.source_user.points = ctx.accounts.source_user.points.checked_sub(delta).unwrap();
    ctx.accounts.destination_user.points = ctx.accounts.destination_user.points.checked_add(delta).unwrap();
    Ok(())
}

#[account]
pub struct UserLedger {
    pub points: u64,
}
