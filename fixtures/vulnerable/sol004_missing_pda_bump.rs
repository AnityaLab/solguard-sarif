use anchor_lang::prelude::*;

#[derive(Accounts)]
#[instruction(user_bump: u8)]
pub struct InitEscrow<'info> {
    #[account(
        init,
        payer = payer,
        space = 8 + 32 + 1,
        seeds = [b"escrow", payer.key().as_ref()],
        bump = user_bump
    )]
    pub escrow: Account<'info, EscrowState>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[account]
pub struct EscrowState {
    pub owner: Pubkey,
    pub bump: u8,
}
