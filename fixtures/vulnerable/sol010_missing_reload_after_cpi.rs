use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

#[derive(Accounts)]
pub struct DepositAndCheck<'info> {
    #[account(mut, constraint = user_token.key() != vault_token.key())]
    pub user_token: Account<'info, TokenAccount>,
    #[account(mut)]
    pub vault_token: Account<'info, TokenAccount>,
    pub user: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

pub fn deposit_and_check(ctx: Context<DepositAndCheck>, qty: u64) -> Result<()> {
    let cpi_ctx = CpiContext::new(
        ctx.accounts.token_program.to_account_info(),
        Transfer {
            from: ctx.accounts.user_token.to_account_info(),
            to: ctx.accounts.vault_token.to_account_info(),
            authority: ctx.accounts.user.to_account_info(),
        },
    );
    token::transfer(cpi_ctx, qty)?;
    // Stale read: vault_token was mutated via CPI without calling reload()
    msg!("Post-CPI vault balance: {}", ctx.accounts.vault_token.amount);
    Ok(())
}
