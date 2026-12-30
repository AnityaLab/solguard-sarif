use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, TransferChecked};

#[derive(Accounts)]
pub struct DepositToken2022<'info> {
    #[account(mut)]
    pub ledger: Account<'info, UserDepositLedger>,
    #[account(mut, constraint = user_ata.key() != vault_ata.key())]
    pub user_ata: InterfaceAccount<'info, TokenAccount>,
    #[account(mut)]
    pub vault_ata: InterfaceAccount<'info, TokenAccount>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub user: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn deposit_token2022(ctx: Context<DepositToken2022>, qty: u64) -> Result<()> {
    let pre_balance = ctx.accounts.vault_ata.amount;
    let cpi_ctx = CpiContext::new(
        ctx.accounts.token_program.to_account_info(),
        TransferChecked {
            from: ctx.accounts.user_ata.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            to: ctx.accounts.vault_ata.to_account_info(),
            authority: ctx.accounts.user.to_account_info(),
        },
    );
    token_interface::transfer_checked(cpi_ctx, qty, ctx.accounts.mint.decimals)?;
    ctx.accounts.vault_ata.reload()?;
    let received = ctx.accounts.vault_ata.amount.checked_sub(pre_balance).unwrap();
    ctx.accounts.ledger.deposited = ctx.accounts.ledger.deposited.checked_add(received).unwrap();
    Ok(())
}

#[account]
pub struct UserDepositLedger {
    pub deposited: u64,
}
