use anchor_lang::prelude::*;
use anchor_lang::solana_program::sysvar;
use anchor_lang::solana_program::sysvar::instructions::load_instruction_at_checked;

#[derive(Accounts)]
pub struct VerifyFlashLoan<'info> {
    pub borrower: Signer<'info>,
    /// CHECK: Verified strictly against the Solana Instructions sysvar ID
    #[account(address = sysvar::instructions::ID)]
    pub instructions_sysvar: AccountInfo<'info>,
}

pub fn verify_flash_loan(ctx: Context<VerifyFlashLoan>) -> Result<()> {
    let _ix = load_instruction_at_checked(0, &ctx.accounts.instructions_sysvar)?;
    Ok(())
}
