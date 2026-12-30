use anchor_lang::prelude::*;
use anchor_lang::solana_program::{instruction::Instruction, program::invoke};

#[derive(Accounts)]
pub struct ForwardCpi<'info> {
    pub signer: Signer<'info>,
    /// CHECK: Arbitrary external target program not verified
    pub target_program: AccountInfo<'info>,
}

pub fn forward_cpi(ctx: Context<ForwardCpi>, data: Vec<u8>) -> Result<()> {
    let ix = Instruction {
        program_id: ctx.accounts.target_program.key(),
        accounts: vec![],
        data,
    };
    invoke(&ix, &[ctx.accounts.target_program.to_account_info()])?;
    Ok(())
}
