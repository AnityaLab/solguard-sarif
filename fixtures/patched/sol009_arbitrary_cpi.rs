use anchor_lang::prelude::*;
use anchor_lang::solana_program::{instruction::Instruction, program::invoke};

#[derive(Accounts)]
pub struct ForwardCpi<'info> {
    pub signer: Signer<'info>,
    /// CHECK: Verified strictly against spl_token::ID before invoke
    pub target_program: AccountInfo<'info>,
}

pub fn forward_cpi(ctx: Context<ForwardCpi>, data: Vec<u8>) -> Result<()> {
    require_keys_eq!(ctx.accounts.target_program.key(), spl_token::ID);
    let ix = Instruction {
        program_id: spl_token::ID,
        accounts: vec![],
        data,
    };
    invoke(&ix, &[ctx.accounts.target_program.to_account_info()])?;
    Ok(())
}
