use anchor_lang::prelude::*;
use anchor_lang::solana_program::program_pack::Pack;
use spl_token::state::Account as SplTokenAccount;

#[derive(Accounts)]
pub struct WithdrawRaw<'info> {
    /// CHECK: Verified explicitly against spl_token::ID before unpacking
    pub raw_token_account: AccountInfo<'info>,
    pub signer: Signer<'info>,
}

pub fn withdraw_raw(ctx: Context<WithdrawRaw>) -> Result<()> {
    require_keys_eq!(*ctx.accounts.raw_token_account.owner, spl_token::ID);
    let token_state = SplTokenAccount::unpack(&ctx.accounts.raw_token_account.data.borrow())?;
    require_keys_eq!(token_state.owner, ctx.accounts.signer.key());
    Ok(())
}
