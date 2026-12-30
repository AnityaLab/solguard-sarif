use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct BatchTouch<'info> {
    pub operator: Signer<'info>,
}

pub fn batch_touch(ctx: Context<BatchTouch>) -> Result<()> {
    for acc in ctx.remaining_accounts.iter() {
        require_keys_eq!(*acc.owner, crate::ID);
        let mut data = acc.try_borrow_mut_data()?;
        if !data.is_empty() {
            data[0] = 1;
        }
    }
    Ok(())
}
