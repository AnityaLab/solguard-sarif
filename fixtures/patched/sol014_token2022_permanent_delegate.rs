use anchor_lang::prelude::*;
use anchor_spl::token_2022::spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, StateWithExtensions};
use anchor_spl::token_2022::spl_token_2022::state::Mint as SplMint2022;
use anchor_spl::token_interface::{Mint, TokenInterface};

#[derive(Accounts)]
pub struct RegisterVaultMint<'info> {
    #[account(init, payer = admin, space = 8 + 32, seeds = [b"vault", mint.key().as_ref()], bump)]
    pub vault: Account<'info, RegisteredMint>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}

pub fn register_vault_mint(ctx: Context<RegisterVaultMint>) -> Result<()> {
    let mint_info = ctx.accounts.mint.to_account_info();
    let mint_data = mint_info.try_borrow_data()?;
    let state = StateWithExtensions::<SplMint2022>::unpack(&mint_data)?;
    for ext in state.get_extension_types()? {
        require!(ext != ExtensionType::PermanentDelegate, ErrorCode::UnsupportedExtension);
        require!(ext != ExtensionType::MintCloseAuthority, ErrorCode::UnsupportedExtension);
    }
    ctx.accounts.vault.mint = ctx.accounts.mint.key();
    Ok(())
}

#[account]
pub struct RegisteredMint {
    pub mint: Pubkey,
}

#[error_code]
pub enum ErrorCode {
    #[msg("Unsupported Token-2022 mint extension")]
    UnsupportedExtension,
}
