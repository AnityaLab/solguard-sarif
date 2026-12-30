// Safe pattern: load deployer keypair path from environment variable at runtime.
use std::env;

pub fn load_keypair_path() -> Result<String, env::VarError> {
    env::var("SOLANA_KEYPAIR_PATH")
}

pub const ZERO_BUFFER_PLACEHOLDER: [u8; 64] = [0u8; 64];
