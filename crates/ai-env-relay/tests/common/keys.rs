//! The test keys, made when the tests run. Also compiled into the crate's unit tests (`src/lib.rs`, `#[path]`).

use std::sync::OnceLock;

use ai_env_worker::keys::SigningKey;
use ai_env_worker::mldsa::MlDsa65Key;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

/// This process's key seed number `n`: random up to its last byte, `n`, so two numbers are never one key.
pub fn key_seed(n: u8) -> [u8; 32] {
    static SEED: OnceLock<[u8; 32]> = OnceLock::new();
    let mut seed = *SEED.get_or_init(|| {
        let mut random = [0u8; 32];
        SystemRandom::new().fill(&mut random).unwrap();
        random
    });
    seed[31] = n;
    seed
}

/// This process's test key number `n`: made at run time, the same for the same `n`.
pub fn test_key(n: u8) -> SigningKey {
    SigningKey::from_seed(&key_seed(n)).unwrap()
}

/// Its ML-DSA-65 key number `n`, the same way.
pub fn test_mldsa_key(n: u8) -> MlDsa65Key {
    MlDsa65Key::from_seed(&key_seed(n)).unwrap()
}
