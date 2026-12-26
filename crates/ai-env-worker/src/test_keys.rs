//! The unit tests' signing keys, made when the tests run.

use std::sync::OnceLock;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::keys::SigningKey;
use crate::mldsa::MlDsa65Key;

/// The seed of [`test_key`] number `n`: random up to its last byte, `n`, so two numbers are never one key.
pub(crate) fn key_seed(n: u8) -> [u8; 32] {
    static SEED: OnceLock<[u8; 32]> = OnceLock::new();
    let mut seed = *SEED.get_or_init(|| {
        let mut random = [0u8; 32];
        SystemRandom::new().fill(&mut random).expect("random bytes");
        random
    });
    seed[31] = n;
    seed
}

/// This process's test key number `n`: made at run time, the same for the same `n`.
pub(crate) fn test_key(n: u8) -> SigningKey {
    SigningKey::from_seed(&key_seed(n)).expect("a key")
}

/// The ML-DSA-65 key of the same seed.
pub(crate) fn test_mldsa_key(n: u8) -> MlDsa65Key {
    MlDsa65Key::from_seed(&key_seed(n)).expect("a key")
}

/// A worker's ring of ML-DSA-65 key 1, whose issuer is `mac`.
#[cfg(feature = "runtime")]
pub(crate) fn test_ring() -> crate::AgentRing {
    use crate::agent_lists::{key_entry, ACTIVE};
    crate::AgentRing::of(&[key_entry("mac", test_mldsa_key(1).public_key(), "2099-12-31T23:59:59Z", ACTIVE)]).expect("a ring")
}
