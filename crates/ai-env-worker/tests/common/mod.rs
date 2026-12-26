//! The worker's integration harness (§WM-worker-mac.8.2): the owner's keys and tokens (`agent_tokens`), the test PKI
//! (`certs`), the scripted relay (`fake_relay`), the testkit's sources (`sources`), and a worker wired to them.
#![allow(dead_code)]

pub mod agent_tokens;
pub mod certs;
pub mod fake_relay;
pub mod sources;

use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use ai_env_worker::keys::SigningKey;
use ai_env_worker::mldsa::MlDsa65Key;
use ai_env_worker::signer::{FileSigner, Signer};
use ai_env_worker::{RelayEndpoint, Tuning, WorkerBuilder};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tokio::time::Instant;

/// Short timings: a test's waits are milliseconds.
pub fn quick() -> Tuning {
    Tuning {
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(2),
        keepalive_interval: Duration::from_secs(15),
        keepalive_timeout: Duration::from_secs(10),
        idle_timeout: Duration::from_secs(30),
        backoff_min: Duration::from_millis(50),
        backoff_max: Duration::from_millis(400),
        reset_after: Duration::from_millis(500),
        refused_floor: Duration::from_millis(300),
        sleep_jump: Duration::from_secs(30),
        tick: Duration::from_millis(50),
    }
}

/// The seed of [`test_key`] number `n`: random up to its last byte, `n`, so two numbers are never one key.
fn key_seed(n: u8) -> [u8; 32] {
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
pub fn test_key(n: u8) -> SigningKey {
    SigningKey::from_seed(&key_seed(n)).expect("a key")
}

/// The ML-DSA-65 key of the same seed.
pub fn test_mldsa_key(n: u8) -> MlDsa65Key {
    MlDsa65Key::from_seed(&key_seed(n)).expect("a key")
}

/// The worker's key: key 1.
pub fn key() -> SigningKey {
    test_key(1)
}

pub fn signer() -> Arc<dyn Signer> {
    Arc::new(FileSigner::from_key(key()))
}

/// An endpoint to the fake over its duplex dialer, pinning CA A, for `ai-env-relay`.
pub fn endpoint(relay: &fake_relay::FakeRelay) -> RelayEndpoint {
    RelayEndpoint::new("ai-env-relay:443")
        .expect("an address")
        .ca_pem(&certs::pki().ca_a)
        .expect("CA A")
        .server_name("ai-env-relay")
        .expect("a name")
        .expect_relay_id("relay-test")
        .expect("an id")
        .dialer(relay.dialer())
}

/// A builder for `worker-a` against the fake, with the owner's ring, short timings and a wall clock that starts at
/// [`agent_tokens::NOW`] in step with tokio's: the real one runs on while a paused clock stands, and the worker would take
/// that for a sleep (WM-R17).
pub fn builder(relay: &fake_relay::FakeRelay) -> WorkerBuilder {
    let start = Instant::now();
    let wall = Arc::new(move || SystemTime::UNIX_EPOCH + Duration::from_secs(agent_tokens::NOW) + start.elapsed());
    let builder = ai_env_worker::Worker::builder().worker_id("worker-a").relay(endpoint(relay)).signer(signer());
    builder.agent_ring(agent_tokens::ring()).tuning(quick()).wall_clock(wall)
}
