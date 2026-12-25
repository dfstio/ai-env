//! The relay's test harness (§R-relay.7): an in-process relay over `tokio::io::duplex` (`rig`), a scripted
//! worker (`worker`), a manual wall clock (`clock`) and a run-time CA (`certs`). Every key, token and certificate
//! is made at run time; every name is generic (`example.alpha`, `worker-a`, `mac`).
//!
//! The keys (`keys`), by number: workers A 1 (`worker-a`, `example.alpha*`), B 2 (`worker-b`, `example.beta*`) and
//! C 5 (`worker-c`, `example.gamma*`); the token signer `mac` 7. The lists are rendered with
//! W/M's `policy::render_*` and every token is minted with W/M's `session::mint_for`.
#![allow(dead_code)]

pub mod certs;
pub mod clock;
pub mod keys;
pub mod rig;
pub mod worker;
