//! The relay's test harness (§R-relay.7): an in-process relay over `tokio::io::duplex` (`rig`), a scripted
//! worker (`worker`), a manual wall clock (`clock`) and a run-time CA (`certs`). Every key, token and certificate
//! is made at run time; every name is generic (`example.alpha`, `worker-a`, `mac`).
//!
//! The keys (`keys`), by number: workers A 1 (`worker-a`, `example.alpha*`), B 2 (`worker-b`, `example.beta*`) and
//! C 5 (`worker-c`, `example.gamma*`); the token signer `mac` 7; the agent key 20, an ML-DSA-65 one. The lists are
//! rendered with W/M's `policy::render_*` and `agent_lists::render_*`, every session token is minted with W/M's
//! `session::mint_for`, every agent token made with its `agent_jwt::signing_input` and `assemble`.
//!
//! The messenger's end-to-end tests have the stand-ins for S3 and DynamoDB (`aws`) and a relay around them with agents that
//! speak to it over real TLS (`post`).
#![allow(dead_code)]

pub mod aws;
pub mod certs;
pub mod clock;
pub mod keys;
pub mod logs;
pub mod post;
pub mod rig;
pub mod worker;
