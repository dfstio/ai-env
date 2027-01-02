//! The ai-env relay (plans/s13-contracts.md §R-relay): the always-on gRPC rendezvous between data-source
//! workers (the public face, `WorkerTunnel`) and MicroVM agents (the private face, `Relay`).
//!
//! Workers dial in over TLS 1.3 with a client certificate, prove a whitelisted key and push their catalog;
//! VM agents list the catalog and call sources with a session token the Mac minted and an agent token its owner minted:
//! the first brings a chat here, the second says what it may reach. The relay reads its whitelist, token signers, grants,
//! certificate, access list, agent key and revoked agent tokens from a live directory I's reload fills, and fails
//! closed whenever they are missing or stale. Who may knock at a port at all stands in its settings ([`net`]). It forwards an agent token to the worker of its call and no other token, and
//! logs ids and hashes only.
//!
//! LD-I2: the relay calls nobody, and it holds no credential of AWS. The one exception is its messenger
//! ([`messenger`]), if the config has one: agents write to each other through a third face on a port of its own, and that
//! part calls two services of AWS, one S3 bucket and one DynamoDB table, with short-lived keys that can delete and list
//! nothing. Nothing else in this process sees those keys, and the relay's own files still come from root's reload.
#![forbid(unsafe_code)]

pub mod calls;
pub mod config;
pub mod files;
pub mod handshake;
pub mod limits;
pub mod lists;
pub mod messenger;
pub mod net;
pub mod notify;
pub mod private;
pub mod registry;
pub mod reqlog;
pub mod serve;
pub mod session;
pub mod tls;
pub mod tunnel;

pub use config::{Config, Limits};
pub use serve::{Clock, Deps, RelayApp, RelayError, SystemClock};
pub use tls::{Face, PeerInfo, Peered};

/// The relay's own version: `--version`, the status line, the artifact I builds.
pub const RELAY_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The run-time CA and leaves of the integration tests (`tests/common/certs.rs`), for the unit tests too.
#[cfg(test)]
#[path = "../tests/common/certs.rs"]
mod test_certs;

/// The integration tests' keys (`tests/common/keys.rs`), for the unit tests too.
#[cfg(test)]
#[path = "../tests/common/keys.rs"]
mod test_keys;

/// The stand-ins for S3 and DynamoDB (`tests/common/aws.rs`), for the unit tests too.
#[cfg(test)]
#[path = "../tests/common/aws.rs"]
mod test_aws;
