//! The owner's side of the agent tokens: keys made when the tests run, their ring entries, and tokens of them.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use ai_env_worker::agent_jwt::{assemble, signing_input, AgentClaims};
use ai_env_worker::agent_lists::{key_entry, AgentKeyEntry, ACTIVE};
use ai_env_worker::ai_env_source::scope::{DbEntry, LogsEntry, Scope, UrlEntry};
use ai_env_worker::mldsa::MlDsa65Key;
use ai_env_worker::AgentRing;

use super::fake_relay::RELAY_ID;

/// Where the wall clock of `common::builder`'s workers starts, unix seconds: 2027-01-15T08:00:00Z. A token is minted then.
pub const NOW: u64 = 1_800_000_000;
/// The end of an issuer's key.
pub const UNTIL: &str = "2027-10-29T23:59:59Z";
/// The label the tokens' agent has.
pub const AGENT: &str = "shop-agent";

/// One of the owner's Macs, with its key.
pub struct Issuer {
    pub key: MlDsa65Key,
    pub iss: String,
}

impl Issuer {
    /// With a new key.
    pub fn new(iss: &str) -> Issuer {
        Issuer { key: MlDsa65Key::generate().expect("a key"), iss: iss.into() }
    }

    /// Its public key's entry of a ring file.
    pub fn entry(&self, standing: &str) -> AgentKeyEntry {
        key_entry(&self.iss, self.key.public_key(), UNTIL, standing)
    }

    /// Its key's id.
    pub fn kid(&self) -> String {
        self.key.public_key().kid()
    }

    /// A new token for the fake relay, 24 h from [`NOW`], for every source and op; `change` changes its claims before
    /// they are signed.
    pub fn mint(&self, change: impl FnOnce(&mut AgentClaims)) -> String {
        static MINTED: AtomicU64 = AtomicU64::new(1);
        let mut claims = AgentClaims {
            iss: self.iss.clone(),
            sub: AGENT.into(),
            aud: RELAY_ID.into(),
            iat: NOW,
            exp: NOW + 86_400,
            ttl: 86_400,
            jti: format!("0199a1b2-0000-7000-8000-{:012x}", MINTED.fetch_add(1, Ordering::Relaxed)),
            scope: everything(),
        };
        change(&mut claims);
        let input = signing_input(&self.kid(), &claims).expect("claims a verifier reads");
        let signature = self.key.sign(input.as_bytes()).expect("signs");
        assemble(&input, &signature)
    }
}

/// Every source and op of every class, narrowed to nothing.
pub fn everything() -> Scope {
    let all = || ("*".to_string(), vec!["*".to_string()]);
    let ((source, ops), (logs, log_ops), (url, url_ops)) = (all(), all(), all());
    Scope {
        db: vec![DbEntry { source, ops, tables: None }],
        logs: vec![LogsEntry { source: logs, ops: log_ops, units: None, lookback_s: None, lines: None }],
        url: vec![UrlEntry { source: url, ops: url_ops, paths: None }],
    }
}

/// The issuer whose key the test workers' ring holds.
pub fn owner() -> &'static Issuer {
    static OWNER: OnceLock<Issuer> = OnceLock::new();
    OWNER.get_or_init(|| Issuer::new("mac"))
}

/// The test workers' ring: the owner's key.
pub fn ring() -> AgentRing {
    AgentRing::of(&[owner().entry(ACTIVE)]).expect("a ring")
}

/// The owner's token for everything, one for a whole test run.
pub fn good_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| owner().mint(|_| {}))
}
