//! Agent tokens for tests, made when they run: their shape and claims are right, their signature is filler, since nothing on the
//! Mac or in the VM verifies one. Shared by the unit tests (`bridge::relay::vm_env`) and the shim's test files.
#![allow(dead_code)] // each user takes its own part of it
use ai_env_worker::agent_jwt::{assemble, signing_input, AgentClaims};
use ai_env_worker::ai_env_source::scope::{Scope, UrlEntry};

/// A token whose scope holds op `op` of each of `sources`, an hour long, that ends at `exp` (unix seconds); `fill` sets its id and
/// its signature.
pub fn agent_token_at(sources: &[&str], op: &str, exp: u64, fill: u8) -> String {
    let url = sources.iter().map(|s| UrlEntry { source: (*s).into(), ops: vec![op.into()], paths: None }).collect();
    let claims = AgentClaims {
        iss: "mac".into(),
        sub: "research".into(),
        aud: "relay-test".into(),
        iat: exp - 3_600,
        exp,
        ttl: 3_600,
        jti: format!("0199a1b2-0000-7000-8000-0000000000{fill:02x}"),
        scope: Scope { url, ..Scope::default() },
    };
    assemble(&signing_input(&"k".repeat(43), &claims).expect("a signing input"), &[fill; 3_309])
}

/// A messenger token of the agent `sub`, as whole as [`agent_token_at`]'s.
#[cfg(feature = "bridge")]
pub fn messenger_token(sub: &str, fill: u8) -> String {
    use ai_env_messenger::{limits::TOKEN_TTL_S, token};
    let claims = token::Claims {
        iss: "mac".into(),
        sub: sub.into(),
        aud: token::audience("relay-test"),
        iat: 1_800_000_000,
        exp: 1_800_000_000 + TOKEN_TTL_S,
        ttl: TOKEN_TTL_S,
        jti: format!("0199a1b2-0000-7000-8000-0000000000{fill:02x}"),
        per_hour: 5,
        to: vec!["somebody".into()],
    };
    token::assemble(&token::signing_input(&"k".repeat(43), &claims).expect("a signing input"), &[fill; 3_309])
}

/// [`agent_token_at`] for one source, ending in `ends_in` seconds.
pub fn agent_token(source: &str, op: &str, ends_in: i64, fill: u8) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a clock past 1970").as_secs();
    agent_token_at(&[source], op, now.checked_add_signed(ends_in).expect("a time"), fill)
}
