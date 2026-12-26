//! Values that look like credentials, made when a test runs: no token, key,
//! password or URL holding one is committed, and none is written in pieces to
//! pass for something else.
//!
//! Most functions return a new value at each call. [`setup_token`],
//! [`aws_key`] and [`key_seed`] keep one random body for the whole test
//! process, so a tail (or a number) names the same value wherever a test binary
//! asks for it.
//!
//! src/lib.rs includes this file for the unit tests (`crate::temp_values`); an
//! integration test binary declares it once, in tests/common/mod.rs or with a
//! `#[path]` of its own.
#![allow(dead_code)]

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use std::sync::OnceLock;

/// `n` random bytes.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    getrandom::fill(&mut out).expect("the random source");
    out
}

/// `n` random characters out of `from`.
fn random_of(from: impl Iterator<Item = u8>, n: usize) -> String {
    let from: Vec<u8> = from.collect();
    random_bytes(n).iter().map(|b| char::from(from[usize::from(*b) % from.len()])).collect()
}

/// `n` random letters and digits.
pub fn random_alnum(n: usize) -> String {
    random_of((b'A'..=b'Z').chain(b'a'..=b'z').chain(b'0'..=b'9'), n)
}

/// `n` random lower-case hex digits.
pub fn random_hex(n: usize) -> String {
    random_of((b'0'..=b'9').chain(b'a'..=b'f'), n)
}

/// A random word, 12 lower-case letters: a piece of a password with special
/// characters around it, or a pattern of a tripwires.txt.
pub fn random_word() -> String {
    random_of(b'a'..=b'z', 12)
}

/// `N` random words, each its own.
pub fn random_words<const N: usize>() -> [String; N] {
    std::array::from_fn(|_| random_word())
}

/// A secret of no vendor's shape: `label`, a dash and 24 random characters.
pub fn temp_secret(label: &str) -> String {
    format!("{label}-{}", random_alnum(24))
}

/// A random UUID (version 4).
pub fn random_uuid() -> String {
    let bytes: [u8; 16] = random_bytes(16).try_into().expect("16 bytes");
    uuid::Builder::from_random_bytes(bytes).into_uuid().to_string()
}

// ---- Anthropic tokens --------------------------------------------------------

/// `n` random characters of a token's body. From six on, one is an `_` and one
/// a `-`, never at an end: both belong to a token, so code that stops at either
/// fails here.
fn token_body(n: usize) -> String {
    let mut body = random_alnum(n).into_bytes();
    if n >= 6 {
        body[n / 3] = b'_';
        body[2 * n / 3] = b'-';
    }
    String::from_utf8(body).expect("ASCII")
}

/// A new `sk-ant-<kind>-` token with `n` random characters after its prefix:
/// `oat01` is a setup-token's kind, `api03` an API key's.
pub fn anthropic_token(kind: &str, n: usize) -> String {
    format!("sk-ant-{kind}-{}", token_body(n))
}

/// This process's setup-token ending in `tail`: the prefix, 80 random
/// characters, `tail`. The fake claude picks what it does by the tail.
pub fn setup_token(tail: &str) -> String {
    static HEAD: OnceLock<String> = OnceLock::new();
    format!("{}{tail}", HEAD.get_or_init(|| anthropic_token("oat01", 80)))
}

/// What of an Anthropic token must never show: all of it after `sk-ant-<kind>-`.
pub fn random_part(token: &str) -> &str {
    let body = token.strip_prefix("sk-ant-").and_then(|rest| rest.split_once('-'));
    body.expect("an Anthropic token").1
}

// ---- AWS keys ----------------------------------------------------------------

/// `n` random characters of an AWS key id.
fn key_id_body(n: usize) -> String {
    random_of((b'A'..=b'Z').chain(b'2'..=b'7'), n)
}

/// A new long-term access key id: `AKIA` and 16 characters.
pub fn aws_key_id() -> String {
    format!("AKIA{}", key_id_body(16))
}

/// A new temporary (STS) key id: `ASIA` and 16 characters.
pub fn sts_key_id() -> String {
    format!("ASIA{}", key_id_body(16))
}

/// A new secret access key: 40 characters, a `/` and a `+` among them.
pub fn aws_secret() -> String {
    let mut secret = random_alnum(40).into_bytes();
    secret[13] = b'/';
    secret[26] = b'+';
    String::from_utf8(secret).expect("ASCII")
}

/// An access key: its id and its secret.
#[derive(Clone)]
pub struct AwsKey {
    pub id: String,
    pub secret: String,
}

/// This process's access key named `tail` (four of `0-9 A-Z`): both parts are
/// random up to their last four characters, `tail` in the id and its lower case
/// in the secret.
pub fn aws_key(tail: &str) -> AwsKey {
    static BASE: OnceLock<AwsKey> = OnceLock::new();
    assert!(tail.len() == 4 && tail.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase()), "a tail is four of 0-9 A-Z: {tail:?}");
    let base = BASE.get_or_init(|| AwsKey { id: aws_key_id(), secret: aws_secret() });
    AwsKey { id: format!("{}{tail}", &base.id[..16]), secret: format!("{}{}", &base.secret[..36], tail.to_ascii_lowercase()) }
}

// ---- other vendors' tokens, JWT and PEM ----------------------------------------

/// A new GitHub personal access token: `ghp_` and 36 characters.
pub fn github_token() -> String {
    format!("ghp_{}", random_alnum(36))
}

/// A new Slack bot token.
pub fn slack_token() -> String {
    format!("xoxb-{}-{}", random_of(b'0'..=b'9', 12), random_alnum(24))
}

/// A JWT of the JSON texts `header` and `claims` with a random 64-byte signature.
pub fn jwt(header: &str, claims: &str) -> String {
    let part = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    format!("{}.{}.{}", part(header.as_bytes()), part(claims.as_bytes()), part(&random_bytes(64)))
}

/// A new JWT: a header naming its algorithm, a random subject.
pub fn temp_jwt() -> String {
    jwt(r#"{"alg":"RS256","typ":"JWT"}"#, &format!(r#"{{"sub":"{}"}}"#, random_word()))
}

/// The first `n` characters of an encrypted token's shape (a JWE, as the
/// MicroVM endpoint's tokens are): one unbroken run that starts as any encoded
/// JSON header does.
pub fn jwe_of_len(n: usize) -> String {
    let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"kid":"{}"}}"#, random_alnum(n)));
    header[..n].to_string()
}

/// A new relay session token: `v1.`, its claims, its signature.
pub fn relay_token() -> String {
    let claims = format!(r#"{{"kid":"{}"}}"#, random_word());
    format!("v1.{}.{}", URL_SAFE_NO_PAD.encode(claims), URL_SAFE_NO_PAD.encode(random_bytes(64)))
}

/// The PEM label of a PKCS#8 key.
pub const KEY_LABEL: &str = "PRIVATE KEY";

/// A PEM block of `der` under `label`, 64 characters a line.
pub fn pem_block(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let lines: String = body.as_bytes().chunks(64).map(|line| format!("{}\n", String::from_utf8_lossy(line))).collect();
    format!("-----BEGIN {label}-----\n{lines}-----END {label}-----\n")
}

// ---- URLs with a password ------------------------------------------------------

/// A URL with a user and a password; `rest` is what follows the `@` (host,
/// path, query). The one place a test builds such a URL.
pub fn db_url(scheme: &str, user: &str, password: &str, rest: &str) -> String {
    format!("{scheme}://{user}:{password}@{rest}")
}

// ---- looking for a value where it must not be ------------------------------------

/// Whether `text` holds any eight characters in a row of `secret` (all of a
/// shorter one): a value cut or masked in part still counts. Pass the random
/// part alone when a prefix may show ([`random_part`], a key id from its fifth
/// character).
pub fn echoes(text: &str, secret: &str) -> bool {
    assert!(!secret.is_empty() && secret.is_ascii(), "a value of these helpers");
    let end = secret.len().max(8) - 8;
    (0..=end).any(|at| text.contains(&secret[at..secret.len().min(at + 8)]))
}

// ---- signing keys ------------------------------------------------------------------

/// This process's key seed number `n`: random up to its last byte, `n`, so two
/// numbers are never one key.
pub fn key_seed(n: u8) -> [u8; 32] {
    static SEED: OnceLock<[u8; 32]> = OnceLock::new();
    let mut seed = *SEED.get_or_init(|| random_bytes(32).try_into().expect("32 bytes"));
    seed[31] = n;
    seed
}

/// This process's ML-DSA-65 key number `n`, made of [`key_seed`]`(n)`.
pub fn test_mldsa_key(n: u8) -> ai_env_worker::mldsa::MlDsa65Key {
    ai_env_worker::mldsa::MlDsa65Key::from_seed(&key_seed(n)).expect("a seed makes a key")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_values_have_their_shapes_and_echoes_sees_a_cut_one() {
        let token = setup_token("tail");
        assert!(token == setup_token("tail") && token.ends_with("tail") && random_part(&token).len() == 84);
        assert_ne!(anthropic_token("api03", 24), anthropic_token("api03", 24));
        assert!((1..200).all(|n| jwe_of_len(n).len() == n && random_part(&anthropic_token("oat01", n)).len() == n));
        let (a, b) = (aws_key("AB12"), aws_key("CD34"));
        assert!(a.id.len() == 20 && a.secret.len() == 40 && a.id[..16] == b.id[..16] && a.secret.ends_with("ab12"));
        assert!(pem_block(KEY_LABEL, &random_bytes(100)).lines().all(|line| line.len() <= 64));

        let secret = aws_secret();
        assert!(echoes(&format!("cut {}", &secret[20..28]), &secret) && echoes(&format!("cut {}", &secret[32..]), &secret));
        assert!(!echoes(&format!("cut {}", &secret[20..27]), &secret) && !echoes("", &secret));
        assert!(echoes("a short one", "short") && !echoes("a shor", "short"));
    }
}
