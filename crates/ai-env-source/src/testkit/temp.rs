//! Values shaped like credentials, made when a test runs, so that no repository holds one: a test plants one and
//! checks that nothing shows it ([`echoes`]). Every call answers a new value; they are test values, never real keys.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher as _;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;

/// `n` random bytes, from the random keys of the standard library's hasher: this crate has no other random source.
#[must_use]
pub fn random_bytes(n: usize) -> Vec<u8> {
    let state = RandomState::new();
    (0..n.div_ceil(8)).flat_map(|i| state.hash_one(i).to_ne_bytes()).take(n).collect()
}

/// `n` random characters out of `from`.
fn random_of(from: impl Iterator<Item = u8>, n: usize) -> String {
    let from: Vec<u8> = from.collect();
    random_bytes(n).iter().map(|b| char::from(from[usize::from(*b) % from.len()])).collect()
}

/// `n` random letters and digits.
#[must_use]
pub fn random_alnum(n: usize) -> String {
    random_of((b'A'..=b'Z').chain(b'a'..=b'z').chain(b'0'..=b'9'), n)
}

/// `n` random lower-case hex digits.
#[must_use]
pub fn random_hex(n: usize) -> String {
    random_of((b'0'..=b'9').chain(b'a'..=b'f'), n)
}

/// A random word, 12 lower-case letters: a name, or a piece of a password with special characters around it.
#[must_use]
pub fn random_word() -> String {
    random_of(b'a'..=b'z', 12)
}

/// A secret of no vendor's shape: `label`, a dash and 24 random letters and digits.
#[must_use]
pub fn temp_secret(label: &str) -> String {
    format!("{label}-{}", random_alnum(24))
}

/// The shape of a JWT, its three segments of these lengths: the start of an encoded JSON header, then random
/// base64url characters.
#[must_use]
pub fn jwt_of_lens([header, claims, signature]: [usize; 3]) -> String {
    let first = |bytes: &[u8], n: usize| URL_SAFE_NO_PAD.encode(bytes)[..n].to_string();
    let json = format!(r#"{{"kid":"{}"}}"#, random_alnum(header));
    format!("{}.{}.{}", first(json.as_bytes(), header), first(&random_bytes(claims), claims), first(&random_bytes(signature), signature))
}

/// A PEM block of `der` under `label`, 64 characters a line.
#[must_use]
pub fn pem_block(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let lines: String = body.as_bytes().chunks(64).map(|line| format!("{}\n", String::from_utf8_lossy(line))).collect();
    format!("-----BEGIN {label}-----\n{lines}-----END {label}-----\n")
}

/// A URL with a user and a password; `rest` is what follows the `@` (host, path, query).
#[must_use]
pub fn db_url(scheme: &str, user: &str, password: &str, rest: &str) -> String {
    format!("{scheme}://{user}:{password}@{rest}")
}

/// Whether `text` holds any eight characters in a row of `secret` (all of a shorter one): a value cut or masked
/// in part still counts.
///
/// # Panics
/// When `secret` is empty or not ASCII: a check for it would prove nothing.
#[must_use]
pub fn echoes(text: &str, secret: &str) -> bool {
    assert!(!secret.is_empty() && secret.is_ascii(), "a value of these helpers");
    let end = secret.len().max(8) - 8;
    (0..=end).any(|at| text.contains(&secret[at..secret.len().min(at + 8)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_values_have_their_shapes_and_echoes_sees_a_cut_one() {
        assert!((0..100).all(|n| random_bytes(n).len() == n && random_alnum(n).len() == n));
        assert_ne!(random_bytes(16), random_bytes(16));
        assert!(random_hex(200).bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(random_word().bytes().all(|b| b.is_ascii_lowercase()));
        for lens in [[20, 20, 20], [8, 3, 2], [3, 0, 1]] {
            let jwt = jwt_of_lens(lens);
            assert!(jwt.starts_with("eyJ") && jwt.split('.').map(str::len).eq(lens), "{jwt}");
        }
        let block = pem_block("TEST KEY", &random_bytes(100));
        let lines: Vec<_> = block.lines().map(str::len).collect();
        assert_eq!(lines, ["-----BEGIN TEST KEY-----".len(), 64, 64, 8, "-----END TEST KEY-----".len()], "{block}");

        let secret = temp_secret("pw");
        assert!(secret.starts_with("pw-") && secret.len() == 27, "{secret}");
        let url = db_url("scheme", "reader", &secret, "db.example.com/app");
        let parts = url.strip_prefix("scheme://").and_then(|rest| rest.split_once('@'));
        assert_eq!(parts, Some((format!("reader:{secret}").as_str(), "db.example.com/app")), "{url}");
        assert!(echoes(&format!("cut {}", &secret[10..18]), &secret) && echoes(&format!("cut {}", &secret[19..]), &secret));
        assert!(!echoes(&format!("cut {}", &secret[10..17]), &secret) && !echoes("", &secret));
        assert!(echoes("a short one", "short") && !echoes("a shor", "short"));
    }
}
