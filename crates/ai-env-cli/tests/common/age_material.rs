//! Age material for the tests, made when they run: no key, recipient,
//! identity or age file is committed. tests/cli.rs includes this file, so do
//! the tests that seed a keystore key with the fake age (through
//! common/green_world.rs, tests/infra/common.rs or a `#[path]` of their own),
//! and src/lib.rs for the unit tests.
//!
//! Nothing here is a real key. ai-env decodes a recipient without any curve
//! arithmetic and the shimmed age (tests/cli.rs) checks nothing, so random
//! bytes of each kind's size stand in for keys, shares and payloads. The tags
//! follow age v1.4.0's `tag/tag.go` and are computed here with sha2 and hkdf,
//! not with ai-env-age, whose own tests pin them (known answers, and the tags
//! the real age writes).
#![allow(dead_code)]

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use sha2::{Digest as _, Sha256};

/// `n` random bytes.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    getrandom::fill(&mut out).expect("the random source");
    out
}

/// Unpadded standard base64, as age writes stanza args, bodies and the MAC.
pub fn b64(bytes: &[u8]) -> String {
    STANDARD_NO_PAD.encode(bytes)
}

// ---- recipients and identities --------------------------------------------

/// The BIP 173 alphabet, a public constant (ai-env-age's src/recipient.rs has
/// it too), not a key.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [0x3B6A_57B2, 0x2650_8E6D, 0x1EA1_19FA, 0x3D42_33DD, 0x2A14_62B3];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01FF_FFFF) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// `data` under `hrp` in bech32 (BIP 173), lower case and without the
/// 90-character limit, as age encodes recipients: `bech32("age1tag", &point)`
/// is an `age1tag1…` one.
pub fn bech32(hrp: &str, data: &[u8]) -> String {
    let mut five = Vec::with_capacity(data.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &byte in data {
        acc = ((acc << 8) | u32::from(byte)) & 0xFFF;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            five.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        five.push(((acc << (5 - bits)) & 31) as u8);
    }
    let expanded = hrp.bytes().map(|b| b >> 5).chain([0]).chain(hrp.bytes().map(|b| b & 31));
    let check = polymod(expanded.chain(five.iter().copied()).chain([0u8; 6])) ^ 1;
    let checksum = (0..6).map(|i| ((check >> (5 * (5 - i))) & 31) as u8);
    let body: String = five.iter().copied().chain(checksum).map(|v| char::from(CHARSET[usize::from(v)])).collect();
    format!("{hrp}1{body}")
}

/// A stand-in compressed P-256 point: 0x02 or 0x03, then 32 random bytes (on
/// the curve or not: nothing here needs it to be).
pub fn stand_in_point() -> [u8; 33] {
    let random = random_bytes(33);
    let mut point = [0u8; 33];
    point[0] = 0x02 | (random[0] & 1);
    point[1..].copy_from_slice(&random[1..]);
    point
}

/// The `age1tag1…` recipient of `point`.
pub fn tag_recipient(point: &[u8; 33]) -> String {
    bech32("age1tag", point)
}

/// A stand-in native X25519 recipient (`age1…`, 32 random bytes).
pub fn x25519_recipient() -> String {
    bech32("age", &random_bytes(32))
}

/// A stand-in native post-quantum recipient (`age1pq1…`, 1216 random bytes:
/// an ML-KEM-768 and an X25519 key, as age-keygen 1.4.0 derives them).
pub fn pq_recipient() -> String {
    bech32("age1pq", &random_bytes(1216))
}

/// A stand-in `--pq` enclave key ([`hybrid_key`]).
pub fn stand_in_hybrid() -> (Vec<u8>, [u8; 33]) {
    hybrid_key(&random_bytes(1184), &stand_in_share())
}

/// An age-plugin-se `--pq` key of an ML-KEM-768 key (1184 bytes) and an
/// uncompressed P-256 point (65): the 1249 bytes its `age1tagpq1…` recipient
/// encodes, and the compressed point its `age1tag1…` one does.
pub fn hybrid_key(ml_kem: &[u8], uncompressed: &[u8]) -> (Vec<u8>, [u8; 33]) {
    assert_eq!((ml_kem.len(), uncompressed.len()), (1184, 65), "the halves' sizes");
    let mut point = [0u8; 33];
    point[0] = 0x02 | (uncompressed[64] & 1);
    point[1..].copy_from_slice(&uncompressed[1..33]);
    ([ml_kem, uncompressed].concat(), point)
}

/// The `age1tagpq1…` recipient of a [`hybrid_key`]'s 1249 bytes.
pub fn hybrid_recipient(key: &[u8]) -> String {
    bech32("age1tagpq", key)
}

/// A stand-in tagged post-quantum recipient.
pub fn tagpq_recipient() -> String {
    hybrid_recipient(&stand_in_hybrid().0)
}

/// A stand-in identity line: `prefix` (`AGE-SECRET-KEY-1`,
/// `AGE-SECRET-KEY-PQ-1` or `AGE-PLUGIN-SE-1`), then 58 random characters of
/// age's upper-case bech32 alphabet. Its shape is all the shimmed age-keygen
/// and ai-env read.
pub fn stand_in_identity(prefix: &str) -> String {
    let chars: String =
        random_bytes(58).iter().map(|b| char::from(CHARSET[usize::from(b & 31)].to_ascii_uppercase())).collect();
    format!("{prefix}{chars}")
}

/// The two recipients of a seeded keystore key (the tests' `ai-env-bridge`):
/// an `age1tag1…` one and an X25519 recovery one. Made once per test process,
/// so every test and helper of one binary seals to the same pair.
pub fn keystore_recipients() -> (&'static str, &'static str) {
    static RECIPIENTS: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    let (tag, x25519) = RECIPIENTS.get_or_init(|| (tag_recipient(&stand_in_point()), x25519_recipient()));
    (tag.as_str(), x25519.as_str())
}

/// What age-plugin-se 0.3.0 writes for the [`hybrid_key`] `key` and `point`:
/// both public keys, then a stand-in `AGE-PLUGIN-SE-1…` identity.
pub fn hybrid_identity(key: &[u8], point: &[u8; 33]) -> String {
    let (classic, hybrid) = (tag_recipient(point), hybrid_recipient(key));
    let identity = stand_in_identity("AGE-PLUGIN-SE-1");
    format!("# public key: {classic}\n# public key (post-quantum): {hybrid}\n{identity}\n")
}

/// A seeded keystore key's identity.txt for `recipient`: its `# public key:`
/// line, then a stand-in `AGE-PLUGIN-SE-1…` identity (ai-env checks it is the
/// file's one such line; the fake age only opens the file).
pub fn keystore_identity(recipient: &str) -> String {
    format!("# public key: {recipient}\n{}\n", stand_in_identity("AGE-PLUGIN-SE-1"))
}

/// A seeded keystore key's meta.toml, as `ai-env keygen` writes it: with
/// `recovery` as the key's recovery recipient, or without one
/// (`--no-recovery`).
pub fn keystore_meta(recovery: Option<&str>) -> String {
    let recovery = recovery.map_or_else(String::new, |r| format!("recovery_recipient = \"{r}\"\n"));
    format!("created = \"2026-09-29\"\naccess_control = \"none\"\n{recovery}")
}

// ---- stanzas and age files --------------------------------------------------

/// `HKDF-Extract(SHA-256, salt = label, ikm)[..4]`: Go's
/// `hkdf.Extract(sha256.New, ikm, []byte(label))` in tag.go (RFC 5869 order).
fn extract4(label: &[u8], ikm: &[u8]) -> [u8; 4] {
    let (prk, _) = hkdf::Hkdf::<Sha256>::extract(Some(label), ikm);
    prk[..4].try_into().expect("4 bytes")
}

/// The `p256tag` tag (age 1.3, age-plugin-se) of a stanza with share `enc`
/// for `point`: over `enc ‖ SHA-256(point)[..4]`.
pub fn p256tag(enc: &[u8], point: &[u8; 33]) -> [u8; 4] {
    extract4(b"age-encryption.org/p256tag", &[enc, &Sha256::digest(point)[..4]].concat())
}

/// The `p256tagv2` tag (age 1.4.0): over `enc ‖ SHA-256(point)`.
pub fn p256tagv2(enc: &[u8], point: &[u8; 33]) -> [u8; 4] {
    extract4(b"age-encryption.org/p256tagv2", &[enc, &Sha256::digest(point)[..]].concat())
}

/// A stanza as age writes it: `-> TYPE ARG...` (each arg in unpadded base64),
/// then `body_len` random bytes in unpadded base64, wrapped at 64 columns and
/// ended by a shorter line.
pub fn stanza(type_name: &str, args: &[&[u8]], body_len: usize) -> String {
    let mut text = format!("-> {type_name}");
    for arg in args {
        text.push(' ');
        text.push_str(&b64(arg));
    }
    text.push('\n');
    let body = b64(&random_bytes(body_len));
    let mut rest = body.as_str();
    loop {
        let (line, tail) = rest.split_at(rest.len().min(64));
        text.push_str(line);
        text.push('\n');
        if line.len() < 64 {
            return text;
        }
        rest = tail;
    }
}

/// A stand-in uncompressed point, an ephemeral share's form (65 bytes: 0x04,
/// then random).
fn stand_in_share() -> Vec<u8> {
    [&[0x04][..], &random_bytes(64)].concat()
}

/// A `p256tag` stanza for `point`, as age 1.3 and age-plugin-se write it.
pub fn p256tag_stanza(point: &[u8; 33]) -> String {
    let enc = stand_in_share();
    stanza("p256tag", &[&p256tag(&enc, point), &enc], 32)
}

/// A `p256tagv2` stanza for `point`, as age 1.4.0 writes it, and its tag.
pub fn p256tagv2_stanza(point: &[u8; 33]) -> (String, [u8; 4]) {
    let enc = stand_in_share();
    let tag = p256tagv2(&enc, point);
    (stanza("p256tagv2", &[&tag, &enc], 32), tag)
}

/// An `mlkem768p256tagv2` stanza for the [`hybrid_key`] `key`, as age 1.4.0
/// writes it: the tag, over `enc ‖ SHA-256(key)`, and a 1153-byte enc, an
/// ML-KEM-768 ciphertext's size then a share.
pub fn mlkem768p256tagv2_stanza(key: &[u8]) -> String {
    let enc = [random_bytes(1088), stand_in_share()].concat();
    let ikm = [&enc, &Sha256::digest(key)[..]].concat();
    stanza("mlkem768p256tagv2", &[&extract4(b"age-encryption.org/mlkem768p256tagv2", &ikm), &enc], 32)
}

/// An `mlkem768x25519` stanza (an `age1pq1…` recipient, age 1.4.0): one
/// 1120-byte enc, an ML-KEM-768 ciphertext's size then an X25519 share.
pub fn mlkem768x25519_stanza() -> String {
    stanza("mlkem768x25519", &[&random_bytes(1120)], 32)
}

/// An age v1 file of `stanzas`: the intro line, the stanzas, a MAC line and a
/// payload, the MAC and the payload random.
pub fn age_file<S: AsRef<str>>(stanzas: &[S]) -> Vec<u8> {
    let mut text = String::from("age-encryption.org/v1\n");
    for stanza in stanzas {
        text.push_str(stanza.as_ref());
    }
    text.push_str(&format!("--- {}\n", b64(&random_bytes(32))));
    let mut out = text.into_bytes();
    out.extend_from_slice(&random_bytes(64));
    out
}
