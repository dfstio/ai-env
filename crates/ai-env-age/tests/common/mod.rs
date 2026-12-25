//! Test material made at run time, for tests/vectors.rs and tests/header_fuzz.rs. No key, recipient, age file
//! or secret-looking value is committed, not even for a test: every key, recipient and header these tests read
//! is made here when they run.
//!
//! * Keys: throwaway P-256, X25519 and ML-KEM-768 keys from aws-lc-rs (a dev-dependency only), real ones, so
//!   the installed age takes the recipients made from them (tests/vectors.rs, layer 2). Their private halves
//!   never leave this process.
//! * Recipients: bech32 (BIP 173) without the 90-character limit, as age encodes plugin and post-quantum
//!   recipients, and its inverse for the long ones `ai_env_age::decode_recipient` does not take yet.
//! * Stanzas and files (layer 1): each kind's stanza as age writes it (its args, their sizes, a body), from
//!   fresh keys and random bytes, the tagged kinds addressed to a given recipient; and an age v1 file around
//!   them, its MAC and payload random (the parser reads neither).
//! * Reference tags: the formulas of age v1.4.0's `tag/tag.go` and the plugins' static `piv-p256` tag, on
//!   aws-lc-rs's HMAC-SHA-256 and SHA-256 rather than the crate's hkdf and sha2, so a match in layer 1 does not
//!   take its expected tag from the code under test. The known-answer tests in tests/vectors.rs pin these too.
#![allow(dead_code)]

use aws_lc_rs::encoding::{AsBigEndian as _, EcPublicKeyCompressedBin};
use aws_lc_rs::{agreement, digest, hmac, kem, rand};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;

// ---- bytes -----------------------------------------------------------------------------------------------------

/// `n` random bytes.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    rand::fill(&mut out).expect("the random source");
    out
}

/// `n` bytes counting up from `first`, wrapping after 0xff: obviously no key (the known-answer tests' inputs).
pub fn pattern(n: usize, first: u8) -> Vec<u8> {
    (0..n).map(|i| first.wrapping_add((i % 256) as u8)).collect()
}

/// Unpadded standard base64, as age writes stanza args, bodies and the MAC.
pub fn b64(bytes: &[u8]) -> String {
    STANDARD_NO_PAD.encode(bytes)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, data).as_ref().try_into().expect("32 bytes")
}

// ---- keys ------------------------------------------------------------------------------------------------------

/// A fresh P-256 public key: its compressed point (33 bytes, what an `age1tag1…` recipient holds) and its
/// uncompressed one (65 bytes, the form of an ephemeral share in a stanza and of a hybrid recipient's half).
pub fn p256_point() -> ([u8; 33], [u8; 65]) {
    let key = agreement::PrivateKey::generate(&agreement::ECDH_P256).expect("a P-256 key");
    let public = key.compute_public_key().expect("its public key");
    let compressed: EcPublicKeyCompressedBin = public.as_be_bytes().expect("its compressed point");
    let compressed: &[u8] = compressed.as_ref();
    (compressed.try_into().expect("33 bytes"), public.as_ref().try_into().expect("65 bytes"))
}

/// A fresh X25519 public key (an `age1…` recipient's 32 bytes).
pub fn x25519_public() -> [u8; 32] {
    let key = agreement::PrivateKey::generate(&agreement::X25519).expect("an X25519 key");
    key.compute_public_key().expect("its public key").as_ref().try_into().expect("32 bytes")
}

/// A fresh ML-KEM-768 encapsulation key (1184 bytes).
pub fn mlkem768_public() -> Vec<u8> {
    let key = kem::DecapsulationKey::generate(&kem::ML_KEM_768).expect("an ML-KEM-768 key");
    let public = key.encapsulation_key().expect("its encapsulation key");
    let bytes = public.key_bytes().expect("its bytes");
    let bytes: &[u8] = bytes.as_ref();
    assert_eq!(bytes.len(), 1184);
    bytes.to_vec()
}

/// A fresh `age1tagpq1…` recipient's 1249 bytes (an ML-KEM-768 encapsulation key, then an uncompressed P-256
/// point, as age v1.4.0 encodes the hybrid key), and that point compressed: the classic candidate the same
/// enclave key would be.
pub fn hybrid_recipient() -> (Vec<u8>, [u8; 33]) {
    let (compressed, uncompressed) = p256_point();
    let mut key = mlkem768_public();
    key.extend_from_slice(&uncompressed);
    (key, compressed)
}

// ---- bech32 ----------------------------------------------------------------------------------------------------

/// The BIP 173 alphabet, a public constant (src/recipient.rs has it too), not a key.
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

fn hrp_expand(hrp: &str) -> Vec<u8> {
    hrp.bytes().map(|b| b >> 5).chain([0]).chain(hrp.bytes().map(|b| b & 31)).collect()
}

/// `data` under `hrp` in bech32 (BIP 173, the classic checksum), lower case, without the 90-character limit: an
/// age recipient (`bech32("age1tag", &point)` is an `age1tag1…` one).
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
    let check = polymod(hrp_expand(hrp).into_iter().chain(five.iter().copied()).chain([0u8; 6])) ^ 1;
    let checksum = (0..6).map(|i| ((check >> (5 * (5 - i))) & 31) as u8);
    let body: String = five.iter().copied().chain(checksum).map(|v| char::from(CHARSET[usize::from(v)])).collect();
    format!("{hrp}1{body}")
}

/// The inverse of [`bech32`], checksum verified: (hrp, data). Panics on anything else (a test helper).
pub fn bech32_decode(s: &str) -> (String, Vec<u8>) {
    let s = s.trim();
    let pos = s.rfind('1').unwrap_or_else(|| panic!("no bech32 separator in {s:?}"));
    let (hrp, data) = (&s[..pos], &s[pos + 1..]);
    let values: Vec<u8> = data
        .bytes()
        .map(|c| CHARSET.iter().position(|&x| x == c).unwrap_or_else(|| panic!("not bech32: {c:?}")) as u8)
        .collect();
    assert!(values.len() >= 6, "too short for a bech32 checksum");
    assert_eq!(polymod(hrp_expand(hrp).into_iter().chain(values.iter().copied())), 1, "bech32 checksum of {hrp}1…");
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for &v in &values[..values.len() - 6] {
        acc = ((acc << 5) | u32::from(v)) & 0xFFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    (hrp.to_owned(), out)
}

// ---- reference tags (age v1.4.0 tag/tag.go; piv-p256: the plugins' format) -----------------------------------

/// `HKDF-Extract(SHA-256, salt = label, ikm)[..4]`: HMAC-SHA-256 keyed by the salt (RFC 5869 §2.2), which is
/// what Go's `hkdf.Extract(sha256.New, ikm, []byte(label))` in tag.go computes. The trap the known-answer tests
/// guard: Go names the arguments (secret, salt), the RFC (salt, IKM).
fn extract4(label: &[u8], ikm: &[u8]) -> [u8; 4] {
    let prk = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, label), ikm);
    prk.as_ref()[..4].try_into().expect("4 bytes")
}

/// The legacy `p256tag` tag (age 1.3, age-plugin-se): over `enc ‖ SHA-256(point)[..4]`.
pub fn reference_p256tag(enc: &[u8], point: &[u8]) -> [u8; 4] {
    extract4(b"age-encryption.org/p256tag", &[enc, &sha256(point)[..4]].concat())
}

/// The `p256tagv2` tag (age 1.4.0): over `enc ‖ SHA-256(point)`, the whole hash.
pub fn reference_p256tagv2(enc: &[u8], point: &[u8]) -> [u8; 4] {
    extract4(b"age-encryption.org/p256tagv2", &[enc, &sha256(point)[..]].concat())
}

/// The legacy `mlkem768p256tag` tag: over `enc ‖ SHA-256(the recipient's P-256 half)[..4]`, the half being what
/// follows its 1184-byte ML-KEM-768 encapsulation key.
pub fn reference_mlkem768p256tag(enc: &[u8], hybrid: &[u8]) -> [u8; 4] {
    extract4(b"age-encryption.org/mlkem768p256tag", &[enc, &sha256(&hybrid[1184..])[..4]].concat())
}

/// The `mlkem768p256tagv2` tag (age 1.4.0): over `enc ‖ SHA-256(the whole 1249-byte recipient)`.
pub fn reference_mlkem768p256tagv2(enc: &[u8], hybrid: &[u8]) -> [u8; 4] {
    extract4(b"age-encryption.org/mlkem768p256tagv2", &[enc, &sha256(hybrid)[..]].concat())
}

/// The static `piv-p256` tag (age-plugin-yubikey's stanza format, which age-plugin-se's `age1se1…` recipients use;
/// not in tag.go): `SHA-256(point)[..4]`.
pub fn reference_piv_p256(point: &[u8]) -> [u8; 4] {
    sha256(point)[..4].try_into().expect("4 bytes")
}

// ---- stanzas and files (layer 1) ----------------------------------------------------------------------------

/// A stanza's text as age writes it: `-> TYPE ARG...`, then `body` in unpadded base64 wrapped at 64 columns
/// and ended by a shorter line (an empty one after a full last line).
pub fn stanza_text(type_name: &str, args: &[String], body: &[u8]) -> String {
    let mut text = format!("-> {type_name}");
    for arg in args {
        text.push(' ');
        text.push_str(arg);
    }
    text.push('\n');
    let encoded = b64(body);
    let mut rest = encoded.as_str();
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

/// A stanza made here: its text, and the tag and encapsulated key it carries as `Stanza::tag4` and
/// `Stanza::enc` must read them back (`None` where its kind has none).
pub struct Made {
    pub text: String,
    pub tag: Option<[u8; 4]>,
    pub enc: Option<Vec<u8>>,
}

/// A tagged stanza of `type_name`: `[tag, enc]` and a 32-byte body (a wrapped file key's size).
pub fn tagged(type_name: &str, tag: [u8; 4], enc: Vec<u8>) -> Made {
    let text = stanza_text(type_name, &[b64(&tag), b64(&enc)], &random_bytes(32));
    Made { text, tag: Some(tag), enc: Some(enc) }
}

/// The uncompressed ephemeral point of a classic tagged stanza (65 bytes).
fn ephemeral_point() -> Vec<u8> {
    p256_point().1.to_vec()
}

/// A hybrid stanza's enc (1153 bytes): an ML-KEM-768 ciphertext's size of random bytes, then an ephemeral point.
pub fn hybrid_enc() -> Vec<u8> {
    [random_bytes(1088), ephemeral_point()].concat()
}

/// `p256tag` (age 1.3 and age-plugin-se, `age1tag1…`) addressed to `point`.
pub fn p256tag_to(point: &[u8; 33]) -> Made {
    let enc = ephemeral_point();
    tagged("p256tag", reference_p256tag(&enc, point), enc)
}

/// `p256tagv2` (age 1.4.0, `age1tag1…`) addressed to `point`.
pub fn p256tagv2_to(point: &[u8; 33]) -> Made {
    let enc = ephemeral_point();
    tagged("p256tagv2", reference_p256tagv2(&enc, point), enc)
}

/// `mlkem768p256tag` (legacy, `age1tagpq1…`) addressed to the 1249-byte `hybrid` recipient.
pub fn mlkem768p256tag_to(hybrid: &[u8]) -> Made {
    let enc = hybrid_enc();
    tagged("mlkem768p256tag", reference_mlkem768p256tag(&enc, hybrid), enc)
}

/// `mlkem768p256tagv2` (age 1.4.0, `age1tagpq1…`) addressed to the 1249-byte `hybrid` recipient.
pub fn mlkem768p256tagv2_to(hybrid: &[u8]) -> Made {
    let enc = hybrid_enc();
    tagged("mlkem768p256tagv2", reference_mlkem768p256tagv2(&enc, hybrid), enc)
}

/// `piv-p256` (age-plugin-se's `age1se1…`) addressed to `point`: its static tag and a compressed ephemeral
/// share, which no tag rule reads (`Stanza::enc` is `None`).
pub fn piv_p256_to(point: &[u8; 33]) -> Made {
    let tag = reference_piv_p256(point);
    let share = p256_point().0;
    Made { text: stanza_text("piv-p256", &[b64(&tag), b64(&share)], &random_bytes(32)), tag: Some(tag), enc: None }
}

/// `mlkem768x25519` (age 1.4.0's native post-quantum `age1pq1…`): one arg, a 1120-byte enc (an ML-KEM-768
/// ciphertext's size of random bytes, then an X25519 share), no tag.
pub fn mlkem768x25519() -> Made {
    let enc = [random_bytes(1088), x25519_public().to_vec()].concat();
    Made { text: stanza_text("mlkem768x25519", &[b64(&enc)], &random_bytes(32)), tag: None, enc: Some(enc) }
}

/// `X25519` (age's native `age1…`): one arg, the 32-byte share, no tag.
pub fn x25519() -> Made {
    Made { text: stanza_text("X25519", &[b64(&x25519_public())], &random_bytes(32)), tag: None, enc: None }
}

/// `scrypt` (a passphrase): its salt and work factor.
pub fn scrypt() -> Made {
    Made { text: stanza_text("scrypt", &[b64(&random_bytes(16)), "18".into()], &random_bytes(32)), tag: None, enc: None }
}

/// `ssh-ed25519` (age's SSH recipients): the SSH key's tag, never read, and a share.
pub fn ssh_ed25519() -> Made {
    let args = [b64(&random_bytes(4)), b64(&x25519_public())];
    Made { text: stanza_text("ssh-ed25519", &args, &random_bytes(32)), tag: None, enc: None }
}

/// `ssh-rsa`: the SSH key's tag, never read, and an RSA-OAEP body (2048-bit).
pub fn ssh_rsa() -> Made {
    Made { text: stanza_text("ssh-rsa", &[b64(&random_bytes(4))], &random_bytes(256)), tag: None, enc: None }
}

/// An age v1 file of `stanzas` (each a stanza's text): the intro line, the stanzas, a MAC line and a payload,
/// the MAC and payload random.
pub fn age_file<S: AsRef<str>>(stanzas: &[S]) -> Vec<u8> {
    let mut text = format!("{}\n", ai_env_age::MAGIC_LINE);
    for stanza in stanzas {
        text.push_str(stanza.as_ref());
    }
    text.push_str(&format!("--- {}\n", b64(&random_bytes(32))));
    let mut out = text.into_bytes();
    out.extend_from_slice(&random_bytes(64));
    out
}
