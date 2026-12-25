//! H2: the release key a test rig's curl serves (tests/fakes/curl.sh, as the
//! last component of `release::RELEASE_KEY_URL`): random bytes standing in
//! for the keyring, ASCII-armored here at run time with their CRC24, so no key
//! of any kind is in the sources. tests/fakes/gpgv.sh holds the release key
//! only when it is handed exactly these bytes (`FAKE_GPGV_KEYRING`, a file of
//! them; `FAKE_GPGV_KEYRING_FPR`, the key they stand for). Declared with
//! `#[path]` by tests/claude_cmd.rs and tests/infra.rs.
#![allow(dead_code)]

use ai_env_cli::bridge::claude::release::{PUBLIC_KEY_BLOCK, RELEASE_KEY_URL};
use std::path::Path;

/// The served file's name: what the fake curl serves for `RELEASE_KEY_URL`.
pub fn file_name() -> &'static str {
    RELEASE_KEY_URL.rsplit('/').next().expect("a URL with a path")
}

/// `n` random bytes.
pub fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("random bytes");
    b
}

/// CRC-24 of OpenPGP's armor (RFC 4880 §6.1), the tests' own.
fn crc24(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for &b in bytes {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// `bytes` armored as one block of `label` (RFC 4880 §6.2), as gpg writes one: no header, 64-character lines, the
/// CRC24 line. [`serve`] passes the label the product's dearmor takes (`release::PUBLIC_KEY_BLOCK`).
pub fn armor(label: &str, bytes: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let body: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).expect("base64 is ASCII")).collect();
    let crc = base64::engine::general_purpose::STANDARD.encode(&crc24(bytes).to_be_bytes()[1..]);
    format!("-----BEGIN {label}-----\n\n{}\n={crc}\n-----END {label}-----\n", body.join("\n"))
}

/// A fresh random keyring of a key's size, served armored in `served` (the fake curl's `FAKE_CURL_DIR`) and its
/// bytes written to `expected`, the file gpgv's fake compares its `--keyring` with.
pub fn serve(served: &Path, expected: &Path) {
    let keyring = random(1188);
    std::fs::write(served.join(file_name()), armor(PUBLIC_KEY_BLOCK, &keyring)).expect("the served key");
    std::fs::write(expected, &keyring).expect("the expected keyring");
}
