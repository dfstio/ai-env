//! Read-only tooling over the [age v1 format](https://age-encryption.org/v1)
//! for `ai-env`: parse the plaintext header of a **binary** age file and
//! decide — offline, without any decryption and without ever touching the
//! Secure Enclave — which locally-known recipient a file is addressed to.
//!
//! This works because *tagged* recipient stanzas carry a 4-byte tag computable
//! from the recipient's **public** key alone: `p256tag` (age 1.3) and
//! `p256tagv2` (age 1.4.0 and later) for `age1tag1…` recipients, `piv-p256`
//! for age-plugin-se's `age1se1…` ones, `mlkem768p256tag` (age 1.3) and
//! `mlkem768p256tagv2` (age 1.4.0 and later) for the post-quantum hybrids,
//! `age1tagpq1…`, which match the classic stanzas of their P-256 half too
//! ([`Stanza::matches`]). Native `X25519` and post-quantum `mlkem768x25519`
//! stanzas are deliberately unlabeled ([`StanzaKind::X25519`],
//! [`StanzaKind::MlKem768X25519`]): their recipients, `age1…` and `age1pq1…`,
//! are decoded but match nothing. age's SSH types (`ssh-ed25519`, `ssh-rsa`)
//! are classified but never matched: their tag is an SSH key's. Unknown types
//! are [`StanzaKind::Other`].
//!
//! [`CHECKED_RELEASES`] names the age and age-plugin-se releases the stanza
//! table was last checked against.
//!
//! This crate performs no cryptography beyond SHA-256 / HKDF-Extract and does
//! no I/O; input is always an untrusted in-memory byte slice.
#![forbid(unsafe_code)]

mod header;
mod recipient;
mod tag;

pub use header::{is_age, parse, Header, ParseError, Stanza, StanzaKind, MAGIC_LINE};
pub use recipient::{decode_recipient, Recipient};
pub use tag::{
    match_recipients, mlkem768p256tag_tag, p256tag_tag, piv_p256_tag, tag_v2, MatchResult,
    MLKEM768P256TAGV2_SALT, MLKEM768P256TAG_SALT, P256TAGV2_SALT, P256TAG_SALT,
};

/// The releases whose stanza types this crate's table was last checked
/// against, as (age, age-plugin-se): `ai-env doctor` warns when a newer one
/// is installed. README.md names both (a test in ai-env-cli's commands.rs
/// ties it to this const): bump them together.
///
/// What was checked (tests/vectors.rs): layer 2 has the installed age (1.4.0
/// or newer) seal to fresh `age1tag1…`, `age1tagpq1…`, `age1pq1…` and X25519
/// `age1…` recipients and finds the `p256tagv2`, `mlkem768p256tagv2`,
/// `mlkem768x25519` and `X25519` stanzas the table expects. age-plugin-se
/// 0.3.0 was installed but not run: the recipients it makes (`age1tag1…`,
/// and `age1tagpq1…` with `--pq`) are age's own types, whose stanzas age
/// writes itself; that a `--pq` identity opens the classic stanzas of its
/// P-256 half was read in its source. The other kinds rest on known answers
/// and on headers the tests make (layer 1); `p256tag` also on the archived
/// age 1.3.2 and age-plugin-se 0.2.1 files (layer 3).
pub const CHECKED_RELEASES: ((u32, u32, u32), (u32, u32, u32)) = ((1, 4, 0), (0, 3, 0));
