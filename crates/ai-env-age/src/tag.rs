//! The load-bearing lines: recipient-tag derivations and the matcher.
//!
//! Derivations frozen by tests/vectors.rs — do not touch without re-running
//! it: known answers computed independently from age v1.4.0's `tag/tag.go`
//! (and, for `piv-p256`, from the plugins' stanza format), the tags the real
//! age writes (layer 2: age 1.4.0 or newer on PATH; AI_ENV_AGE_REQUIRED=1
//! fails without one) and the archived real files (layer 3:
//! AI_ENV_AGE_FIXTURES; `make test` sets both where the archive exists). It
//! also baits each post-quantum kind with the classic rules' tags: the kind,
//! not the tag, keeps them from a classic recipient. The critical trap
//! this guards: Go's `hkdf.Extract(h, secret, salt)` argument order is the
//! REVERSE of RFC 5869 naming; the verified-correct mapping to Rust is
//! `Hkdf::<Sha256>::extract(Some(salt), ikm)`.
use crate::header::{Header, Stanza, StanzaKind};
use crate::recipient::{Recipient, MLKEM768_KEY_BYTES};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

/// HKDF-Extract salt for the `p256tag` derivation (C2SP age spec).
pub const P256TAG_SALT: &[u8] = b"age-encryption.org/p256tag";

/// HKDF-Extract salt of the `p256tagv2` tag ([`tag_v2`] over the 33-byte
/// point of an `age1tag1…` recipient; age v1.4.0 `tag/tag.go`).
pub const P256TAGV2_SALT: &[u8] = b"age-encryption.org/p256tagv2";

/// HKDF-Extract salt of the legacy `mlkem768p256tag` tag
/// ([`mlkem768p256tag_tag`]; age v1.4.0 `tag/tag.go`).
pub const MLKEM768P256TAG_SALT: &[u8] = b"age-encryption.org/mlkem768p256tag";

/// HKDF-Extract salt of the `mlkem768p256tagv2` tag ([`tag_v2`] over the
/// 1249-byte key of an `age1tagpq1…` recipient; age v1.4.0 `tag/tag.go`).
pub const MLKEM768P256TAGV2_SALT: &[u8] = b"age-encryption.org/mlkem768p256tagv2";

/// `p256tag` stanza tag: per-file (bound to the ephemeral share `enc`) and
/// computable from the recipient's public key. Its recipient hash is cut to 4
/// bytes, so an observer can still link files sealed to one recipient (2^32
/// guesses per file; upstream `tag.go`): why age 1.4.0 writes [`tag_v2`].
///
/// `tag = HKDF-Extract-SHA256(salt, enc(65B) ‖ SHA256(recip33)[..4])[..4]`
#[must_use]
pub fn p256tag_tag(enc65: &[u8], recip33: &[u8; 33]) -> [u8; 4] {
    legacy_tag(P256TAG_SALT, enc65, recip33)
}

/// `mlkem768p256tag` stanza tag, the hybrid's of age 1.3: the rule of
/// [`p256tag_tag`] over the P-256 half of an `age1tagpq1…` recipient alone
/// (`point65`, its uncompressed point; `enc` has 1153 bytes). Two recipients
/// with that half in common share the tag, whatever their ML-KEM-768 keys.
///
/// `tag = HKDF-Extract-SHA256(salt, enc(1153B) ‖ SHA256(point65)[..4])[..4]`
#[must_use]
pub fn mlkem768p256tag_tag(enc: &[u8], point65: &[u8]) -> [u8; 4] {
    legacy_tag(MLKEM768P256TAG_SALT, enc, point65)
}

/// What age 1.3's two tags share: the recipient's hash cut to 4 bytes.
fn legacy_tag(salt: &[u8], enc: &[u8], recipient: &[u8]) -> [u8; 4] {
    let recip_hash = Sha256::digest(recipient);
    let mut ikm = Vec::with_capacity(enc.len() + 4);
    ikm.extend_from_slice(enc);
    ikm.extend_from_slice(&recip_hash[..4]);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &ikm);
    let mut out = [0u8; 4];
    out.copy_from_slice(&prk[..4]);
    out
}

/// The v2 stanza tag age 1.4.0 writes (`p256tagv2`, `mlkem768p256tagv2`):
/// per-file like `p256tag`, but over the FULL recipient hash (upstream: the
/// legacy 4-byte hash allows linking files encrypted to the same recipient).
///
/// `tag = HKDF-Extract-SHA256(salt, enc ‖ SHA256(recipient))[..4]`
///
/// `salt` is [`P256TAGV2_SALT`] with `recipient` the 33-byte compressed point
/// of an `age1tag1…` recipient (and the 65-byte `enc`), or
/// [`MLKEM768P256TAGV2_SALT`] with the 1249-byte key of an `age1tagpq1…`
/// recipient: its 1184-byte ML-KEM-768 encapsulation key, then its 65-byte
/// uncompressed P-256 point (and the 1153-byte `enc`).
#[must_use]
pub fn tag_v2(salt: &[u8], enc: &[u8], recipient: &[u8]) -> [u8; 4] {
    let recip_hash = Sha256::digest(recipient);
    let mut ikm = Vec::with_capacity(enc.len() + recip_hash.len());
    ikm.extend_from_slice(enc);
    ikm.extend_from_slice(&recip_hash);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &ikm);
    let mut out = [0u8; 4];
    out.copy_from_slice(&prk[..4]);
    out
}

/// `piv-p256` stanza tag (legacy `age1se1…` recipients): static per recipient.
///
/// `tag = SHA256(recip33)[..4]`
#[must_use]
pub fn piv_p256_tag(recip33: &[u8; 33]) -> [u8; 4] {
    let digest = Sha256::digest(recip33);
    let mut out = [0u8; 4];
    out.copy_from_slice(&digest[..4]);
    out
}

impl Stanza {
    /// Is this stanza addressed to `recipient`? The one place the per-kind tag
    /// rules live:
    ///
    /// * `p256tag` ([`p256tag_tag`]), `p256tagv2` ([`tag_v2`] with
    ///   [`P256TAGV2_SALT`]) and `piv-p256` ([`piv_p256_tag`]) are matched by
    ///   the compressed point of an `age1tag1…` or `age1se1…` recipient, and
    ///   by that of an `age1tagpq1…` one's P-256 half: an age-plugin-se
    ///   `--pq` identity holds that P-256 key too, names its classic
    ///   recipient and opens its stanzas (read in the source of 0.3.0,
    ///   `Sources/Plugin.swift`).
    /// * `mlkem768p256tagv2` ([`tag_v2`] with [`MLKEM768P256TAGV2_SALT`]) and
    ///   `mlkem768p256tag` ([`mlkem768p256tag_tag`]) are matched by an
    ///   `age1tagpq1…` recipient alone. Never by a classic one, whatever the
    ///   tag: opening them takes the ML-KEM-768 key as well.
    /// * Every other kind is `false`: the untagged ones carry no tag, the SSH
    ///   ones an SSH key's. So is a stanza without its kind's exact args
    ///   ([`Stanza::tag4`], [`Stanza::enc`]).
    ///
    /// An `age1…` or `age1pq1…` recipient matches nothing: its stanzas carry
    /// no tag.
    ///
    /// Pure computation over PUBLIC data: no decryption, no prompt, no enclave.
    #[must_use]
    pub fn matches(&self, recipient: &Recipient) -> bool {
        let (Some(tag), Some(point)) = (self.tag4(), recipient.p256_point()) else {
            return false;
        };
        let expected = match (self.kind, recipient) {
            (StanzaKind::P256Tag, _) => self.enc().map(|enc| p256tag_tag(&enc, &point)),
            (StanzaKind::P256TagV2, _) => {
                self.enc().map(|enc| tag_v2(P256TAGV2_SALT, &enc, &point))
            }
            (StanzaKind::PivP256, _) => Some(piv_p256_tag(&point)),
            (StanzaKind::MlKem768P256TagV2, Recipient::TagPq(key)) => {
                self.enc().map(|enc| tag_v2(MLKEM768P256TAGV2_SALT, &enc, key.as_slice()))
            }
            (StanzaKind::MlKem768P256Tag, Recipient::TagPq(key)) => {
                self.enc().map(|enc| mlkem768p256tag_tag(&enc, &key[MLKEM768_KEY_BYTES..]))
            }
            // A hybrid's stanza and a classic recipient. The rest have no tag,
            // so they never get here.
            (
                StanzaKind::MlKem768P256TagV2
                | StanzaKind::MlKem768P256Tag
                | StanzaKind::X25519
                | StanzaKind::MlKem768X25519
                | StanzaKind::Scrypt
                | StanzaKind::SshEd25519
                | StanzaKind::SshRsa
                | StanzaKind::Other,
                _,
            ) => None,
        };
        expected == Some(tag)
    }
}

/// Which candidate recipient(s) a parsed header is addressed to.
#[derive(Debug, PartialEq, Eq)]
pub enum MatchResult {
    /// Exactly one candidate matched (index into the candidates slice).
    One(usize),
    /// No tagged stanza matched any candidate.
    None,
    /// More than one distinct candidate matched (indices).
    Ambiguous(Vec<usize>),
}

/// Match a header's tagged stanzas against candidate recipients
/// ([`Stanza::matches`] for each stanza and candidate).
///
/// Pure computation over PUBLIC data: no decryption, no prompt, no enclave.
/// `X25519`/`mlkem768x25519`/`scrypt`/unknown stanzas are ignored (they carry
/// no tag), and so are the SSH ones (an SSH key's tag).
#[must_use]
pub fn match_recipients(header: &Header, candidates: &[Recipient]) -> MatchResult {
    let mut matched: Vec<usize> = Vec::new();
    for stanza in &header.stanzas {
        for (i, cand) in candidates.iter().enumerate() {
            // Distinct by PUBLIC KEY, not index: the same one listed twice in
            // `candidates` is one recipient, not an ambiguity, also when once
            // as `age1tag1…` and once as `age1se1…`.
            if stanza.matches(cand) && !matched.iter().any(|&j| candidates[j].key() == cand.key()) {
                matched.push(i);
            }
        }
    }
    match matched.len() {
        0 => MatchResult::None,
        1 => MatchResult::One(matched[0]),
        _ => MatchResult::Ambiguous(matched),
    }
}
