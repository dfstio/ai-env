//! The load-bearing lines: recipient-tag derivations and the matcher.
//!
//! Derivations frozen by tests/vectors.rs — do not touch without re-running
//! it: known answers computed independently from age v1.4.0's `tag/tag.go`
//! (and, for `piv-p256`, from the plugins' stanza format), the tags the real
//! age writes (layer 2: age 1.4.0 or newer on PATH; AI_ENV_AGE_REQUIRED=1
//! fails without one) and the archived real files (layer 3:
//! AI_ENV_AGE_FIXTURES; `make test` sets both where the archive exists). It
//! also baits each post-quantum kind with the classic rules' tags: the kind,
//! not the tag, keeps them unmatched. The critical trap
//! this guards: Go's `hkdf.Extract(h, secret, salt)` argument order is the
//! REVERSE of RFC 5869 naming; the verified-correct mapping to Rust is
//! `Hkdf::<Sha256>::extract(Some(salt), ikm)`.
use crate::header::{Header, Stanza, StanzaKind};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

/// HKDF-Extract salt for the `p256tag` derivation (C2SP age spec).
pub const P256TAG_SALT: &[u8] = b"age-encryption.org/p256tag";

/// HKDF-Extract salt of the `p256tagv2` tag ([`tag_v2`] over the 33-byte
/// point of an `age1tag1…` recipient; age v1.4.0 `tag/tag.go`).
pub const P256TAGV2_SALT: &[u8] = b"age-encryption.org/p256tagv2";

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
    let recip_hash = Sha256::digest(recip33);
    let mut ikm = Vec::with_capacity(enc65.len() + 4);
    ikm.extend_from_slice(enc65);
    ikm.extend_from_slice(&recip_hash[..4]);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(P256TAG_SALT), &ikm);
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
    /// Is this stanza addressed to the `age1tag1…`/`age1se1…` recipient whose
    /// compressed P-256 point is `point`? The one place the per-kind tag rules
    /// live: `p256tag` ([`p256tag_tag`]), `p256tagv2` ([`tag_v2`] with
    /// [`P256TAGV2_SALT`]) and `piv-p256` ([`piv_p256_tag`]). Every other kind
    /// is `false`: the untagged ones carry no tag, the SSH ones an SSH key's,
    /// and the post-quantum hybrids are keyed by a 1249-byte recipient, never
    /// by a classic point. So is a stanza without its kind's exact args
    /// ([`Stanza::tag4`], [`Stanza::enc`]).
    ///
    /// Pure computation over PUBLIC data: no decryption, no prompt, no enclave.
    #[must_use]
    pub fn matches_point(&self, point: &[u8; 33]) -> bool {
        let Some(tag) = self.tag4() else { return false };
        match self.kind {
            StanzaKind::P256Tag => self.enc().is_some_and(|enc| p256tag_tag(&enc, point) == tag),
            StanzaKind::P256TagV2 => {
                self.enc().is_some_and(|enc| tag_v2(P256TAGV2_SALT, &enc, point) == tag)
            }
            StanzaKind::PivP256 => piv_p256_tag(point) == tag,
            // The hybrids: tagged, but not for a classic point. The rest have
            // no tag, so they never get here.
            StanzaKind::MlKem768P256Tag
            | StanzaKind::MlKem768P256TagV2
            | StanzaKind::X25519
            | StanzaKind::MlKem768X25519
            | StanzaKind::Scrypt
            | StanzaKind::SshEd25519
            | StanzaKind::SshRsa
            | StanzaKind::Other => false,
        }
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

/// Match a header's tagged stanzas against candidate compressed P-256 points
/// ([`Stanza::matches_point`] for each stanza and candidate).
///
/// Pure computation over PUBLIC data: no decryption, no prompt, no enclave.
/// `X25519`/`mlkem768x25519`/`scrypt`/unknown stanzas are ignored (they carry
/// no tag), and so are the SSH ones (an SSH key's tag) and the post-quantum
/// hybrids (no candidate is one).
#[must_use]
pub fn match_recipients(header: &Header, candidates: &[[u8; 33]]) -> MatchResult {
    let mut matched: Vec<usize> = Vec::new();
    for stanza in &header.stanzas {
        for (i, cand) in candidates.iter().enumerate() {
            // Distinct by RECIPIENT VALUE, not index: the same public key listed
            // twice in `candidates` is one recipient, not an ambiguity.
            if stanza.matches_point(cand) && !matched.iter().any(|&j| candidates[j] == *cand) {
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
