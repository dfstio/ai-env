//! The tag derivations and the stanza table, with nothing committed: no key, recipient, age file or
//! secret-looking value is in git, so these tests make what they read when they run (tests/common/mod.rs).
//!
//! * Known answers: each tag rule over obviously non-secret counting bytes, against values computed
//!   independently in Python from age v1.4.0's `tag/tag.go` and the plugins' `piv-p256` format (the script is
//!   beside them). They freeze the derivations (gate G3, and C1's v2 tags): if `p256tag_tag` or `tag_v2` ever
//!   computes anything else, e.g. because someone "fixes" the HKDF argument order, these fail loudly instead of
//!   ai-env silently resolving no keys. The tests' bech32 encoder, which makes every recipient here, is pinned
//!   the same way against BIP 173's reference implementation.
//! * Layer 1 (always): headers made here from fresh recipients and random parts of each kind's size: the stanza
//!   table, each kind's args, matching, and mixed and malformed headers.
//! * Layer 2 (an age and age-keygen of 1.4.0 or newer on PATH): files the real age writes to throwaway recipients
//!   made here and by age-keygen; our tag rules must reproduce its tags, and the crate's decoder takes
//!   age-keygen's X25519 recipient. Without such an age these tests print a skip line on stderr (past libtest's
//!   capture, so every `cargo test` log shows it) and pass, unless AI_ENV_AGE_REQUIRED=1 makes that a failure.
//! * Layer 3 (AI_ENV_AGE_FIXTURES=DIR): the real age files kept outside git (those committed under testdata/
//!   until C1: age 1.3.2 and age-plugin-se 0.2.1, Aug 2026; and the age 1.4.0 ones of Dec 2026, never
//!   committed), with a manifest of what they must yield (DIR/manifest.txt, its format in its header) and
//!   DIR/SHA256SUMS. Skipped, with a line on stderr, when the variable is unset.
//!
//! `make test` sets AI_ENV_AGE_REQUIRED=1 and AI_ENV_AGE_FIXTURES where the gitignored archive
//! data/testdata/ai-env-age exists (the Makefile's AGE_FIXTURES).
mod common;

use ai_env_age::{
    decode_recipient, is_age, match_recipients, p256tag_tag, parse, piv_p256_tag, tag_v2, Header,
    MatchResult, Recipient, Stanza, StanzaKind, MAGIC_LINE, MLKEM768P256TAGV2_SALT, P256TAGV2_SALT,
};
use common::{
    age_file, b64, bech32, bech32_decode, hybrid_enc, hybrid_recipient, mlkem768p256tag_to, mlkem768p256tagv2_to,
    mlkem768x25519, p256_point, p256tag_to, p256tagv2_to, pattern, piv_p256_to, random_bytes,
    reference_mlkem768p256tag, reference_mlkem768p256tagv2, reference_p256tag, reference_p256tagv2,
    reference_piv_p256, scrypt, ssh_ed25519, ssh_rsa, tagged, x25519, x25519_public, Made,
};
use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// A fresh `age1tag1…` recipient's compressed point.
fn point() -> [u8; 33] {
    p256_point().0
}

/// The one-stanza header of `made`.
fn header_of(made: &Made) -> Header {
    parse(&age_file(&[&made.text])).unwrap_or_else(|e| panic!("{e}: {}", made.text))
}

/// A header-only age file of `blocks` (each a stanza's lines, as written): what age itself cannot write.
fn synthetic(blocks: &[&str]) -> Vec<u8> {
    let mut text = format!("{MAGIC_LINE}\n");
    for block in blocks {
        text.push_str(block);
    }
    text.push_str(&format!("--- {}\n", "A".repeat(43)));
    text.into_bytes()
}

fn kinds(header: &Header) -> Vec<StanzaKind> {
    header.stanzas.iter().map(|s| s.kind).collect()
}

/// `line` on this process's stderr, written past libtest's capture (which keeps `eprintln!` of a passing test to
/// itself): a skipped real-output check shows in every `cargo test` and `make test` log.
fn uncaptured(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// The compressed form (0x02 or 0x03 by y's parity, then x) of an uncompressed P-256 point (0x04 ‖ x ‖ y): the
/// classic candidate a hybrid recipient's P-256 half would be.
fn compress(point: &[u8]) -> [u8; 33] {
    assert_eq!((point.len(), point[0]), (65, 0x04), "an uncompressed point");
    let mut out = [0u8; 33];
    out[0] = 0x02 | (point[64] & 1);
    out[1..].copy_from_slice(&point[1..33]);
    out
}

/// Bait: stanzas of the post-quantum `type_name` whose tags are what the classic rules (`p256tag`, `p256tagv2`
/// over each stanza's own enc, and the static `piv-p256`) give `point`. A matcher that read a post-quantum stanza
/// with a classic rule would take each for `point`'s; only the kind says none is.
fn classic_bait(type_name: &str, point: &[u8; 33]) -> Vec<Made> {
    let (v1, v2, piv) = (hybrid_enc(), hybrid_enc(), hybrid_enc());
    vec![
        tagged(type_name, reference_p256tag(&v1, point), v1),
        tagged(type_name, reference_p256tagv2(&v2, point), v2),
        tagged(type_name, reference_piv_p256(point), piv),
    ]
}

/// `bait` (from [`classic_bait`]) in one header: each stanza reads back as written, a classic rule gives its tag
/// for `point`, and still nothing matches `point`.
fn assert_bait_never_matches(bait: &[Made], kind: StanzaKind, point: &[u8; 33]) {
    let header = parse(&age_file(&bait.iter().map(|m| m.text.as_str()).collect::<Vec<_>>())).unwrap();
    assert_eq!(header.stanzas.len(), bait.len());
    for (s, m) in header.stanzas.iter().zip(bait) {
        let (tag, enc) = (s.tag4().unwrap(), s.enc().unwrap());
        assert_eq!((s.kind, Some(tag), Some(&enc)), (kind, m.tag, m.enc.as_ref()), "{}", s.type_name);
        let classic = [p256tag_tag(&enc, point), tag_v2(P256TAGV2_SALT, &enc, point), piv_p256_tag(point)];
        assert!(classic.contains(&tag), "bait: a classic rule gives this tag for the point");
        assert!(!s.matches_point(point), "{}: a post-quantum stanza is never read with a classic rule", s.type_name);
    }
    assert_eq!(match_recipients(&header, &[*point]), MatchResult::None);
}

// ---- known answers ------------------------------------------------------------------------------------------

/// The known answers' inputs, counting bytes (tests/common `pattern`): a 33-byte "point", a 65-byte `enc`, a
/// 1249-byte hybrid "recipient" and a 1153-byte hybrid `enc`.
fn kat_inputs() -> ([u8; 33], Vec<u8>, Vec<u8>, Vec<u8>) {
    let point: [u8; 33] = pattern(33, 0x02).try_into().unwrap();
    (point, pattern(65, 0x04), pattern(1249, 0x00), pattern(1153, 0x80))
}

// The expected tags, computed with python3's hashlib and hmac. The first four follow age v1.4.0's tag/tag.go: Go's
// `hkdf.Extract(sha256.New, ikm, []byte(label))` is HMAC-SHA-256 keyed by the label (RFC 5869's salt), over
// `enc ‖ SHA-256(recipient)` (v2) or `enc ‖ SHA-256(recipient)[:4]` (legacy, for the hybrid over its P-256 half
// only, what follows the 1184-byte ML-KEM-768 encapsulation key). The last is not in tag.go: `piv-p256`'s static
// tag, SHA-256(point)[:4], is the stanza format of age-plugin-yubikey, which age-plugin-se's `age1se1…` recipients
// use:
//
//     import hashlib, hmac
//     pattern = lambda n, first: bytes((first + i) % 256 for i in range(n))
//     extract4 = lambda salt, ikm: hmac.new(salt, ikm, hashlib.sha256).hexdigest()[:8]
//     sha256 = lambda b: hashlib.sha256(b).digest()
//     point, enc = pattern(33, 0x02), pattern(65, 0x04)
//     hybrid, enc_pq = pattern(1249, 0x00), pattern(1153, 0x80)
//     print(extract4(b"age-encryption.org/p256tag", enc + sha256(point)[:4]))                     # cc2cecfc
//     print(extract4(b"age-encryption.org/p256tagv2", enc + sha256(point)))                       # 4e73169b
//     print(extract4(b"age-encryption.org/mlkem768p256tag", enc_pq + sha256(hybrid[1184:])[:4]))  # aad6e50a
//     print(extract4(b"age-encryption.org/mlkem768p256tagv2", enc_pq + sha256(hybrid)))           # 90793d0b
//     print(sha256(point)[:4].hex())                                                              # 20cd858a
//
// The two swapped (HMAC keyed by the input, over the label: the trap of Go naming Extract's arguments (secret,
// salt) and RFC 5869 (salt, IKM)) gives other tags; seeing one of these means the order regressed:
//
//     reversed4 = lambda salt, ikm: hmac.new(ikm, salt, hashlib.sha256).hexdigest()[:8]
//     print(reversed4(b"age-encryption.org/p256tag", enc + sha256(point)[:4]))                    # de3c46cf
//     print(reversed4(b"age-encryption.org/p256tagv2", enc + sha256(point)))                      # 6d9e11de
//     print(reversed4(b"age-encryption.org/mlkem768p256tagv2", enc_pq + sha256(hybrid)))          # f9215f91
const KAT_P256TAG: &str = "cc2cecfc";
const KAT_P256TAGV2: &str = "4e73169b";
const KAT_MLKEM768P256TAG: &str = "aad6e50a";
const KAT_MLKEM768P256TAGV2: &str = "90793d0b";
const KAT_PIV_P256: &str = "20cd858a";
/// What the reversed HKDF argument order gives for p256tag, p256tagv2 and mlkem768p256tagv2 (above).
const REVERSED_ORDER: [&str; 3] = ["de3c46cf", "6d9e11de", "f9215f91"];

/// Gate G3: `p256tag` is HKDF-Extract(salt, enc ‖ SHA-256(recipient)[..4])[..4] with the RFC argument order,
/// `Hkdf::extract(Some(salt), ikm)` in Rust.
#[test]
fn p256tag_kat() {
    let (point, enc, _, _) = kat_inputs();
    let got = hex::encode(p256tag_tag(&enc, &point));
    assert_eq!(got, KAT_P256TAG, "p256tag_tag (the reversed HKDF argument order: {})", REVERSED_ORDER[0]);
    assert_eq!(hex::encode(reference_p256tag(&enc, &point)), KAT_P256TAG, "the tests' reference");
}

/// C1: `p256tagv2` (age 1.4.0, `age1tag1…`) hashes the whole recipient, under its own salt.
#[test]
fn p256tagv2_kat() {
    let (point, enc, _, _) = kat_inputs();
    let got = hex::encode(tag_v2(P256TAGV2_SALT, &enc, &point));
    assert_eq!(got, KAT_P256TAGV2, "tag_v2 with P256TAGV2_SALT (the reversed order: {})", REVERSED_ORDER[1]);
    assert_eq!(hex::encode(reference_p256tagv2(&enc, &point)), KAT_P256TAGV2, "the tests' reference");
    assert_ne!(hex::encode(tag_v2(MLKEM768P256TAGV2_SALT, &enc, &point)), KAT_P256TAGV2, "the hybrid's salt");
}

/// C1: the legacy hybrid tag (`mlkem768p256tag`), over the recipient's P-256 half and a 4-byte hash. ai-env-age
/// never computes it (it matches no post-quantum stanza): this pins the tests' reference, which layer 1's
/// legacy stanzas are made with.
#[test]
fn mlkem768p256tag_kat() {
    let (_, _, hybrid, enc) = kat_inputs();
    assert_eq!(hex::encode(reference_mlkem768p256tag(&enc, &hybrid)), KAT_MLKEM768P256TAG);
}

/// C1: `mlkem768p256tagv2` (age 1.4.0, `age1tagpq1…`) hashes the whole 1249-byte recipient, its ML-KEM-768
/// encapsulation key included, under the hybrid's salt.
#[test]
fn mlkem768p256tagv2_kat() {
    let (_, _, hybrid, enc) = kat_inputs();
    let got = hex::encode(tag_v2(MLKEM768P256TAGV2_SALT, &enc, &hybrid));
    assert_eq!(got, KAT_MLKEM768P256TAGV2, "tag_v2 with MLKEM768P256TAGV2_SALT (the reversed order: {})", REVERSED_ORDER[2]);
    assert_eq!(hex::encode(reference_mlkem768p256tagv2(&enc, &hybrid)), KAT_MLKEM768P256TAGV2, "the tests' reference");
    assert_ne!(hex::encode(tag_v2(P256TAGV2_SALT, &enc, &hybrid)), KAT_MLKEM768P256TAGV2, "the classic salt");
}

/// `piv-p256` (age-plugin-se's `age1se1…`): static per recipient, SHA-256(point)[..4].
#[test]
fn piv_p256_kat() {
    let (point, _, _, _) = kat_inputs();
    assert_eq!(hex::encode(piv_p256_tag(&point)), KAT_PIV_P256, "piv_p256_tag");
    assert_eq!(hex::encode(reference_piv_p256(&point)), KAT_PIV_P256, "the tests' reference");
}

// The tests' bech32 (tests/common), which makes every recipient layers 1 and 2 use: each encoding of counting bytes
// by its length and the first 4 bytes of its SHA-256, computed with python3 and BIP 173's reference implementation
// (segwit_addr.py's `bech32_encode` and `convertbits`, checked first against BIP 173's own valid test vectors):
//
//     import hashlib
//     pattern = lambda n, first: bytes((first + i) % 256 for i in range(n))
//     encode = lambda hrp, data: bech32_encode(hrp, convertbits(data, 8, 5))
//     kat = lambda hrp, data: (len(encode(hrp, data)), hashlib.sha256(encode(hrp, data).encode()).hexdigest()[:8])
//     print(kat("age1tag", pattern(33, 0x02)))       # (67, '6daa40e3')
//     print(kat("age1se", pattern(33, 0x03)))        # (66, '832e2511')
//     print(kat("age", pattern(32, 0x00)))           # (62, '2bf4d970')
//     print(kat("age1tagpq", pattern(1249, 0x00)))   # (2015, '1cd114e4'): over 90 characters, as age allows
//
/// (hrp, the input's length and first byte, the encoding's length, its SHA-256's first 4 bytes)
const KAT_BECH32: [(&str, usize, u8, usize, &str); 4] = [
    ("age1tag", 33, 0x02, 67, "6daa40e3"),
    ("age1se", 33, 0x03, 66, "832e2511"),
    ("age", 32, 0x00, 62, "2bf4d970"),
    ("age1tagpq", 1249, 0x00, 2015, "1cd114e4"),
];

/// The tests' bech32 encodes as BIP 173's reference does, and both decoders read it back: the tests' own, and the
/// crate's for the three kinds ai-env takes (a post-quantum `age1tagpq1…` one it refuses, for now). So a
/// transcription error the encoder and `decode_recipient` might share cannot hide in their round trip.
#[test]
fn bech32_kat() {
    for (hrp, n, first, len, kat) in KAT_BECH32 {
        let data = pattern(n, first);
        let encoded = bech32(hrp, &data);
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, encoded.as_bytes());
        assert_eq!((encoded.len(), hex::encode(&digest.as_ref()[..4])), (len, kat.to_owned()), "{hrp}");
        assert_eq!(bech32_decode(&encoded), (hrp.to_owned(), data.clone()), "{hrp}: the tests' decoder");
        let want = match hrp {
            "age1tag" => Some(Recipient::Tag(data.as_slice().try_into().unwrap())),
            "age1se" => Some(Recipient::Se(data.as_slice().try_into().unwrap())),
            "age" => Some(Recipient::X25519(data.as_slice().try_into().unwrap())),
            _ => None,
        };
        assert_eq!(decode_recipient(&encoded).ok(), want, "{hrp}: ai_env_age::decode_recipient");
    }
}

// ---- layer 1: headers made here -------------------------------------------------------------------------------

/// A recipient decodes to its kind's key: `age1tag1…` and `age1se1…` to the compressed point, `age1…` to the
/// X25519 key.
#[test]
fn recipients_decode_to_their_keys() {
    let p = point();
    assert!(p[0] == 0x02 || p[0] == 0x03);
    assert_eq!(decode_recipient(&bech32("age1tag", &p)).unwrap(), Recipient::Tag(p));
    assert_eq!(decode_recipient(&bech32("age1se", &p)).unwrap(), Recipient::Se(p));
    let x = x25519_public();
    assert_eq!(decode_recipient(&bech32("age", &x)).unwrap(), Recipient::X25519(x));
}

/// A `p256tag` stanza (age 1.3, age-plugin-se) reads back as written, and the crate's rule gives its tag: the
/// right key is selected, a foreign one is not. A v1 stanza is never read with the v2 rule.
#[test]
fn p256tag_stanza_selects_the_right_key() {
    let (mine, foreign) = (point(), point());
    let made = p256tag_to(&mine);
    let data = age_file(&[&made.text]);
    assert!(is_age(&data));
    let header = parse(&data).unwrap();
    assert_eq!(header.stanzas.len(), 1);
    let stanza = &header.stanzas[0];
    assert_eq!((stanza.kind, stanza.type_name.as_str()), (StanzaKind::P256Tag, "p256tag"));
    let (tag, enc) = (stanza.tag4().unwrap(), stanza.enc().unwrap());
    assert_eq!((Some(tag), Some(&enc)), (made.tag, made.enc.as_ref()));
    assert_eq!((enc.len(), enc[0]), (65, 0x04), "X9.63 uncompressed ephemeral");
    assert_eq!(p256tag_tag(&enc, &mine), tag);
    assert_ne!(tag_v2(P256TAGV2_SALT, &enc, &mine), tag, "a v1 stanza is never read with the v2 rule");

    assert_eq!(match_recipients(&header, &[mine]), MatchResult::One(0));
    assert_eq!(match_recipients(&header, &[foreign]), MatchResult::None);
    assert_eq!(match_recipients(&header, &[foreign, mine]), MatchResult::One(1));
}

/// A key and its recovery identity: `p256tag` beside `X25519`, which carries no tag; matching works via p256tag.
#[test]
fn dual_recipient_file_matches_and_ignores_x25519() {
    let mine = point();
    let header = parse(&age_file(&[p256tag_to(&mine).text, x25519().text])).unwrap();
    assert_eq!(kinds(&header), [StanzaKind::P256Tag, StanzaKind::X25519]);
    assert_eq!((header.stanzas[1].tag4(), header.stanzas[1].enc()), (None, None));
    assert_eq!(match_recipients(&header, &[mine]), MatchResult::One(0));
}

#[test]
fn foreign_file_matches_nothing() {
    let (mine, foreign) = (point(), point());
    let header = header_of(&p256tag_to(&foreign));
    assert_eq!(match_recipients(&header, &[mine]), MatchResult::None);
    assert_eq!(match_recipients(&header, &[foreign]), MatchResult::One(0));
}

/// Each kind's stanza as made here reads back as written, all in one header: its kind, its tag and its enc
/// where its kind has them. Only the classic tagged kinds match a point.
#[test]
fn each_kind_reads_back_as_written() {
    let p = point();
    let (hybrid, _) = hybrid_recipient();
    let made = [
        (p256tag_to(&p), StanzaKind::P256Tag),
        (p256tagv2_to(&p), StanzaKind::P256TagV2),
        (piv_p256_to(&p), StanzaKind::PivP256),
        (mlkem768p256tag_to(&hybrid), StanzaKind::MlKem768P256Tag),
        (mlkem768p256tagv2_to(&hybrid), StanzaKind::MlKem768P256TagV2),
        (x25519(), StanzaKind::X25519),
        (mlkem768x25519(), StanzaKind::MlKem768X25519),
        (scrypt(), StanzaKind::Scrypt),
        (ssh_ed25519(), StanzaKind::SshEd25519),
        (ssh_rsa(), StanzaKind::SshRsa),
    ];
    let header = parse(&age_file(&made.each_ref().map(|(m, _)| m.text.as_str()))).unwrap();
    assert_eq!(header.stanzas.len(), made.len());
    for (s, (m, kind)) in header.stanzas.iter().zip(&made) {
        assert_eq!(s.kind, *kind, "{}", s.type_name);
        assert_eq!((s.tag4(), s.enc()), (m.tag, m.enc.clone()), "{}", s.type_name);
        assert_eq!(s.kind.is_tagged(), m.tag.is_some(), "{}", s.type_name);
    }
    let by_p: Vec<bool> = header.stanzas.iter().map(|s| s.matches_point(&p)).collect();
    assert_eq!(by_p, [true, true, true, false, false, false, false, false, false, false]);
    assert_eq!(match_recipients(&header, &[point(), p]), MatchResult::One(1));
}

/// Per file: one recipient, two files (two ephemeral shares) -> two tags (linkable all the same, by the 4-byte
/// recipient hash: `p256tag_tag`).
#[test]
fn per_file_tags_differ_for_same_recipient() {
    let mine = point();
    let tags: Vec<[u8; 4]> = (0..2)
        .map(|_| {
            let header = header_of(&p256tag_to(&mine));
            let stanza = &header.stanzas[0];
            assert_eq!(p256tag_tag(&stanza.enc().unwrap(), &mine), stanza.tag4().unwrap());
            stanza.tag4().unwrap()
        })
        .collect();
    assert_ne!(tags[0], tags[1]);
}

/// C1: age 1.4.0 writes `p256tagv2` for `age1tag1…` recipients. Its tag is HKDF-Extract(salt
/// "age-encryption.org/p256tagv2", enc ‖ SHA-256(recip33))[..4], the WHOLE hash, not the v1 rule: why ai-env
/// found no key for these files before C1. Only its recipient matches it.
#[test]
fn p256tagv2_stanza_matches_its_recipient_only() {
    let (v2, v1, foreign) = (point(), point(), point());
    let made = p256tagv2_to(&v2);
    let header = header_of(&made);
    let stanza = &header.stanzas[0];
    assert_eq!((stanza.kind, stanza.type_name.as_str()), (StanzaKind::P256TagV2, "p256tagv2"));
    let (tag, enc) = (stanza.tag4().unwrap(), stanza.enc().unwrap());
    assert_eq!((Some(tag), Some(&enc)), (made.tag, made.enc.as_ref()));
    assert_eq!((enc.len(), enc[0]), (65, 0x04), "X9.63 uncompressed ephemeral");
    assert_eq!(tag_v2(P256TAGV2_SALT, &enc, &v2), tag);
    assert_ne!(p256tag_tag(&enc, &v2), tag, "the v1 rule");
    assert_ne!(tag_v2(MLKEM768P256TAGV2_SALT, &enc, &v2), tag, "the hybrid's salt");

    assert!(stanza.matches_point(&v2));
    assert!(!stanza.matches_point(&v1));
    assert_eq!(match_recipients(&header, &[v2]), MatchResult::One(0));
    assert_eq!(match_recipients(&header, &[v1, foreign]), MatchResult::None);
    assert_eq!(match_recipients(&header, &[foreign, v2, v1]), MatchResult::One(1));
    // One recipient listed twice is one recipient, not an ambiguity.
    assert_eq!(match_recipients(&header, &[v2, v2]), MatchResult::One(0));
}

/// C1: the native post-quantum recipient (`age1pq1…`, age-keygen 1.4.0's default) writes `mlkem768x25519`:
/// one arg, a 1120-byte enc, no tag, and nothing matches it.
#[test]
fn mlkem768x25519_is_classified_unlabeled_and_never_matched() {
    let made = mlkem768x25519();
    let header = header_of(&made);
    let stanza = &header.stanzas[0];
    assert_eq!(
        (stanza.kind, stanza.type_name.as_str(), stanza.args.len()),
        (StanzaKind::MlKem768X25519, "mlkem768x25519", 1)
    );
    assert_eq!(stanza.enc(), made.enc, "arg 0, 1120 bytes");
    assert_eq!(stanza.enc().map(|e| e.len()), Some(1120));
    assert_eq!(stanza.tag4(), None, "unlabeled by design");
    assert!(!stanza.kind.is_tagged());
    let candidates = [point(), point(), point()];
    assert!(candidates.iter().all(|c| !stanza.matches_point(c)));
    assert_eq!(match_recipients(&header, &candidates), MatchResult::None);
}

/// C1: the tagged hybrid (`age1tagpq1…`) as age 1.4.0 writes it. Its tag is the v2 rule over the WHOLE
/// 1249-byte recipient with the hybrid's salt; no classic point matches it, not even the hybrid key's own
/// P-256 half, and not even when its tag is what a classic rule gives that half (bait).
#[test]
fn mlkem768p256tagv2_is_classified_and_never_matched() {
    let (hybrid, own) = hybrid_recipient();
    assert_eq!((hybrid.len(), hybrid[1184]), (1249, 0x04), "the encapsulation key, then the uncompressed point");
    assert_eq!(compress(&hybrid[1184..]), own, "compress: aws-lc-rs's compressed form of the same key");
    let made = mlkem768p256tagv2_to(&hybrid);
    let header = header_of(&made);
    let stanza = &header.stanzas[0];
    assert_eq!(
        (stanza.kind, stanza.type_name.as_str()),
        (StanzaKind::MlKem768P256TagV2, "mlkem768p256tagv2")
    );
    let (tag, enc) = (stanza.tag4().unwrap(), stanza.enc().unwrap());
    assert_eq!((Some(tag), Some(&enc)), (made.tag, made.enc.as_ref()));
    assert_eq!((enc.len(), enc[1088]), (1153, 0x04), "the ML-KEM-768 ciphertext, then a point");
    assert_eq!(tag_v2(MLKEM768P256TAGV2_SALT, &enc, &hybrid), tag);
    assert_ne!(tag_v2(P256TAGV2_SALT, &enc, &hybrid), tag, "the hybrid's salt");
    assert_ne!(tag_v2(MLKEM768P256TAGV2_SALT, &enc, &hybrid[1184..]), tag, "the whole recipient, not its P-256 half");

    let candidates = [own, point(), point()];
    assert!(candidates.iter().all(|c| !stanza.matches_point(c)));
    assert_eq!(match_recipients(&header, &candidates), MatchResult::None);
    assert_bait_never_matches(&classic_bait("mlkem768p256tagv2", &own), StanzaKind::MlKem768P256TagV2, &own);
}

/// C1, synthetic (age 1.4.0 writes only v2): a legacy `mlkem768p256tag` stanza (upstream `Tag()`: salt
/// "age-encryption.org/mlkem768p256tag", over the P-256 half only, the hash cut to 4 bytes) is classified with
/// its 1153-byte enc and never matched, not even with a classic rule's tag for its own P-256 half (bait).
#[test]
fn legacy_mlkem768p256tag_is_classified_and_never_matched() {
    let (hybrid, own) = hybrid_recipient();
    let made = mlkem768p256tag_to(&hybrid);
    let header = header_of(&made);
    let stanza = &header.stanzas[0];
    assert_eq!(
        (stanza.kind, stanza.type_name.as_str()),
        (StanzaKind::MlKem768P256Tag, "mlkem768p256tag")
    );
    assert_eq!(stanza.tag4(), made.tag);
    assert_eq!(stanza.enc(), made.enc, "arg 1, 1153 bytes");
    assert_eq!(stanza.enc().map(|e| e.len()), Some(1153));
    let candidates = [own, point(), point()];
    assert!(candidates.iter().all(|c| !stanza.matches_point(c)));
    assert_eq!(match_recipients(&header, &candidates), MatchResult::None);
    assert_bait_never_matches(&classic_bait("mlkem768p256tag", &own), StanzaKind::MlKem768P256Tag, &own);
}

/// C1, synthetic (age refuses to mix classic and post-quantum recipients): v1, v2 and native post-quantum
/// stanzas in one header. Each stanza is read by its own kind's rule, and only the two tagged classic ones
/// match.
#[test]
fn mixed_v1_v2_and_post_quantum_header() {
    let (v1, v2, foreign) = (point(), point(), point());
    let (hybrid, _) = hybrid_recipient();
    let made = [p256tag_to(&v1), p256tagv2_to(&v2), mlkem768x25519(), mlkem768p256tagv2_to(&hybrid)];
    let header = parse(&age_file(&made.each_ref().map(|m| m.text.as_str()))).unwrap();
    assert_eq!(
        kinds(&header),
        [StanzaKind::P256Tag, StanzaKind::P256TagV2, StanzaKind::MlKem768X25519, StanzaKind::MlKem768P256TagV2]
    );
    let tagged: Vec<bool> = header.stanzas.iter().map(|s| s.tag4().is_some()).collect();
    assert_eq!(tagged, [true, true, false, true]);
    let enc: Vec<Option<usize>> = header.stanzas.iter().map(|s| s.enc().map(|e| e.len())).collect();
    assert_eq!(enc, [Some(65), Some(65), Some(1120), Some(1153)]);
    for (s, m) in header.stanzas.iter().zip(&made) {
        assert_eq!((s.tag4(), s.enc()), (m.tag, m.enc.clone()), "{}", s.type_name);
    }

    let by_v1: Vec<bool> = header.stanzas.iter().map(|s| s.matches_point(&v1)).collect();
    let by_v2: Vec<bool> = header.stanzas.iter().map(|s| s.matches_point(&v2)).collect();
    assert_eq!((by_v1, by_v2), (vec![true, false, false, false], vec![false, true, false, false]));
    assert_eq!(match_recipients(&header, &[foreign, v1]), MatchResult::One(1));
    assert_eq!(match_recipients(&header, &[v2, foreign]), MatchResult::One(0));
    assert_eq!(match_recipients(&header, &[v2, foreign, v1]), MatchResult::Ambiguous(vec![2, 0]));
    assert_eq!(match_recipients(&header, &[foreign]), MatchResult::None);
}

/// C1: a tag only for tagged kinds (an `X25519` share or an unknown type's arg that happens to decode to 4
/// bytes is no tag), and an enc only at its kind's exact size.
#[test]
fn tags_and_encs_are_read_per_kind() {
    let header = parse(&synthetic(&[
        "-> X25519 AAAAAA\n\n",
        "-> future-tag AAAAAA\n\n",
        "-> p256tagv2 AAAAAA AAAA\n\n",
        "-> piv-p256 AAAAAA AAAA\n\n",
    ]))
    .unwrap();
    assert_eq!(kinds(&header), [StanzaKind::X25519, StanzaKind::Other, StanzaKind::P256TagV2, StanzaKind::PivP256]);
    let tags: Vec<Option<[u8; 4]>> = header.stanzas.iter().map(Stanza::tag4).collect();
    assert_eq!(tags, [None, None, Some([0; 4]), Some([0; 4])]);
    assert!(header.stanzas.iter().all(|s| s.enc().is_none()), "no enc of its kind's size");
    let any = point();
    assert!(header.stanzas.iter().all(|s| !s.matches_point(&any)));
}

/// C1: age's own SSH stanzas (`age -R` with an `ssh-ed25519 AAAA…` or `ssh-rsa AAAA…` public key) are known
/// kinds, not `Other`. Their arg 0 is the SSH key's tag, never read: no tag, no enc, and no enclave key matches
/// them, not even when it equals a candidate's static `piv-p256` tag.
#[test]
fn ssh_stanzas_are_known_and_never_matched() {
    let candidates = [point(), point(), point()];
    let piv = b64(&reference_piv_p256(&candidates[0]));
    let share = b64(&x25519_public());
    let header = parse(&synthetic(&[
        &format!("-> ssh-ed25519 {piv} {share}\n{share}\n"),
        &format!("-> ssh-rsa {piv}\n{share}\n"),
    ]))
    .unwrap();
    assert_eq!(kinds(&header), [StanzaKind::SshEd25519, StanzaKind::SshRsa]);
    for s in &header.stanzas {
        assert!(!s.kind.is_tagged(), "{}", s.type_name);
        assert_eq!((s.tag4(), s.enc()), (None, None), "{}", s.type_name);
        assert!(candidates.iter().all(|c| !s.matches_point(c)), "{}", s.type_name);
    }
    assert_eq!(match_recipients(&header, &candidates), MatchResult::None);
    // The same tag in a `piv-p256` stanza matches: only the kind differs.
    let piv_header = parse(&synthetic(&[&format!("-> piv-p256 {piv} {}\n\n", b64(&point()))])).unwrap();
    assert_eq!(match_recipients(&piv_header, &candidates), MatchResult::One(0));
}

/// C1: the args are exact (C2SP: an identity MUST reject a tagged stanza without exactly two, an
/// `mlkem768x25519` one without exactly one). Stanzas as age writes them, with one arg added or taken away,
/// keep their kind but yield no tag and no enc, so they match nothing: no key is picked for a malformed file.
#[test]
fn a_stanza_without_its_kinds_args_yields_no_tag_and_no_enc() {
    let (v1, v2, foreign) = (point(), point(), point());
    let (hybrid, _) = hybrid_recipient();
    let (made_v1, made_v2) = (p256tag_to(&v1), p256tagv2_to(&v2));
    // A stanza with its first line rewritten.
    let edited = |made: &Made, edit: &dyn Fn(&str) -> String| {
        let (first, body) = made.text.split_once('\n').unwrap();
        format!("{}\n{body}", edit(first))
    };
    let add = |line: &str| format!("{line} AAAA");
    let drop_tag = |line: &str| {
        let words: Vec<&str> = line.split(' ').collect();
        [&words[..2], &words[3..]].concat().join(" ")
    };
    let blocks = [
        edited(&made_v1, &add),
        edited(&made_v2, &add),
        edited(&made_v2, &drop_tag),
        edited(&mlkem768p256tagv2_to(&hybrid), &add),
        edited(&mlkem768x25519(), &add),
    ];
    let header = parse(&age_file(&blocks)).unwrap();
    let shape: Vec<(StanzaKind, usize)> = header.stanzas.iter().map(|s| (s.kind, s.args.len())).collect();
    assert_eq!(
        shape,
        [
            (StanzaKind::P256Tag, 3),
            (StanzaKind::P256TagV2, 3),
            (StanzaKind::P256TagV2, 1),
            (StanzaKind::MlKem768P256TagV2, 3),
            (StanzaKind::MlKem768X25519, 2)
        ]
    );
    for s in &header.stanzas {
        assert_eq!((s.tag4(), s.enc()), (None, None), "{} with {} args", s.type_name, s.args.len());
    }
    let candidates = [v1, v2, foreign];
    assert!(header.stanzas.iter().all(|s| candidates.iter().all(|c| !s.matches_point(c))));
    assert_eq!(match_recipients(&header, &candidates), MatchResult::None);
    // The same stanzas as written do match: only the arg count differs.
    let intact = parse(&age_file(&[&made_v1.text, &made_v2.text])).unwrap();
    assert_eq!(match_recipients(&intact, &[foreign, v2]), MatchResult::One(1));
    assert_eq!(match_recipients(&intact, &[v1]), MatchResult::One(0));
}

// ---- layer 2: the real age --------------------------------------------------------------------------------------

/// The first age release to write the v2 tags and take `age1pq1…` and `age1tagpq1…` recipients: layer 2 needs
/// it or a newer one, of both age and age-keygen.
const REAL_AGE_FROM: (u32, u32, u32) = (1, 4, 0);

/// The installed age and age-keygen (each 1.4.0 or newer), and a private temporary directory for what they write.
struct RealAge {
    version: (u32, u32, u32),
    dir: tempfile::TempDir,
}

/// `TOOL --version` as (major, minor, patch), or why not.
fn tool_version(tool: &str) -> Result<(u32, u32, u32), String> {
    let out = Command::new(tool).arg("--version").output().map_err(|e| format!("no {tool} on PATH ({e})"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text
        .trim()
        .trim_start_matches('v')
        .split('.')
        .map(|p| p.split(|c: char| !c.is_ascii_digit()).next().unwrap_or_default().parse::<u32>().ok());
    match (out.status.success(), parts.next().flatten(), parts.next().flatten(), parts.next().flatten()) {
        (true, Some(a), Some(b), Some(c)) => Ok((a, b, c)),
        _ => Err(format!("{tool} --version printed {:?}", text.trim())),
    }
}

impl RealAge {
    /// The real age when PATH has an age and an age-keygen of 1.4.0 or newer; otherwise `None` after a skip line
    /// on stderr ([`uncaptured`]), or a failure of `test` with AI_ENV_AGE_REQUIRED=1.
    fn find(test: &str) -> Option<Self> {
        let dotted = |(a, b, c): (u32, u32, u32)| format!("{a}.{b}.{c}");
        let why = match (tool_version("age"), tool_version("age-keygen")) {
            (Ok(version), Ok(keygen)) if version >= REAL_AGE_FROM && keygen >= REAL_AGE_FROM => {
                let dir = tempfile::Builder::new()
                    .prefix("ai-env-age-test-")
                    .permissions(std::fs::Permissions::from_mode(0o700))
                    .tempdir()
                    .unwrap();
                return Some(RealAge { version, dir });
            }
            (Ok(version), Ok(keygen)) => format!(
                "PATH has age {} and age-keygen {}, and both must be {} or newer",
                dotted(version),
                dotted(keygen),
                dotted(REAL_AGE_FROM)
            ),
            (Err(why), _) | (_, Err(why)) => why,
        };
        let required = std::env::var("AI_ENV_AGE_REQUIRED").is_ok_and(|v| v == "1");
        assert!(!required, "{test}: AI_ENV_AGE_REQUIRED=1, but {why}");
        uncaptured(&format!(
            "skipped: {test}: {why}; the real-age checks need age and age-keygen 1.4.0 or newer on PATH (AI_ENV_AGE_REQUIRED=1 makes this a failure)"
        ));
        None
    }

    fn dotted(&self) -> String {
        let (a, b, c) = self.version;
        format!("{a}.{b}.{c}")
    }

    /// `age -r RECIPIENT… -o DIR/NAME` over random plaintext: the file age wrote. Its post-quantum policy is
    /// age's default (AGE_PQC_REQUIRED and AGE_PQC_WARNINGS unset).
    fn encrypt(&self, name: &str, recipients: &[String]) -> Vec<u8> {
        let path = self.dir.path().join(name);
        let mut cmd = Command::new("age");
        for recipient in recipients {
            cmd.arg("-r").arg(recipient);
        }
        let mut child = cmd
            .arg("-o")
            .arg(&path)
            .env_remove("AGE_PQC_REQUIRED")
            .env_remove("AGE_PQC_WARNINGS")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A write error shows as age's own failure below.
        let _ = child.stdin.take().unwrap().write_all(&random_bytes(64));
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "age {} failed for {name}: {}", self.dotted(), String::from_utf8_lossy(&out.stderr));
        std::fs::read(&path).unwrap()
    }

    /// A fresh recipient from age-keygen: `age-keygen ARGS -o DIR/NAME`, then `age-keygen -y` of that file. With
    /// no ARGS a native post-quantum `age1pq1…` one (age-keygen 1.4.0's default), with `-pq=false` a classic
    /// X25519 `age1…` one. The identity never leaves the temporary directory, which is deleted with it.
    fn keygen(&self, name: &str, args: &[&str]) -> String {
        let identity = self.dir.path().join(name);
        let out = Command::new("age-keygen").args(args).arg("-o").arg(&identity).stdout(Stdio::null()).output().unwrap();
        assert!(out.status.success(), "age-keygen {} {args:?}: {}", self.dotted(), String::from_utf8_lossy(&out.stderr));
        let out = Command::new("age-keygen").arg("-y").arg(&identity).output().unwrap();
        assert!(out.status.success(), "age-keygen -y {}: {}", self.dotted(), String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// The stanza types of `header`, which must be `want`: a new type for an old recipient kind needs its row in
    /// src/header.rs first, then a CHECKED_RELEASES bump (src/lib.rs) and README.md's "last checked against" line
    /// (ai-env-cli's commands.rs test ties the two).
    fn assert_types(&self, header: &Header, want: &[&str], what: &str) {
        let written: Vec<&str> = header.stanzas.iter().map(|s| s.type_name.as_str()).collect();
        assert_eq!(written, want, "age {} writes other stanza types for {what}", self.dotted());
    }
}

/// C1, layer 2: age writes `p256tagv2` for a fresh `age1tag1…` recipient, alone and beside a native X25519 one
/// (a key and its recovery identity: age-keygen's classic recipient, which the crate decodes as X25519). Our rule
/// reproduces its tag, and only that recipient's point matches.
#[test]
fn real_age_p256tagv2_tags_are_reproduced() {
    let Some(age) = RealAge::find("real_age_p256tagv2_tags_are_reproduced") else { return };
    let (mine, other) = (point(), point());
    let tag_recipient = bech32("age1tag", &mine);
    let x25519 = age.keygen("x25519-identity.txt", &["-pq=false"]);
    let (hrp, key) = bech32_decode(&x25519);
    assert_eq!((hrp.as_str(), key.len()), ("age", 32), "age-keygen {} -pq=false's recipient", age.dotted());
    let key: [u8; 32] = key.try_into().unwrap();
    assert_eq!(decode_recipient(&x25519), Ok(Recipient::X25519(key)), "ai_env_age::decode_recipient of age-keygen's");
    for (name, recipients, types) in [
        ("tag.age", vec![tag_recipient.clone()], &["p256tagv2"][..]),
        ("dual.age", vec![tag_recipient.clone(), x25519.clone()], &["p256tagv2", "X25519"][..]),
    ] {
        let header = parse(&age.encrypt(name, &recipients)).unwrap_or_else(|e| panic!("{name}: {e}"));
        age.assert_types(&header, types, name);
        let stanza = &header.stanzas[0];
        assert_eq!((stanza.kind, stanza.args.len()), (StanzaKind::P256TagV2, 2), "{name}");
        let (tag, enc) = (stanza.tag4().unwrap(), stanza.enc().unwrap());
        assert_eq!((enc.len(), enc[0]), (65, 0x04), "{name}: an uncompressed ephemeral point");
        assert_eq!(tag_v2(P256TAGV2_SALT, &enc, &mine), tag, "{name}: our p256tagv2 rule gives age {}'s tag", age.dotted());
        assert_eq!(reference_p256tagv2(&enc, &mine), tag, "{name}: so does the tests' reference");
        assert_ne!(p256tag_tag(&enc, &mine), tag, "{name}: not the v1 rule");
        assert_eq!(match_recipients(&header, &[other, mine]), MatchResult::One(1), "{name}");
        assert_eq!(match_recipients(&header, &[other]), MatchResult::None, "{name}");
        if let Some(x) = header.stanzas.get(1) {
            assert_eq!((x.kind, x.tag4(), x.enc()), (StanzaKind::X25519, None, None), "{name}: unlabeled");
        }
    }
}

/// C1, layer 2: age writes `mlkem768p256tagv2` for a fresh `age1tagpq1…` recipient (an ML-KEM-768 key and a
/// P-256 point). Our v2 rule over the whole 1249-byte recipient reproduces its tag; no classic point matches it,
/// not even the recipient's own P-256 half.
#[test]
fn real_age_mlkem768p256tagv2_tag_is_reproduced() {
    let Some(age) = RealAge::find("real_age_mlkem768p256tagv2_tag_is_reproduced") else { return };
    let (hybrid, own) = hybrid_recipient();
    let header = parse(&age.encrypt("tagpq.age", &[bech32("age1tagpq", &hybrid)])).unwrap();
    age.assert_types(&header, &["mlkem768p256tagv2"], "an age1tagpq1 recipient");
    let stanza = &header.stanzas[0];
    assert_eq!((stanza.kind, stanza.args.len()), (StanzaKind::MlKem768P256TagV2, 2));
    let (tag, enc) = (stanza.tag4().unwrap(), stanza.enc().unwrap());
    assert_eq!((enc.len(), enc[1088]), (1153, 0x04), "the ML-KEM-768 ciphertext, then a point");
    assert_eq!(tag_v2(MLKEM768P256TAGV2_SALT, &enc, &hybrid), tag, "our mlkem768p256tagv2 rule gives age {}'s tag", age.dotted());
    assert_eq!(reference_mlkem768p256tagv2(&enc, &hybrid), tag, "so does the tests' reference");
    assert_ne!(tag_v2(MLKEM768P256TAGV2_SALT, &enc, &hybrid[1184..]), tag, "the whole recipient, not its P-256 half");
    assert_ne!(tag_v2(P256TAGV2_SALT, &enc, &hybrid), tag, "the hybrid's salt");
    let candidates = [own, point()];
    assert!(candidates.iter().all(|c| !stanza.matches_point(c)));
    assert_eq!(match_recipients(&header, &candidates), MatchResult::None);
}

/// C1, layer 2: age-keygen's default recipient (`age1pq1…`: ML-KEM-768 and X25519 keys, 1216 bytes), which the
/// crate's decoder refuses (ai-env has no post-quantum keys yet), gets an `mlkem768x25519` stanza: one 1120-byte
/// arg, no tag, never matched.
#[test]
fn real_age_mlkem768x25519_is_unlabeled() {
    let Some(age) = RealAge::find("real_age_mlkem768x25519_is_unlabeled") else { return };
    let recipient = age.keygen("pq-identity.txt", &[]);
    let (hrp, key) = bech32_decode(&recipient);
    assert_eq!((hrp.as_str(), key.len()), ("age1pq", 1216), "age-keygen {}'s default recipient", age.dotted());
    assert!(decode_recipient(&recipient).is_err(), "ai_env_age::decode_recipient takes no post-quantum recipient");
    let header = parse(&age.encrypt("pq.age", &[recipient])).unwrap();
    age.assert_types(&header, &["mlkem768x25519"], "an age1pq1 recipient");
    let stanza = &header.stanzas[0];
    assert_eq!((stanza.kind, stanza.args.len()), (StanzaKind::MlKem768X25519, 1));
    assert_eq!(stanza.enc().map(|e| e.len()), Some(1120), "arg 0");
    assert_eq!(stanza.tag4(), None, "unlabeled by design");
    let candidates = [point(), point()];
    assert_eq!(match_recipients(&header, &candidates), MatchResult::None);
}

// ---- layer 3: the archived real files ----------------------------------------------------------------------------

/// An archived recipient: its manifest name, its text, its bech32 prefix and its bytes.
struct Archived {
    name: String,
    text: String,
    hrp: String,
    bytes: Vec<u8>,
}

/// The header of the archived `file` (parsed by an earlier `file` line).
fn archived_header<'a>(files: &'a [(String, Header)], file: &str, at: &str) -> &'a Header {
    let found = files.iter().find(|(name, _)| name == file).map(|(_, header)| header);
    found.unwrap_or_else(|| panic!("{at}: no `file {file}` line before this one"))
}

/// Stanza `index` of the archived `file`.
fn archived_stanza<'a>(files: &'a [(String, Header)], file: &str, index: &str, at: &str) -> &'a Stanza {
    let index = index.parse::<usize>().unwrap_or_else(|e| panic!("{at}: {e}"));
    archived_header(files, file, at).stanzas.get(index).unwrap_or_else(|| panic!("{at}: no stanza {index}"))
}

/// Layer 3 (AI_ENV_AGE_FIXTURES=DIR): the real age files kept outside git (those committed under testdata/ until
/// C1, of Aug 2026, and the age 1.4.0 ones of Dec 2026, never committed) are parsed again and must yield what
/// DIR/manifest.txt lists (its line format is in its header): their stanza types, encs and tags; each tag
/// recomputed by our rules from the recipient it was written to (the August plugin's `p256tag` v1 ones too); and
/// the matches. Every file read besides the manifest (each `file`, and each `recipient NAME @FILE`) must be listed
/// in DIR/SHA256SUMS and match it. Every prefix of each file parses without a panic, and [`archived_invariants`]
/// holds over every archived stanza and recipient. Skipped, with a line on stderr, when the variable is unset.
#[test]
fn archived_real_fixtures() {
    let Some(dir) = std::env::var_os("AI_ENV_AGE_FIXTURES").map(PathBuf::from) else {
        uncaptured("skipped: archived_real_fixtures: AI_ENV_AGE_FIXTURES is unset; layer 3 reads the real age files archived outside git (make test sets it where data/testdata/ai-env-age exists)");
        return;
    };
    let sums_path = dir.join("SHA256SUMS");
    let sums: HashMap<String, String> = std::fs::read_to_string(&sums_path)
        .unwrap_or_else(|e| panic!("{}: {e} (every archived file is checked against it)", sums_path.display()))
        .lines()
        .filter_map(|l| l.split_once("  ").map(|(sum, name)| (name.to_owned(), sum.to_owned())))
        .collect();
    // An archived file, which SHA256SUMS must list with its hash.
    let read = |name: &str, at: &str| -> Vec<u8> {
        let path = dir.join(name);
        let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{at}: {}: {e}", path.display()));
        let want = sums.get(name).unwrap_or_else(|| panic!("{at}: {name} is not in {}", sums_path.display()));
        let got = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &data);
        assert_eq!(&hex::encode(got.as_ref()), want, "{at}: {name} is not the archived file (SHA256SUMS)");
        data
    };
    let manifest_path = dir.join("manifest.txt");
    let manifest = std::fs::read_to_string(&manifest_path).unwrap_or_else(|e| panic!("{}: {e}", manifest_path.display()));
    let mut recipients: Vec<Archived> = Vec::new();
    // (file, its header), in manifest order
    let mut files: Vec<(String, Header)> = Vec::new();
    let mut checks = 0;
    for (n, raw) in manifest.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        let at = format!("manifest.txt:{}: {line}", n + 1);
        let words: Vec<&str> = line.split_whitespace().collect();
        let recipient =
            |name: &str| recipients.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("{at}: no recipient {name}"));
        match words.as_slice() {
            [] => continue,
            ["recipient", name, value] => {
                let text = match value.strip_prefix('@') {
                    Some(file) => String::from_utf8(read(file, &at)).unwrap().trim().to_owned(),
                    None => (*value).to_owned(),
                };
                let (hrp, bytes) = bech32_decode(&text);
                recipients.push(Archived { name: (*name).to_owned(), text, hrp, bytes });
            }
            ["size", name, hrp, bytes] => {
                let r = recipient(name);
                assert_eq!((r.hrp.as_str(), r.bytes.len().to_string()), (*hrp, (*bytes).to_owned()), "{at}");
            }
            ["file", file, types @ ..] => {
                let data = read(file, &at);
                assert!(is_age(&data), "{at}");
                for cut in 0..data.len() {
                    let _ = parse(&data[..cut]);
                }
                let header = parse(&data).unwrap_or_else(|e| panic!("{at}: {e}"));
                let written: Vec<&str> = header.stanzas.iter().map(|s| s.type_name.as_str()).collect();
                assert_eq!(written, types, "{at}");
                files.push(((*file).to_owned(), header));
            }
            ["enc", file, index, size] => {
                let want = (*size != "none").then(|| size.parse::<usize>().unwrap());
                assert_eq!(archived_stanza(&files, file, index, &at).enc().map(|e| e.len()), want, "{at}");
            }
            ["tag", file, index, tag] => {
                let want = (*tag != "none").then(|| (*tag).to_owned());
                assert_eq!(archived_stanza(&files, file, index, &at).tag4().map(hex::encode), want, "{at}");
            }
            ["rule", file, index, rule, name, tag] => {
                let enc = archived_stanza(&files, file, index, &at).enc().unwrap_or_else(|| panic!("{at}: no enc"));
                let key = &recipient(name).bytes;
                let point = || -> [u8; 33] { key.as_slice().try_into().unwrap_or_else(|_| panic!("{at}: not a point")) };
                let got = match *rule {
                    "p256tag" => p256tag_tag(&enc, &point()),
                    "p256tagv2" => tag_v2(P256TAGV2_SALT, &enc, key),
                    "mlkem768p256tagv2" => tag_v2(MLKEM768P256TAGV2_SALT, &enc, key),
                    "mlkem768p256tag" => reference_mlkem768p256tag(&enc, key),
                    other => panic!("{at}: unknown rule {other}"),
                };
                assert_eq!(hex::encode(got), *tag, "{at}");
            }
            ["match", file, rest @ ..] => {
                let (names, result) = match rest.iter().position(|w| *w == "=>") {
                    Some(i) if i + 2 == rest.len() => (&rest[..i], rest[i + 1]),
                    _ => panic!("{at}: expected NAME... => RESULT"),
                };
                let points: Vec<[u8; 33]> = names
                    .iter()
                    .map(|name| match decode_recipient(&recipient(name).text) {
                        Ok(Recipient::Tag(point)) => point,
                        other => panic!("{at}: {name} is not an age1tag1 recipient: {other:?}"),
                    })
                    .collect();
                let want = match result.split_once(':') {
                    None if result == "none" => MatchResult::None,
                    Some(("one", i)) => MatchResult::One(i.parse().unwrap()),
                    Some(("ambiguous", list)) => MatchResult::Ambiguous(list.split(',').map(|i| i.parse().unwrap()).collect()),
                    _ => panic!("{at}: unknown result {result}"),
                };
                assert_eq!(match_recipients(archived_header(&files, file, &at), &points), want, "{at}");
            }
            _ => panic!("{at}: not a manifest line"),
        }
        checks += 1;
    }
    assert!(checks > 0 && !files.is_empty(), "{}: checked nothing", manifest_path.display());
    let invariants = archived_invariants(&files, &recipients);
    uncaptured(&format!(
        "archived_real_fixtures: {checks} manifest lines, then {invariants} checks of every archived recipient and stanza, over {} files in {}",
        files.len(),
        dir.display()
    ));
}

/// What every archived recipient and stanza must hold beyond the manifest's lines, whatever the archive holds (what
/// the real files' old tests checked of each). Returns how many checks ran.
/// * Each recipient decodes with `decode_recipient` as with the tests' bech32: `age1tag1…` and `age1se1…` to their
///   point, `age1…` to its X25519 key; any other kind is refused (no post-quantum one yet). A hybrid `age1tagpq1…`
///   key ends with an uncompressed point (0x04 at 1184).
/// * A classic tagged stanza's enc is an uncompressed point (0x04), a hybrid's ends with one (0x04 at 1088).
/// * Each tag comes from exactly one (rule, recipient) pair of every rule over every archived recipient, and the
///   rule is its kind's own: a `p256tag` file is never read with the v2 rule, a hybrid's tag never comes from the
///   classic salt or from its P-256 half alone.
/// * A classic tagged stanza matches the one point its rule named; a post-quantum one matches none, not even its
///   recipient's own P-256 half.
fn archived_invariants(files: &[(String, Header)], recipients: &[Archived]) -> usize {
    let mut checks = 0;
    // Every classic point (an age1tag1 or age1se1 recipient's, or a hybrid key's own P-256 half, compressed), and
    // every hybrid key.
    let mut points: Vec<(String, [u8; 33])> = Vec::new();
    let mut hybrids: Vec<(&str, &[u8])> = Vec::new();
    for r in recipients {
        let decoded = decode_recipient(&r.text);
        match r.hrp.as_str() {
            "age1tag" | "age1se" => {
                let point: [u8; 33] = r.bytes.as_slice().try_into().unwrap_or_else(|_| panic!("{}: not 33 bytes", r.name));
                let want = if r.hrp == "age1tag" { Recipient::Tag(point) } else { Recipient::Se(point) };
                assert_eq!(decoded, Ok(want), "{}: decode_recipient", r.name);
                points.push((r.name.clone(), point));
            }
            "age" => {
                let key: [u8; 32] = r.bytes.as_slice().try_into().unwrap_or_else(|_| panic!("{}: not 32 bytes", r.name));
                assert_eq!(decoded, Ok(Recipient::X25519(key)), "{}: decode_recipient", r.name);
            }
            hrp => {
                assert!(decoded.is_err(), "{}: decode_recipient takes no {hrp}1… recipient", r.name);
                if hrp == "age1tagpq" {
                    let marker = (r.bytes.len(), r.bytes.get(1184).copied());
                    assert_eq!(marker, (1249, Some(0x04)), "{}: an ML-KEM-768 key, then an uncompressed point", r.name);
                    points.push((format!("{}'s P-256 half", r.name), compress(&r.bytes[1184..])));
                    hybrids.push((&r.name, &r.bytes));
                }
            }
        }
        checks += 1;
    }
    for (file, header) in files {
        for (i, s) in header.stanzas.iter().enumerate() {
            let at = format!("{file} stanza {i} ({})", s.type_name);
            let enc = s.enc();
            // (its size, where its point starts)
            let shape = match s.kind {
                StanzaKind::P256Tag | StanzaKind::P256TagV2 => Some((65, 0)),
                StanzaKind::MlKem768P256Tag | StanzaKind::MlKem768P256TagV2 => Some((1153, 1088)),
                _ => None,
            };
            if let Some((len, start)) = shape {
                let e = enc.as_ref().unwrap_or_else(|| panic!("{at}: no enc"));
                assert_eq!((e.len(), e[start]), (len, 0x04), "{at}: an uncompressed ephemeral point at {start}");
                checks += 1;
            }
            let Some(tag) = s.tag4() else { continue };
            // Every (rule, recipient) pair that gives this tag.
            let mut hits: Vec<(&str, String)> = Vec::new();
            for (name, p) in &points {
                if piv_p256_tag(p) == tag {
                    hits.push(("piv-p256", name.clone()));
                }
                if let Some(e) = &enc {
                    if p256tag_tag(e, p) == tag {
                        hits.push(("p256tag", name.clone()));
                    }
                    if tag_v2(P256TAGV2_SALT, e, p) == tag {
                        hits.push(("p256tagv2", name.clone()));
                    }
                    if tag_v2(MLKEM768P256TAGV2_SALT, e, p) == tag {
                        hits.push(("the hybrid's salt over a point", name.clone()));
                    }
                }
            }
            for (name, h) in &hybrids {
                if let Some(e) = &enc {
                    if tag_v2(MLKEM768P256TAGV2_SALT, e, h) == tag {
                        hits.push(("mlkem768p256tagv2", name.to_string()));
                    }
                    if reference_mlkem768p256tag(e, h) == tag {
                        hits.push(("mlkem768p256tag", name.to_string()));
                    }
                    if tag_v2(P256TAGV2_SALT, e, h) == tag {
                        hits.push(("the classic salt over a hybrid", name.to_string()));
                    }
                    if tag_v2(MLKEM768P256TAGV2_SALT, e, &h[1184..]) == tag {
                        hits.push(("the hybrid's salt over its P-256 half", name.to_string()));
                    }
                }
            }
            // The tagged kinds' rules carry their type's name.
            let own = s.type_name.as_str();
            assert!(hits.len() == 1 && hits[0].0 == own, "{at}: tag {} comes from {hits:?}, not from its own rule alone", hex::encode(tag));
            let matched: Vec<&str> = points.iter().filter(|(_, p)| s.matches_point(p)).map(|(name, _)| name.as_str()).collect();
            let classic = matches!(s.kind, StanzaKind::P256Tag | StanzaKind::P256TagV2 | StanzaKind::PivP256);
            let want: Vec<&str> = if classic { vec![hits[0].1.as_str()] } else { vec![] };
            assert_eq!(matched, want, "{at}: the archived points it matches");
            checks += 2;
        }
    }
    checks
}

/// Not a fixture: tests/common's bech32 round-trips through the crate's decoder and its own, without the
/// 90-character limit, so layer 2's long recipients are what age expects.
#[test]
fn bech32_round_trips() {
    let (hybrid, _) = hybrid_recipient();
    let long = bech32("age1tagpq", &hybrid);
    assert!(long.starts_with("age1tagpq1") && long.len() > 1990, "{}", long.len());
    assert_eq!(bech32_decode(&long), ("age1tagpq".to_owned(), hybrid));
    let p = point();
    assert_eq!(bech32_decode(&bech32("age1tag", &p)), ("age1tag".to_owned(), p.to_vec()));
    assert!(decode_recipient(&bech32("age1tag", &p[..32])).is_err(), "32 bytes are no point");
}
