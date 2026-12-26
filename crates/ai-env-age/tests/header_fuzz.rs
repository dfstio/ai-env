//! Property tests: the header parser, the recipient decoder and the matcher
//! must never panic, and the first two never accept structurally broken input,
//! no matter what bytes arrive. The valid file and the recipients they change
//! are made when they run (tests/common/mod.rs): nothing is committed.
mod common;

use ai_env_age::{decode_recipient, parse, ParseError, Recipient, StanzaKind, MAGIC_LINE};
use common::CHARSET;
use proptest::prelude::*;
use std::sync::OnceLock;

/// Each recipient kind's prefix and its key's size.
const RECIPIENTS: [(&str, usize); 5] =
    [("age1tag", 33), ("age1se", 33), ("age1tagpq", 1249), ("age1pq", 1216), ("age", 32)];

/// An age file and the length of its header (through the MAC line).
type File = (Vec<u8>, usize);

/// A valid age file with a stanza of every kind, made once per run.
fn every_kind() -> &'static File {
    &every_kind_and_its_recipients().0
}

/// [`every_kind`]'s file, and a recipient of each kind: the first three are
/// those its tagged stanzas are for.
fn every_kind_and_its_recipients() -> &'static (File, [Recipient; 5]) {
    static FILE: OnceLock<(File, [Recipient; 5])> = OnceLock::new();
    FILE.get_or_init(|| {
        let point = common::p256_point().0;
        let (hybrid, _) = common::hybrid_recipient();
        let data = common::age_file(&[
            common::p256tag_to(&point).text,
            common::p256tagv2_to(&point).text,
            common::piv_p256_to(&point).text,
            common::mlkem768p256tag_to(&hybrid).text,
            common::mlkem768p256tagv2_to(&hybrid).text,
            common::x25519().text,
            common::mlkem768x25519().text,
            common::scrypt().text,
            common::ssh_ed25519().text,
            common::ssh_rsa().text,
            common::stanza_text("future-kind", &[common::b64(&common::random_bytes(4))], &[]),
        ]);
        let mac = data.windows(5).position(|w| w == b"\n--- ").expect("a MAC line") + 1;
        let end = mac + data[mac..].iter().position(|&b| b == b'\n').expect("its end") + 1;
        let x25519 = common::x25519_public();
        let pq = [&common::mlkem768_public()[..], &x25519[..]].concat();
        let recipients = [
            Recipient::Tag(point),
            Recipient::Se(point),
            Recipient::TagPq(hybrid.try_into().expect("1249 bytes")),
            Recipient::Pq(pq.try_into().expect("1216 bytes")),
            Recipient::X25519(x25519),
        ];
        ((data, end), recipients)
    })
}

proptest! {
    // No regression file: by default a failure writes its shrunk input next to
    // this file (tests/header_fuzz.proptest-regressions: no directory above
    // tests/ holds a lib.rs or main.rs), and that input would be the run's
    // random bytes. It could not replay anyway: every_kind() is made afresh
    // each run. A failure still prints its minimal input.
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    /// Arbitrary bytes: parse never panics.
    #[test]
    fn parse_never_panics(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = parse(&data);
    }

    /// Arbitrary bytes after a valid magic line: never panics.
    #[test]
    fn parse_never_panics_with_magic(tail in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let mut data = format!("{MAGIC_LINE}\n").into_bytes();
        data.extend_from_slice(&tail);
        let _ = parse(&data);
    }

    /// Every truncation of a valid file errors (never panics, never succeeds
    /// with a bogus header) — except lengths that still contain the full header.
    #[test]
    fn truncations_never_panic(cut in any::<proptest::sample::Index>()) {
        let (full, header) = every_kind();
        let cut = cut.index(full.len() + 1);
        prop_assert_eq!(parse(&full[..cut]).is_ok(), cut >= *header, "cut at {}", cut);
    }

    /// Stanza-count bombs are capped, not allocated.
    #[test]
    fn stanza_bomb_is_rejected(n in 65usize..300) {
        let stanza = common::x25519().text;
        let mut data = format!("{MAGIC_LINE}\n");
        for _ in 0..n {
            data.push_str(&stanza);
        }
        data.push_str(&format!("--- {}\n", common::b64(&common::random_bytes(32))));
        prop_assert_eq!(parse(data.as_bytes()).unwrap_err(), ParseError::TooLarge("stanza count"));
        // The same stanza within the cap parses: the bomb is refused for its count alone.
        let within = format!("{MAGIC_LINE}\n{}--- {}\n", stanza.repeat(64), common::b64(&common::random_bytes(32)));
        prop_assert!(parse(within.as_bytes()).is_ok());
    }

    /// Arbitrary text is no recipient, and decoding it never panics.
    #[test]
    fn arbitrary_text_is_no_recipient(text in any::<String>()) {
        prop_assert!(decode_recipient(&text).is_err());
    }

    /// Neither is a recipient's prefix before random characters of the
    /// alphabet, at any length: the checksum says so.
    #[test]
    fn random_characters_are_no_recipient(
        kind in 0..RECIPIENTS.len(),
        data in proptest::collection::vec(proptest::sample::select(&CHARSET[..]), 0..2200),
    ) {
        let text = format!("{}1{}", RECIPIENTS[kind].0, String::from_utf8(data).expect("ASCII"));
        prop_assert!(decode_recipient(&text).is_err());
    }

    /// Random bytes encoded under a prefix decode at that kind's size alone,
    /// and then to those bytes; a P-256 point also by its first byte.
    #[test]
    fn a_recipient_has_its_kinds_size_and_point(
        kind in 0..RECIPIENTS.len(),
        len in proptest::option::weighted(0.3, 0..1300usize),
        first in prop_oneof![Just(0x02u8), Just(0x03), Just(0x04), any::<u8>()],
    ) {
        let (hrp, size) = RECIPIENTS[kind];
        let mut key = common::random_bytes(len.unwrap_or(size));
        let point = if hrp == "age1tagpq" { 1184 } else { 0 };
        if let Some(byte) = key.get_mut(point) {
            *byte = first;
        }
        let right_point = match hrp {
            "age1tag" | "age1se" => first == 0x02 || first == 0x03,
            "age1tagpq" => first == 0x04,
            _ => true,
        };
        let bytes = decode_recipient(&common::bech32(hrp, &key)).ok().map(|r| match r {
            Recipient::Tag(p) | Recipient::Se(p) => p.to_vec(),
            Recipient::TagPq(k) => k.to_vec(),
            Recipient::Pq(k) => k.to_vec(),
            Recipient::X25519(k) => k.to_vec(),
        });
        prop_assert_eq!(bytes, (key.len() == size && right_point).then_some(key), "{}", hrp);
    }

    /// One character of a recipient changed to another of the alphabet: the
    /// checksum refuses it, in the long strings of the hybrids too.
    #[test]
    fn a_changed_character_is_refused(
        kind in 0..RECIPIENTS.len(),
        at in any::<proptest::sample::Index>(),
        other in 1..32usize,
    ) {
        let (hrp, size) = RECIPIENTS[kind];
        let mut key = common::random_bytes(size);
        match hrp {
            "age1tag" | "age1se" => key[0] = 0x02,
            "age1tagpq" => key[1184] = 0x04,
            _ => {}
        }
        let mut text = common::bech32(hrp, &key).into_bytes();
        prop_assert!(decode_recipient(std::str::from_utf8(&text).expect("ASCII")).is_ok());
        let at = hrp.len() + 1 + at.index(text.len() - hrp.len() - 1);
        let old = CHARSET.iter().position(|&c| c == text[at]).expect("of the alphabet");
        text[at] = CHARSET[(old + other) % 32];
        prop_assert_eq!(
            decode_recipient(std::str::from_utf8(&text).expect("ASCII")),
            Err(ParseError::Malformed("bech32: bad checksum"))
        );
    }

    /// Bytes of a valid header changed at random: where it still parses,
    /// matching never panics, a hybrid's stanza never matches another kind of
    /// recipient, and an untagged stanza or recipient never matches at all.
    #[test]
    fn matching_a_changed_header_never_panics(
        changes in proptest::collection::vec((any::<proptest::sample::Index>(), 0x20u8..0x7f), 0..6),
    ) {
        let ((full, header), recipients) = every_kind_and_its_recipients();
        let mut data = full[..*header].to_vec();
        for (at, byte) in &changes {
            data[at.index(*header)] = *byte;
        }
        let Ok(parsed) = parse(&data) else { return Ok(()) };
        let [tag, se, tagpq, pq, x25519] = recipients;
        for s in &parsed.stanzas {
            let classic = s.matches(tag);
            prop_assert_eq!(classic, s.matches(se), "one point: {}", s.type_name);
            let hybrid = matches!(s.kind, StanzaKind::MlKem768P256Tag | StanzaKind::MlKem768P256TagV2);
            prop_assert!(!(classic && (hybrid || !s.kind.is_tagged())), "{}", s.type_name);
            prop_assert!(!s.matches(tagpq) || hybrid, "the classic stanzas are for another point: {}", s.type_name);
            prop_assert!(!s.matches(pq) && !s.matches(x25519), "{}", s.type_name);
        }
    }
}

#[test]
fn crlf_is_reported_distinctly() {
    let data = format!("{MAGIC_LINE}\r\nrest");
    assert_eq!(parse(data.as_bytes()).unwrap_err(), ai_env_age::ParseError::CrLf);
}

/// The file `truncations_never_panic` cuts parses, a stanza of each kind in order.
#[test]
fn valid_file_parses() {
    let (data, header) = every_kind();
    let kinds: Vec<StanzaKind> = parse(data).unwrap().stanzas.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            StanzaKind::P256Tag,
            StanzaKind::P256TagV2,
            StanzaKind::PivP256,
            StanzaKind::MlKem768P256Tag,
            StanzaKind::MlKem768P256TagV2,
            StanzaKind::X25519,
            StanzaKind::MlKem768X25519,
            StanzaKind::Scrypt,
            StanzaKind::SshEd25519,
            StanzaKind::SshRsa,
            StanzaKind::Other
        ]
    );
    assert!(parse(&data[..*header]).is_ok(), "the header alone");
    assert!(parse(&data[..header - 1]).is_err(), "without its last newline");
}

/// The recipients `matching_a_changed_header_never_panics` tries match the
/// unchanged file's tagged stanzas, each its own.
#[test]
fn valid_file_is_matched_by_its_recipients() {
    let ((data, _), recipients) = every_kind_and_its_recipients();
    let stanzas = parse(data).unwrap().stanzas;
    let matched: Vec<Vec<usize>> = recipients
        .iter()
        .map(|r| stanzas.iter().enumerate().filter(|(_, s)| s.matches(r)).map(|(i, _)| i).collect())
        .collect();
    assert_eq!(matched, [vec![0, 1, 2], vec![0, 1, 2], vec![3, 4], vec![], vec![]]);
}
