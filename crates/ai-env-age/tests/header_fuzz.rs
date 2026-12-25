//! Property tests: the header parser must never panic and never accept
//! structurally broken input, no matter what bytes arrive. The valid file they
//! cut is made when they run (tests/common/mod.rs): nothing is committed.
mod common;

use ai_env_age::{parse, ParseError, StanzaKind, MAGIC_LINE};
use proptest::prelude::*;
use std::sync::OnceLock;

/// A valid age file with a stanza of every kind, made once per run, and the
/// length of its header (through the MAC line).
fn every_kind() -> &'static (Vec<u8>, usize) {
    static FILE: OnceLock<(Vec<u8>, usize)> = OnceLock::new();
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
        (data, end)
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
