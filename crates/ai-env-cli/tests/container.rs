//! Container format tests — the G6-frozen behavior, exercised through the
//! `ai_env_cli` library (no `#[path]` includes of src/).
#[path = "common/age_material.rs"]
mod age_material;

use age_material::{
    age_file, bech32, hybrid_recipient, mlkem768p256tagv2_stanza, mlkem768x25519_stanza,
    p256tagv2_stanza, pq_recipient, random_bytes, stand_in_hybrid, stand_in_point, stanza,
    tag_recipient, x25519_recipient,
};
use ai_env_cli::container;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

/// A syntactically valid binary age blob for payload tests, new at each call.
fn fake_age_blob() -> Vec<u8> {
    age_file(&[stanza("X25519", &[&random_bytes(32)], 32)])
}

#[test]
fn roundtrip() {
    let blob = fake_age_blob();
    let text = container::write(&blob);
    assert!(container::has_marker(&text));
    assert!(container::detect(&text));
    let read = container::read(&text).unwrap();
    assert_eq!(read.data, blob);
    assert_eq!(read.version, 1);
    // Single-line payload, unquoted (docker G7).
    let data_line = text.lines().find(|l| l.starts_with("AI_ENV_DATA=")).unwrap();
    assert!(!data_line.contains('"'));
    assert_eq!(text.lines().filter(|l| l.starts_with("AI_ENV_DATA=")).count(), 1);
}

#[test]
fn tolerates_crlf_and_hand_quoting() {
    let blob = fake_age_blob();
    let b64 = B64.encode(&blob);
    // CRLF checkout:
    let crlf = format!("AI_ENV=1\r\nAI_ENV_DATA={b64}\r\n");
    assert_eq!(container::read(&crlf).unwrap().data, blob);
    // Someone hand-quoted the value:
    let quoted = format!("AI_ENV=1\nAI_ENV_DATA=\"{b64}\"\n");
    assert_eq!(container::read(&quoted).unwrap().data, blob);
}

/// A new payload takes the old one's place alone: comments, notes, line ends,
/// a line that only repeats the name and a missing last newline stay. What
/// docker could not read is refused.
#[test]
fn a_new_payload_leaves_the_rest_of_the_text() {
    let (old, new) = (fake_age_blob(), age_file(&[mlkem768x25519_stanza()]));
    let (was, is) = (B64.encode(&old), B64.encode(&new));
    let annotated = container::write_annotated(&old, &[("kind", "test")]).unwrap();
    for (before, value) in [
        (annotated.clone(), was.clone()),
        (format!("# mine\n{annotated}\n# end"), was.clone()),
        (annotated.replace('\n', "\r\n"), was.clone()),
        (format!("AI_ENV=1\nAI_ENV_DATA=\"{was}\"\nX=1\nAI_ENV_DATA=second\n"), format!("\"{was}\"")),
        (format!("AI_ENV=1\nAI_ENV_DATA={was}"), was.clone()),
    ] {
        let after = container::with_ciphertext(&before, &new).unwrap();
        assert_eq!(after, before.replacen(&value, &is, 1));
        assert_eq!(container::read(&after).unwrap().data, new);
    }
    let long = [new, random_bytes(container::LINE_LIMIT / 4 * 3)].concat();
    let refused = container::with_ciphertext(&annotated, &long).unwrap_err().to_string();
    assert!(refused.contains("docker reads at most 65536"), "{refused}");
    assert!(container::with_ciphertext("A=1\n", &old).is_err(), "no container");
}

#[test]
fn rejects_broken_containers() {
    // Marker but no data.
    assert!(container::read("AI_ENV=1\n").is_err());
    // Bad base64.
    assert!(container::read("AI_ENV=1\nAI_ENV_DATA=!!!\n").is_err());
    // Valid base64, not age.
    let junk = B64.encode(b"not age at all");
    assert!(container::read(&format!("AI_ENV=1\nAI_ENV_DATA={junk}\n")).is_err());
    // No marker at all.
    assert!(!container::has_marker("FOO=bar\n"));
    assert!(container::read("FOO=bar\n").is_err());
    // Future version is a clean "upgrade" error, not corrupt.
    let b64 = B64.encode(fake_age_blob());
    let future = format!("AI_ENV=1\nAI_ENV_VERSION=2\nAI_ENV_DATA={b64}\n");
    let err = container::read(&future).unwrap_err();
    assert_eq!(err.exit_code(), 1, "future version should ask to upgrade, got {err}");
}

#[test]
fn plaintext_with_ai_env_var_is_not_detected() {
    // A legitimate plaintext .env that happens to define AI_ENV=1 but has no
    // decodable payload must NOT be detected as a container.
    assert!(!container::detect("AI_ENV=1\nOTHER=x\n"));
}

#[test]
fn size_cap_math_stays_under_dockers_line_limit() {
    // The whole point of MAX_PLAINTEXT: the emitted AI_ENV_DATA line must
    // stay under docker's 65,536-byte line cap (observed live in gate G7).
    let overhead = 500; // age header for a few recipients + MAC + framing
    let encoded = 4 * (container::MAX_PLAINTEXT + overhead) / 3;
    assert!(
        "AI_ENV_DATA=".len() + encoded < 65_536,
        "MAX_PLAINTEXT too large for docker --env-file"
    );
}

/// An age file of `stanzas` holding `n` bytes of plaintext (one chunk).
fn holding(n: usize, stanzas: &[String]) -> Vec<u8> {
    let mut file = age_file(stanzas);
    file.truncate(file.len() - 64);
    file.extend(random_bytes(16 + n + 16)); // the nonce, the bytes, their tag
    file
}

/// What a file sealed to a key may hold follows its recipients: 45,870 bytes
/// for a post-quantum pair, whose stanzas take 3.2 KB, and never more than
/// MAX_PLAINTEXT. At the limit the `AI_ENV_DATA=` line is one docker reads
/// (65,536 bytes with its newline); where the line decides, a byte more is
/// one it does not, and is refused.
#[test]
fn the_limit_follows_the_keys_recipients() {
    let (hybrid, _) = stand_in_hybrid();
    let point = stand_in_point();
    let pair = [hybrid_recipient(&hybrid), pq_recipient()];
    let pair_stanzas = [mlkem768p256tagv2_stanza(&hybrid), mlkem768x25519_stanza()];
    let x25519 = || stanza("X25519", &[&random_bytes(32)], 32);
    let piv = stanza("piv-p256", &[&random_bytes(4), &random_bytes(33)], 32);
    let shared: Vec<String> = pair.iter().cloned().chain([pq_recipient()]).collect();
    let shared_stanzas: Vec<String> = pair_stanzas.iter().cloned().chain([mlkem768x25519_stanza()]).collect();
    // 25 classic recipients, where their stanzas leave less than MAX_PLAINTEXT.
    let many: Vec<String> = std::iter::once(tag_recipient(&point)).chain((0..24).map(|_| x25519_recipient())).collect();
    let many_stanzas: Vec<String> = std::iter::once(p256tagv2_stanza(&point).0).chain((0..24).map(|_| x25519())).collect();
    for (what, recipients, stanzas, limit, by_line) in [
        ("a post-quantum pair", &pair[..], &pair_stanzas[..], 45_870, true),
        ("a pair and another recipient", &shared, &shared_stanzas, 44_313, true),
        ("a classic pair", &[tag_recipient(&point), x25519_recipient()], &[p256tagv2_stanza(&point).0, x25519()], container::MAX_PLAINTEXT, false),
        ("an age1se1 key", &[bech32("age1se", &point), x25519_recipient()], &[piv, x25519()], container::MAX_PLAINTEXT, false),
        ("25 classic recipients", &many, &many_stanzas, 46_534, true),
    ] {
        assert_eq!(container::max_plaintext(recipients), limit, "{what}");
        let file = holding(limit, stanzas);
        assert_eq!(container::plaintext_len(&file), Some(limit), "{what}");
        let text = container::write_checked(&file).unwrap();
        let line = text.lines().find(|l| l.starts_with("AI_ENV_DATA=")).unwrap().len() + 1;
        assert!(line <= container::LINE_LIMIT, "{what}: a line of {line}");
        let over = container::write_checked(&holding(limit + 1, stanzas));
        assert_eq!(over.is_err(), by_line, "{what}: a byte more");
        if let Err(e) = over {
            assert!(e.to_string().contains("docker reads at most 65536") && e.to_string().contains("nothing was written"), "{e}");
        }
    }
    // Room for a stanza ai-env does not know (an SSH key's), and never below zero.
    let ssh = "ssh-ed25519 stand-in".to_string();
    assert_eq!(container::max_plaintext(&[&pair[0], &pair[1], &ssh]), 45_870 - 2048);
    assert_eq!(container::max_plaintext(&vec![ssh; 40]), 0);
}

/// The plaintext's length is read off the age file's own, whatever its
/// stanzas, over one chunk's end too; a file too short to hold any has none.
#[test]
fn a_plaintexts_length_is_known_without_a_key() {
    let stanzas = [mlkem768x25519_stanza()];
    for n in [0, 1, 32, 65_535, 65_536] {
        assert_eq!(container::plaintext_len(&holding(n, &stanzas)), Some(n));
    }
    let mut two_chunks = holding(65_536, &stanzas);
    two_chunks.extend(random_bytes(10 + 16));
    assert_eq!(container::plaintext_len(&two_chunks), Some(65_546));
    let whole = holding(0, &stanzas);
    for short in [whole.len() - 32, whole.len() - 17, 40, 0] {
        assert_eq!(container::plaintext_len(&whole[..short]), None, "{short} bytes");
    }
}

/// S7: the metadata line is one comment just before the marker; without
/// notes the text is exactly `write`'s; the container still reads and is
/// still a dotenv file every reader parses the same; bad notes are refused.
#[test]
fn annotated_containers_carry_one_inert_meta_line() {
    let blob = fake_age_blob();
    assert_eq!(container::write_annotated(&blob, &[]).unwrap(), container::write(&blob));
    let text = container::write_annotated(&blob, &[("kind", "setup-token"), ("chars", "108"), ("sealed", "2026-10-07T12:00:00Z")]).unwrap();
    let classic = container::write(&blob);
    let meta_line = "# ai-env-meta: kind=setup-token chars=108 sealed=2026-10-07T12:00:00Z\n";
    assert_eq!(text, classic.replacen("AI_ENV=1\n", &format!("{meta_line}AI_ENV=1\n"), 1));
    assert_eq!(container::read(&text).unwrap().data, blob);
    let meta = container::meta(&text);
    assert_eq!(meta.len(), 3);
    assert_eq!((meta["kind"].as_str(), meta["chars"].as_str(), meta["sealed"].as_str()), ("setup-token", "108", "2026-10-07T12:00:00Z"));
    assert!(container::meta(&classic).is_empty());
    for bad in [("Kind", "x"), ("kind", "two words"), ("kind", ""), ("kind", "a\"b"), ("kind", "a$b"), ("kind", "a#b"), ("", "x")] {
        assert!(container::write_annotated(&blob, &[bad]).is_err(), "{bad:?}");
    }
    // A hand-edited line: plain pairs are read, the rest skipped, the first of a repeated key wins.
    let edited = text.replace(meta_line, "# ai-env-meta: kind=a junk Bad=x kind=b chars=7\n");
    let meta = container::meta(&edited);
    assert_eq!((meta.get("kind").map(String::as_str), meta.get("chars").map(String::as_str), meta.len()), (Some("a"), Some("7"), 2));
}
