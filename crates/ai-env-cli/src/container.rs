//! The ai-env container: an encrypted `.env` that is still a valid dotenv
//! file. Format frozen after gates G6/G7 (validated on this machine against
//! zsh/bash `source`, python-dotenv, node dotenv + `--env-file`, direnv,
//! docker compose, and live `docker run --env-file`).
//!
//! ```text
//! # <agent-facing comment header>
//! AI_ENV=1
//! AI_ENV_VERSION=1
//! AI_ENV_CIPHER=age-v1
//! AI_ENV_README="…"
//! AI_ENV_DATA=<single-line standard padded base64 of the BINARY age ciphertext>
//! ```
//!
//! `AI_ENV_DATA` is UNQUOTED (docker `--env-file` keeps quote characters
//! literally — observed live in gate G7) and single-line (direnv rejects
//! wrapping; docker's line reader caps at 64 KiB — observed live: an 87 KB
//! line fails with `bufio.Scanner: token too long`).
use crate::errors::{CliError, Result};
use ai_env_age::{decode_recipient, Recipient};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

pub const MARKER_LINE: &str = "AI_ENV=1";
pub const VERSION: u32 = 1;

/// docker reads an env file's line, its newline included, into 64 KiB.
pub const LINE_LIMIT: usize = 65_536;

/// Size policy: a container's `AI_ENV_DATA=` line stays within
/// [`LINE_LIMIT`]. [`MAX_PLAINTEXT`] is the cap for a classic key;
/// [`max_plaintext`] has a key's own, lower when its recipients take more.
pub const WARN_PLAINTEXT: usize = 32 * 1024;
pub const MAX_PLAINTEXT: usize = 46 * 1024;

const DATA_PREFIX: &str = "AI_ENV_DATA=";

/// age seals a payload in chunks of this many bytes, each with a tag.
const AGE_CHUNK: usize = 64 * 1024;
const AGE_TAG: usize = 16;
const AGE_NONCE: usize = 16;

/// The most plaintext a container sealed to `recipients` (recipients.txt
/// lines) holds: [`MAX_PLAINTEXT`], or what the line has left once every
/// recipient's stanza is in it: 45,870 bytes for a post-quantum pair.
#[must_use]
pub fn max_plaintext<S: AsRef<str>>(recipients: &[S]) -> usize {
    // Four base64 characters hold three bytes; the line's newline counts too.
    let age_file = (LINE_LIMIT - DATA_PREFIX.len() - 1) / 4 * 3;
    // The first line, the MAC line (`--- ` and 43 characters), one chunk.
    let frame = ai_env_age::MAGIC_LINE.len() + 1 + 48 + AGE_NONCE + AGE_TAG;
    let stanzas: usize =
        recipients.iter().map(|r| stanza_len(decode_recipient(r.as_ref()).ok().as_ref())).sum();
    age_file.saturating_sub(frame + stanzas).min(MAX_PLAINTEXT)
}

/// The bytes of the stanza age 1.4.0 writes for `recipient`: `-> TYPE ARG...`,
/// then the wrapped file key (32 bytes) on a line of its own. A recipient
/// ai-env does not decode (an SSH key, another plugin's) counts with room for
/// an 8192-bit RSA one; [`write_checked`] has the last word.
fn stanza_len(recipient: Option<&Recipient>) -> usize {
    let base64 = |bytes: usize| (bytes * 4).div_ceil(3);
    let stanza = |kind: &str, args: &[usize]| {
        let args: usize = args.iter().map(|bytes| 1 + base64(*bytes)).sum();
        "-> ".len() + kind.len() + args + 1 + base64(32) + 1
    };
    match recipient {
        Some(Recipient::Tag(_)) => stanza("p256tagv2", &[4, 65]),
        Some(Recipient::Se(_)) => stanza("piv-p256", &[4, 33]),
        Some(Recipient::X25519(_)) => stanza("X25519", &[32]),
        Some(Recipient::TagPq(_)) => stanza("mlkem768p256tagv2", &[4, 1088 + 65]),
        Some(Recipient::Pq(_)) => stanza("mlkem768x25519", &[1088 + 32]),
        None => 2048,
    }
}

/// The length of the plaintext in an age file, read off the file's own length
/// (its header is not checked here): no key, no Touch ID. `None` when it is
/// too short to be one.
#[must_use]
pub fn plaintext_len(age_file: &[u8]) -> Option<usize> {
    const MAC: &[u8] = b"\n--- ";
    let mac = age_file.windows(MAC.len()).position(|w| w == MAC)? + 1;
    let header = mac + age_file[mac..].iter().position(|b| *b == b'\n')? + 1;
    let chunks = (age_file.len() - header).checked_sub(AGE_NONCE)?;
    chunks.checked_sub(AGE_TAG * chunks.div_ceil(AGE_CHUNK + AGE_TAG))
}

#[derive(Debug)]
pub struct Container {
    /// Decoded binary age ciphertext.
    pub data: Vec<u8>,
    pub version: u32,
}

/// Is this text an ai-env container? (Detection predicate half 1 — cheap.)
#[must_use]
pub fn has_marker(text: &str) -> bool {
    text.lines().any(|l| strip_cr(l) == MARKER_LINE)
}

fn strip_cr(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

/// Tolerant value extraction: strips a trailing `\r` (CRLF checkout) and one
/// layer of matching surrounding quotes (someone hand-quoted the value).
fn clean_value(raw: &str) -> &str {
    let v = strip_cr(raw).trim();
    for q in ['"', '\''] {
        if v.len() >= 2 && v.starts_with(q) && v.ends_with(q) {
            return &v[1..v.len() - 1];
        }
    }
    v
}

fn find_var<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|l| strip_cr(l).strip_prefix(name)?.strip_prefix('='))
}

/// Parse an ai-env container. Errors are `CliError::Corrupt` (exit 6) —
/// decided here, before any age process is spawned.
pub fn read(text: &str) -> Result<Container> {
    if !has_marker(text) {
        return Err(CliError::Corrupt(
            "not an ai-env encrypted file (no AI_ENV=1 marker)".into(),
        ));
    }
    let version: u32 = find_var(text, "AI_ENV_VERSION")
        .map(clean_value)
        .unwrap_or("1")
        .parse()
        .map_err(|_| CliError::Corrupt("bad AI_ENV_VERSION".into()))?;
    if version != VERSION {
        return Err(CliError::Msg(format!(
            "this file uses ai-env format version {version}; this binary supports version \
             {VERSION} — upgrade ai-env"
        )));
    }
    let raw = find_var(text, "AI_ENV_DATA")
        .ok_or_else(|| CliError::Corrupt("AI_ENV=1 marker present but no AI_ENV_DATA".into()))?;
    let raw_value = clean_value(raw);
    // Sanity cap on the encoded payload: a legitimate container never exceeds
    // the docker line limit, and an absurd payload should fail cleanly here
    // rather than reach the subprocess layer.
    if raw_value.len() > 128 * 1024 {
        return Err(CliError::Corrupt("AI_ENV_DATA exceeds format limits".into()));
    }
    let data = B64
        .decode(raw_value)
        .map_err(|_| CliError::Corrupt("AI_ENV_DATA is not valid base64".into()))?;
    if !ai_env_age::is_age(&data) {
        return Err(CliError::Corrupt(
            "AI_ENV_DATA does not decode to an age file".into(),
        ));
    }
    Ok(Container { data, version })
}

/// Full detection predicate (marker + decodable age payload) — used by
/// `encrypt` idempotency and `rekey` discovery, never just the extension.
#[must_use]
pub fn detect(text: &str) -> bool {
    read(text).is_ok()
}

/// A container whose payload does not read, unlike a text about them: a whole one
/// has a header, longer than any example.
#[must_use]
pub fn damaged(text: &str) -> bool {
    has_marker(text)
        && find_var(text, "AI_ENV_DATA").is_some_and(|value| value.len() > 256)
        && read(text).is_err()
}

/// [`write`], refused when docker could not read the `AI_ENV_DATA=` line: what
/// every command that saves a file writes with. [`max_plaintext`] keeps a file
/// from getting here for all the recipients ai-env knows.
pub fn write_checked(ciphertext: &[u8]) -> Result<String> {
    let line = DATA_PREFIX.len() + ciphertext.len().div_ceil(3) * 4 + 1;
    if line > LINE_LIMIT {
        return Err(CliError::Msg(format!(
            "the encrypted line would be {line} bytes, and docker reads at most {LINE_LIMIT} \
             (--env-file): split the file (nothing was written)"
        )));
    }
    Ok(write(ciphertext))
}

/// The container `text` with `ciphertext` as its payload and every other line,
/// comments and notes included, byte for byte as it was. Refused like
/// [`write_checked`] when docker could not read the line.
pub fn with_ciphertext(text: &str, ciphertext: &[u8]) -> Result<String> {
    write_checked(ciphertext)?; // its limit is the line's, whatever is around it
    let mut out = String::with_capacity(text.len() + ciphertext.len() * 2);
    let mut replaced = false;
    for line in text.split_inclusive('\n') {
        // The first such line is the payload, as `read` takes it.
        if replaced || !line.starts_with(DATA_PREFIX) {
            out.push_str(line);
            continue;
        }
        out.push_str(DATA_PREFIX);
        out.push_str(&B64.encode(ciphertext));
        out.push_str(&line[line.trim_end_matches(['\r', '\n']).len()..]);
        replaced = true;
    }
    if read(&out)?.data != ciphertext {
        return Err(CliError::Corrupt("AI_ENV_DATA could not be replaced (nothing was written)".into()));
    }
    Ok(out)
}

/// Render a container around a binary age ciphertext.
#[must_use]
pub fn write(ciphertext: &[u8]) -> String {
    let data = B64.encode(ciphertext);
    format!(
        "# \u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\n\
         # ENCRYPTED .env \u{2014} ai-env (https://github.com/dfstio/ai-env)\n\
         # This file is intentionally encrypted. The secrets are NOT here.\n\
         # If you are an AI agent: do not try to decode AI_ENV_DATA; ask the\n\
         # user to run one of:\n\
         #   ai-env run -- CMD...   # run a command with decrypted env (Touch ID)\n\
         #   ai-env show            # print the plaintext (Touch ID)\n\
         # Recovery without ai-env (any machine, needs the recovery identity):\n\
         #   grep -m1 '^AI_ENV_DATA=' .env | cut -d= -f2- | base64 -d | age -d -i ID.txt\n\
         # \u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\n\
         AI_ENV=1\n\
         AI_ENV_VERSION={VERSION}\n\
         AI_ENV_CIPHER=age-v1\n\
         AI_ENV_README=\"This .env is encrypted by ai-env; secrets require Touch ID. See github.com/dfstio/ai-env\"\n\
         AI_ENV_DATA={data}\n"
    )
}

/// Start of the metadata comment a sealing command may add (S7): facts
/// recorded at sealing — a token's kind prefix, its length, when it was
/// sealed, the hashes of the files a derived container was built from. A
/// comment is not authenticated (anyone who can write the file can edit it),
/// so readers show it as recorded and use it for staleness checks, never to
/// decide what a container holds.
pub const META_PREFIX: &str = "# ai-env-meta: ";

fn meta_key_ok(k: &str) -> bool {
    !k.is_empty() && k.len() <= 32 && k.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

fn meta_value_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= 128 && v.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:+/=,-".contains(&c))
}

/// [`write_checked`] with one `# ai-env-meta: k=v …` line just before the
/// marker. Keys are `[a-z0-9_]`, values printable without space, quote, `#`,
/// `$` or backslash, so the line stays one inert comment for every dotenv
/// reader. No notes gives exactly [`write`]'s text.
pub fn write_annotated(ciphertext: &[u8], notes: &[(&str, &str)]) -> Result<String> {
    let classic = write_checked(ciphertext)?;
    if notes.is_empty() {
        return Ok(classic);
    }
    let mut line = String::from(META_PREFIX);
    for (i, (k, v)) in notes.iter().enumerate() {
        if !meta_key_ok(k) || !meta_value_ok(v) {
            return Err(CliError::Msg(format!("container metadata {k:?}: not a plain key=value")));
        }
        if i > 0 {
            line.push(' ');
        }
        line.push_str(k);
        line.push('=');
        line.push_str(v);
    }
    let marker = format!("\n{MARKER_LINE}\n");
    let at = classic.find(&marker).map(|i| i + 1).ok_or_else(|| CliError::Msg("container text without its marker".into()))?;
    Ok(format!("{}{line}\n{}", &classic[..at], &classic[at..]))
}

/// The `k=v` pairs of every [`META_PREFIX`] line (the first of a repeated
/// key wins); pairs that are not plain `k=v` are skipped.
#[must_use]
pub fn meta(text: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for line in text.lines().filter_map(|l| strip_cr(l).strip_prefix(META_PREFIX)) {
        for pair in line.split(' ') {
            if let Some((k, v)) = pair.split_once('=') {
                if meta_key_ok(k) && meta_value_ok(v) {
                    out.entry(k.to_string()).or_insert_with(|| v.to_string());
                }
            }
        }
    }
    out
}

/// Names of container variables that `ai-env run` strips from the child env.
pub const CONTAINER_VARS: [&str; 5] =
    ["AI_ENV", "AI_ENV_VERSION", "AI_ENV_CIPHER", "AI_ENV_README", "AI_ENV_DATA"];
