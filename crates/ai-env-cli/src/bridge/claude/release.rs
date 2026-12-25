//! S11 (A.1, A2): the release's trust: a version's `manifest.json` and its
//! signature fetched from the release bucket (curl with a cleared
//! environment), verified by gpgv against the release key alone, and the
//! linux-arm64 pin read from it. No key is in the sources (H2): every
//! verification first fetches the armored key from [`RELEASE_KEY_URL`] by the
//! same curl, dearmors it here (one public key block, its CRC24 checked when
//! it has one, nothing else in the file) and accepts it only when its primary
//! key's v4 fingerprint is `wire::pin::RELEASE_KEY_FPR` and only that key's
//! user ids, user attributes and signatures follow it (no subkey: only the
//! primary signs, as with the key vendored before H2, which had none; no
//! revocation of the key); that keyring is the only one gpgv is given, and
//! gpgv's VALIDSIG naming the same fingerprint stays the decisive check.
//! Fail-closed everywhere: an unknown status keyword, a missing exit line, a
//! signature by any other key, a key that is not the pinned one or a manifest
//! of another version verifies nothing. Under the fake API (every test rig;
//! debug builds only, which `make claude-pin`'s `cargo run` is too) the real
//! curl and gpgv are never the fallback: their lab knobs must be set, and the
//! rig's curl serves random bytes armored as the key, which gpgv's fake holds
//! only when handed exactly those. Their fingerprint and shape are not
//! compared there; that stays safe because the fake API runs only the knobs'
//! programs, never the real curl or gpgv, and `status_ok` takes only a
//! VALIDSIG naming the `RELEASE_KEY_FPR` constant, whichever key was fetched.
use crate::bridge::config::Paths;
use crate::bridge::lab::VmKnobs;
use crate::wire::pin::{PLATFORM, RELEASE_KEY_FPR};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Where Anthropic publishes the release key, ASCII-armored, on the releases' own host.
pub const RELEASE_KEY_URL: &str = "https://downloads.claude.ai/keys/claude-code.asc";
/// Where Anthropic's documentation prints that key's fingerprint ("Binary integrity and code signing"): what a new
/// pin is compared with.
pub const RELEASE_KEY_DOCS: &str = "https://code.claude.com/docs/en/setup";
/// How long each release curl (the key, the manifest, the signature) may take.
pub const FETCH_MAX_TIME_S: u32 = 60;
/// The most the manifest's and the signature's curl may each write (`--max-filesize`): both are read whole before
/// gpgv judges them (a release's are a few KiB).
pub const MANIFEST_MAX_BYTES: u64 = 1 << 20;
/// The most the release key's curl may write (`--max-filesize`): read whole and dearmored (the key is under 2 KiB).
pub const RELEASE_KEY_MAX_BYTES: u64 = 64 << 10;
/// The armor label of an OpenPGP public key (RFC 4880 §6.2): the only block [`dearmor`] takes (the test rigs armor
/// their stand-in key under it: tests/common/release_key.rs).
pub const PUBLIC_KEY_BLOCK: &str = "PGP PUBLIC KEY BLOCK";
/// How long gpgv may take (LD-16).
pub const GPGV_BOUND: Duration = Duration::from_secs(30);
/// The bound of one release curl beyond its own `--max-time` (a curl that never ends).
const CURL_GRACE: Duration = Duration::from_secs(10);
/// The darwin platform whose checksum is recorded only.
const DARWIN: &str = "darwin-arm64";

/// What a verified release manifest gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// `manifest.json`'s and `manifest.json.sig`'s bytes.
    pub json: Vec<u8>,
    pub sig: Vec<u8>,
    pub manifest_sha256: String,
    /// VALIDSIG's last field: `RELEASE_KEY_FPR`.
    pub signer: String,
    /// The linux-arm64 pin (`imagepin::pin_from_manifest(json, PLATFORM)`).
    pub linux: crate::wire::pin::ClaudePin,
    /// The darwin-arm64 checksum, recorded only.
    pub darwin_sha256: Option<String>,
}

/// Why a manifest is not verified, each with its word: `Key`, `Signature`, `Manifest` and `Version` are recorded (the
/// record's `signature.why`); `Fetch` and `Gpgv` may pass again and record nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseError {
    /// curl failed for the key, the manifest or the signature, or what it fetched as the key does not start with a
    /// whole armored public key (`fetch`).
    Fetch(String),
    /// gpgv is missing, or did not answer within 30 s (`gpgv`).
    Gpgv(String),
    /// The key published is not the pinned one, or not that one alone (`key`).
    Key(String),
    /// `status_ok`'s word.
    Signature(&'static str),
    /// The JSON or its linux-arm64 entry (`manifest`).
    Manifest(String),
    /// The manifest is another version's (`version`).
    Version(String),
}

impl ReleaseError {
    /// The word a record or an audit row carries: `fetch`, `gpgv`, `key`, the signature's word, `manifest`, `version`.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            ReleaseError::Fetch(_) => "fetch",
            ReleaseError::Gpgv(_) => "gpgv",
            ReleaseError::Key(_) => "key",
            ReleaseError::Signature(w) => w,
            ReleaseError::Manifest(_) => "manifest",
            ReleaseError::Version(_) => "version",
        }
    }

    /// `Fetch` and `Gpgv`: may pass again, nothing recorded (exit 1); the others are refusals (exit 9).
    #[must_use]
    pub fn may_pass_again(&self) -> bool {
        matches!(self, ReleaseError::Fetch(_) | ReleaseError::Gpgv(_))
    }
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReleaseError::Fetch(m) | ReleaseError::Gpgv(m) | ReleaseError::Key(m) | ReleaseError::Manifest(m) | ReleaseError::Version(m) => write!(f, "{m}"),
            ReleaseError::Signature(w) => write!(f, "the release manifest's signature is not the release key's ({w})"),
        }
    }
}

/// The status keywords that refuse a signature, in the order of their words (rule 3).
const DISQUALIFYING: [&str; 12] = ["BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY", "NODATA", "UNEXPECTED", "BADARMOR", "FAILURE", "KEYEXPIRED", "KEYREVOKED"];
/// The informational keywords, ignored (`TRUST_*` by its prefix).
const INFORMATIONAL: [&str; 4] = ["NEWSIG", "KEY_CONSIDERED", "SIG_ID", "VERIFICATION_COMPLIANCE_MODE"];

/// The word of a disqualifying keyword (rule 3; `NO_PUBKEY` is rule 2's).
fn disqualifying_word(keyword: &str) -> &'static str {
    match keyword {
        "BADSIG" => "bad",
        "ERRSIG" => "errsig",
        "EXPSIG" | "EXPKEYSIG" | "KEYEXPIRED" => "expired",
        "REVKEYSIG" | "KEYREVOKED" => "revoked",
        "NODATA" | "UNEXPECTED" | "BADARMOR" => "nodata",
        "NO_PUBKEY" => "no_pubkey",
        _ => "failure",
    }
}

/// gpgv's status lines judged (pure): `Ok(the primary fingerprint)` only when one NEWSIG block holds a GOODSIG and a
/// VALIDSIG whose last field (uppercased) is `RELEASE_KEY_FPR`, no line anywhere is a disqualifying keyword or an
/// unknown one, and gpgv exited 0 (its caller appends that to gpgv's stdout as a last line `exit=<n>`); else
/// `Err(word)`, the first rule that applies: (1) a line that is neither `[GNUPG:] <KEYWORD> …` nor the last
/// `exit=<n>`, no `exit=` line, or an unknown keyword: `failure`; (2) `NO_PUBKEY` anywhere: `no_pubkey`; (3) the
/// first other disqualifying line: `bad`, `errsig`, `expired`, `revoked`, `nodata`, `failure`; (4) an exit other
/// than 0: `gpgv_exit`; (5) no block with a GOODSIG and a VALIDSIG: `no_goodsig`; (6) none whose VALIDSIG names the
/// pinned primary last: `wrong_key`. Empty lines are skipped.
pub fn status_ok(lines: &str) -> Result<String, &'static str> {
    let lines: Vec<&str> = lines.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !l.trim().is_empty()).collect();
    // (1) The shape: status lines, then the caller's one `exit=<n>` line, last.
    let Some((last, status)) = lines.split_last() else {
        return Err("failure");
    };
    let Some(code) = last.strip_prefix("exit=").filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit())).and_then(|c| c.parse::<u32>().ok()) else {
        return Err("failure");
    };
    let mut parsed: Vec<(&str, Vec<&str>)> = Vec::with_capacity(status.len());
    for line in status {
        let Some(rest) = line.strip_prefix("[GNUPG:] ") else {
            return Err("failure");
        };
        let mut words = rest.split(' ').filter(|w| !w.is_empty());
        let Some(keyword) = words.next() else {
            return Err("failure");
        };
        let known = DISQUALIFYING.contains(&keyword) || INFORMATIONAL.contains(&keyword) || keyword.starts_with("TRUST_") || keyword == "GOODSIG" || keyword == "VALIDSIG";
        if !known || !keyword.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
            return Err("failure");
        }
        parsed.push((keyword, words.collect()));
    }
    // (2) NO_PUBKEY anywhere.
    if parsed.iter().any(|(k, _)| *k == "NO_PUBKEY") {
        return Err("no_pubkey");
    }
    // (3) The first other disqualifying line, in gpgv's order.
    if let Some((k, _)) = parsed.iter().find(|(k, _)| DISQUALIFYING.contains(k)) {
        return Err(disqualifying_word(k));
    }
    // (4) gpgv's own verdict.
    if code != 0 {
        return Err("gpgv_exit");
    }
    // (5) and (6): per NEWSIG block (the lines before the first NEWSIG are a block of their own).
    let mut blocks: Vec<Vec<&(&str, Vec<&str>)>> = vec![Vec::new()];
    for entry in &parsed {
        if entry.0 == "NEWSIG" {
            blocks.push(Vec::new());
        } else if let Some(b) = blocks.last_mut() {
            b.push(entry);
        }
    }
    let mut good = false;
    for block in &blocks {
        let goodsig = block.iter().any(|(k, _)| *k == "GOODSIG");
        let validsigs: Vec<&Vec<&str>> = block.iter().filter(|(k, _)| *k == "VALIDSIG").map(|(_, w)| w).collect();
        if !goodsig || validsigs.is_empty() {
            continue;
        }
        good = true;
        if let Some(primary) = validsigs.iter().filter_map(|w| w.last()).map(|f| f.to_ascii_uppercase()).find(|f| f == RELEASE_KEY_FPR) {
            return Ok(primary);
        }
    }
    Err(if good { "wrong_key" } else { "no_goodsig" })
}

/// gpgv: the lab knob's program, else `/opt/homebrew/bin/gpgv`, else `/usr/local/bin/gpgv`; never PATH.
#[must_use]
pub fn gpgv_path(knobs: &VmKnobs) -> Option<PathBuf> {
    if let Ok(Some(knob)) = knobs.gpgv() {
        return Some(knob);
    }
    ["/opt/homebrew/bin/gpgv", "/usr/local/bin/gpgv"].into_iter().map(PathBuf::from).find(|p| p.is_file())
}

/// The release curl: the lab knob's program, else `/usr/bin/curl`.
#[must_use]
pub fn release_curl(knobs: &VmKnobs) -> PathBuf {
    knobs.release_curl().ok().flatten().unwrap_or_else(|| PathBuf::from("/usr/bin/curl"))
}

/// The programs a release step runs, by their lab knobs' names (`VM_KNOBS`' S11 three).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabProgram {
    Curl,
    Gpgv,
    Make,
}

impl LabProgram {
    fn knob(self) -> &'static str {
        match self {
            LabProgram::Curl => crate::bridge::lab::VM_KNOBS[8],
            LabProgram::Gpgv => crate::bridge::lab::VM_KNOBS[9],
            LabProgram::Make => crate::bridge::lab::VM_KNOBS[10],
        }
    }

    fn of(self, knobs: &VmKnobs) -> Result<Option<PathBuf>, String> {
        match self {
            LabProgram::Curl => knobs.release_curl(),
            LabProgram::Gpgv => knobs.gpgv(),
            LabProgram::Make => knobs.admit_make(),
        }
    }
}

/// The lab rule (§6.3): every knob of `needs` valid when set, and, under the fake API, set: the real programs are
/// never the fallback in a test rig. `Err` names the knob (exit 1, nothing run or recorded).
pub fn lab_programs(knobs: &VmKnobs, needs: &[LabProgram]) -> Result<(), String> {
    for p in needs {
        match p.of(knobs)? {
            Some(_) => {}
            None if knobs.fake_api.is_some() => {
                return Err(format!("under {} the real program is never run: set {} (an absolute path to an executable)", crate::bridge::lab::VM_KNOBS[0], p.knob()));
            }
            None => {}
        }
    }
    Ok(())
}

/// The release curl, strictly: the lab rule first ([`lab_programs`]).
fn curl_program(knobs: &VmKnobs) -> Result<PathBuf, ReleaseError> {
    lab_programs(knobs, &[LabProgram::Curl]).map_err(ReleaseError::Fetch)?;
    Ok(release_curl(knobs))
}

/// gpgv, strictly: the lab rule first, then [`gpgv_path`].
fn gpgv_program(knobs: &VmKnobs) -> Result<PathBuf, ReleaseError> {
    lab_programs(knobs, &[LabProgram::Gpgv]).map_err(ReleaseError::Gpgv)?;
    gpgv_path(knobs).ok_or_else(|| ReleaseError::Gpgv("no gpgv at /opt/homebrew/bin/gpgv or /usr/local/bin/gpgv (never PATH's): brew install gnupg".into()))
}

/// A command with a cleared environment but `PATH=/usr/bin:/bin` and `LC_ALL=C`: no `.curlrc` path, no proxy
/// variable, no `GNUPGHOME`.
fn bare(program: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear().env("PATH", "/usr/bin:/bin").env("LC_ALL", "C");
    cmd
}

/// The release curl's argv for `url` into `out`: `-q` first (no `.curlrc`), https only, TLS 1.2 or later, failing
/// on an HTTP error, `--max-time`; `max_filesize` adds `--max-filesize` (the binary's signed size; the manifest's
/// and the signature's [`MANIFEST_MAX_BYTES`]).
#[must_use]
pub fn curl_args(url: &str, out: &Path, max_time_s: u32, max_filesize: Option<u64>) -> Vec<String> {
    let mut args: Vec<String> = ["-q", "--proto", "=https", "--tlsv1.2", "-fsSL", "--max-time"].map(str::to_string).to_vec();
    args.push(max_time_s.to_string());
    if let Some(size) = max_filesize {
        args.push("--max-filesize".into());
        args.push(size.to_string());
    }
    args.push("-o".into());
    args.push(out.display().to_string());
    args.push(url.to_string());
    args
}

/// One release curl (§3.2): `url` into `out`, within `max_time_s` (and a grace). `Err` names the URL (public), the
/// exit and curl's first error line. The key, the manifest, the signature and the binary all go this way.
pub fn fetch(knobs: &VmKnobs, url: &str, out: &Path, max_time_s: u32, max_filesize: Option<u64>) -> Result<(), ReleaseError> {
    let curl = curl_program(knobs)?;
    let mut cmd = bare(&curl);
    cmd.args(curl_args(url, out, max_time_s, max_filesize));
    let bound = Duration::from_secs(u64::from(max_time_s)) + CURL_GRACE;
    let got = crate::bridge::doctor::capture(cmd, None, bound).map_err(|e| ReleaseError::Fetch(format!("{url}: {e}")))?;
    if got.success {
        return Ok(());
    }
    let line = got.stderr.lines().map(str::trim).find(|l| !l.is_empty()).map(|l| crate::wire::redact::scrub(l).into_owned()).unwrap_or_default();
    let code = got.code.map_or_else(|| "a signal".to_string(), |c| c.to_string());
    Err(ReleaseError::Fetch(format!("{url}: curl exit {code}{}", if line.is_empty() { String::new() } else { format!(": {line}") })))
}

/// A fetched file read whole, within `cap` (a curl that wrote past it is a fetch that may pass again, never a
/// refusal).
fn read_capped(p: &Path, cap: u64) -> Result<Vec<u8>, ReleaseError> {
    let len = std::fs::metadata(p).map_err(|e| ReleaseError::Fetch(format!("cannot read the fetched {}: {e}", p.display())))?.len();
    if len > cap {
        return Err(ReleaseError::Fetch(format!("the fetched {} is {len} bytes, over {cap}", p.display())));
    }
    std::fs::read(p).map_err(|e| ReleaseError::Fetch(format!("cannot read the fetched {}: {e}", p.display())))
}

/// CRC-24 of OpenPGP's armor (RFC 4880 §6.1).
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

/// The label of an armor line `-----<word> <label>-----` (`word` BEGIN or END).
fn armor_label<'a>(line: &'a str, word: &str) -> Option<&'a str> {
    line.strip_prefix("-----")?.strip_prefix(word)?.strip_prefix(' ')?.strip_suffix("-----")
}

/// Why a key file gives no keyring ([`dearmor`]), the line named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArmorError {
    /// It does not start with a whole armored public key: a proxy's page, say, or a cut file.
    NoKey(String),
    /// It does, and then holds more: another key's block, or any text.
    More(String),
}

/// The binary keyring of one ASCII-armored OpenPGP public key (RFC 4880 §6.2), strictly: its block
/// ([`armored_block`]) from the first line on, and nothing after it but empty lines. A line may end in a carriage
/// return or blanks.
pub fn dearmor(text: &[u8]) -> Result<Vec<u8>, ArmorError> {
    let text = std::str::from_utf8(text).map_err(|_| ArmorError::NoKey("the armored key is not UTF-8 text".into()))?;
    let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches(['\r', ' ', '\t'])).collect();
    let (bytes, end) = armored_block(&lines).map_err(ArmorError::NoKey)?;
    let Some(i) = lines[end..].iter().position(|l| !l.is_empty()) else {
        return Ok(bytes);
    };
    let what = if armor_label(lines[end + i], "BEGIN").is_some() { "a second armored block" } else { "text after the END line" };
    Err(ArmorError::More(format!("line {}: {what}", end + i + 1)))
}

/// The bytes of the public key block that `lines` start with, and how many lines it takes: its BEGIN line first,
/// `Key: Value` headers up to one empty line, base64 lines of at most 76 characters, an optional `=` CRC24 line
/// that must match the bytes, the END line of the same block. Anything else (another kind of block, a character or
/// padding base64 refuses, a wrong checksum) is refused, naming the line.
fn armored_block(lines: &[&str]) -> Result<(Vec<u8>, usize), String> {
    use base64::Engine as _;
    let label = lines.first().and_then(|l| armor_label(l, "BEGIN")).ok_or("line 1: not an armor BEGIN line")?;
    if label != PUBLIC_KEY_BLOCK {
        return Err(format!("line 1: a {label:?} block, not a {PUBLIC_KEY_BLOCK:?}"));
    }
    let mut at = 1;
    // The headers, up to the empty line.
    loop {
        let line = lines.get(at).ok_or("the armor ends in its headers")?;
        at += 1;
        if line.is_empty() {
            break;
        }
        if !line.split_once(": ").is_some_and(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_graphic() && b != b':')) {
            return Err(format!("line {at}: not an armor header (Key: Value)"));
        }
    }
    // The body, its checksum, the END line.
    let mut body = String::new();
    let mut checksum: Option<&str> = None;
    loop {
        // The empty piece after a last line end is no line.
        let line = lines.get(at).filter(|l| !(l.is_empty() && at + 1 == lines.len())).ok_or("the armor has no END line")?;
        at += 1;
        if let Some(end) = armor_label(line, "END") {
            if end != PUBLIC_KEY_BLOCK {
                return Err(format!("line {at}: the END line closes a {end:?} block"));
            }
            break;
        }
        if checksum.is_some() {
            return Err(format!("line {at}: text between the checksum and the END line"));
        }
        if let Some(sum) = line.strip_prefix('=') {
            checksum = Some(sum);
        } else if line.is_empty() || line.len() > 76 || !line.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')) {
            return Err(format!("line {at}: not a line of base64"));
        } else {
            body.push_str(line);
        }
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(&body).map_err(|e| format!("the armored key's base64: {e}"))?;
    if bytes.is_empty() {
        return Err("the armored key is empty".into());
    }
    if let Some(sum) = checksum {
        let want = base64::engine::general_purpose::STANDARD.decode(sum).ok().filter(|b| sum.len() == 4 && b.len() == 3).ok_or("the checksum line is not four base64 characters")?;
        let want = u32::from_be_bytes([0, want[0], want[1], want[2]]);
        let got = crc24(&bytes);
        if got != want {
            return Err(format!("the armor's CRC24 is {want:06x}, the key's {got:06x}"));
        }
    }
    Ok((bytes, at))
}

/// One OpenPGP packet (RFC 4880 §4.2), old or new format: its tag, its body and the bytes after it. A partial
/// body length (new format) or an indeterminate one (old format) is refused: a key's packets carry neither.
fn packet(bytes: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let (&first, rest) = bytes.split_first().ok_or("no packet header")?;
    if first & 0x80 == 0 {
        return Err(format!("{first:#04x} is not a packet header"));
    }
    let wide = |b: [u8; 4]| usize::try_from(u32::from_be_bytes(b)).map_err(|_| "a length past this machine's".to_string());
    let (tag, len, rest) = if first & 0x40 != 0 {
        // New format: the tag in the low six bits; a one-, two- or five-octet length.
        let tag = first & 0x3F;
        match rest {
            [a, r @ ..] if *a < 192 => (tag, usize::from(*a), r),
            [a, b, r @ ..] if *a < 224 => (tag, ((usize::from(*a) - 192) << 8) + usize::from(*b) + 192, r),
            [255, a, b, c, d, r @ ..] => (tag, wide([*a, *b, *c, *d])?, r),
            [a, ..] if (224..255).contains(a) => return Err("a partial body length".into()),
            _ => return Err("a truncated packet length".into()),
        }
    } else {
        // Old format: the tag in bits 5 to 2; a one-, two- or four-octet length, or (3) an indeterminate one.
        let tag = (first >> 2) & 0x0F;
        match (first & 0x03, rest) {
            (0, [a, r @ ..]) => (tag, usize::from(*a), r),
            (1, [a, b, r @ ..]) => (tag, usize::from(u16::from_be_bytes([*a, *b])), r),
            (2, [a, b, c, d, r @ ..]) => (tag, wide([*a, *b, *c, *d])?, r),
            (3, _) => return Err("an indeterminate packet length".into()),
            _ => return Err("a truncated packet length".into()),
        }
    };
    if len > rest.len() {
        return Err(format!("a packet body of {len} bytes, {} left", rest.len()));
    }
    let (body, after) = rest.split_at(len);
    Ok((tag, body, after))
}

/// Every packet of `keyring` read whole ([`packet`]), in order: its tag and its body. `Err` names the packet that is
/// cut or malformed (bytes after the last packet that are none included).
fn packets(keyring: &[u8]) -> Result<Vec<(u8, &[u8])>, String> {
    let mut all = Vec::new();
    let mut rest = keyring;
    while !rest.is_empty() {
        let (tag, body, after) = packet(rest).map_err(|e| format!("packet {}: {e}", all.len() + 1))?;
        all.push((tag, body));
        rest = after;
    }
    Ok(all)
}

/// The v4 fingerprint of a keyring's one primary key, uppercase hex (RFC 4880 §12.2: SHA-1 of 0x99, the body's
/// two-octet length and the public-key packet's body): every packet read whole, the first a version-4 public key
/// (tag 6), no other key after it (a secret key, 5, or a public key, 6, which GnuPG's keyring reader takes as the
/// start of another keyblock, or a secret subkey, 7), nothing left over.
pub fn primary_fingerprint(keyring: &[u8]) -> Result<String, String> {
    let all = packets(keyring)?;
    let Some((&(tag, body), after)) = all.split_first() else {
        return Err("the keyring is empty".into());
    };
    if tag != 6 {
        return Err(format!("the keyring starts with a packet of tag {tag}, not a public key (6)"));
    }
    if let Some((i, (t, _))) = after.iter().enumerate().find(|(_, (t, _))| matches!(t, 5..=7)) {
        return Err(format!("packet {}: a second key (tag {t})", i + 2));
    }
    if body.first() != Some(&4) {
        return Err(format!("the primary key is of version {}, not 4", body.first().copied().unwrap_or_default()));
    }
    let len = u16::try_from(body.len()).map_err(|_| "the primary key's packet is too long for a v4 fingerprint".to_string())?;
    let mut hashed = Vec::with_capacity(body.len() + 3);
    hashed.push(0x99);
    hashed.extend_from_slice(&len.to_be_bytes());
    hashed.extend_from_slice(body);
    Ok(hex::encode_upper(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, &hashed).as_ref()))
}

/// The pinned key's shape (of a keyring of that one key: [`primary_fingerprint`] refuses another): after its primary
/// key only its user ids (13), user attributes (17) and signatures (2), none of these a revocation of the key; `Err`
/// names the first revocation, else the first other packet. A revocation counts wherever it stands and whoever signed
/// it: gpgv acts on one only before the first user id, and only when it holds the key that signed it. Never a subkey
/// (14): only the primary may sign a release here, as with the key vendored before H2 (it had none). Nothing else
/// either (a trust packet, 12, is never exported).
fn pinned_shape(keyring: &[u8]) -> Result<(), String> {
    let all = packets(keyring)?;
    if let Some(i) = all.iter().position(|(tag, body)| *tag == 2 && revokes_the_key(body)) {
        return Err(format!("packet {}: a revocation of the key", i + 1));
    }
    match all.iter().enumerate().skip(1).find(|(_, (tag, _))| !matches!(tag, 2 | 13 | 17)) {
        None => Ok(()),
        Some((i, (14, _))) => Err(format!("packet {}: a subkey (tag 14)", i + 1)),
        Some((i, (tag, _))) => Err(format!("packet {}: a packet of tag {tag}, not a user id or a signature", i + 1)),
    }
}

/// Whether a signature packet's type is 0x20, the revocation of a primary key: the second octet of a version 4 or
/// later body, the third of an older one (RFC 4880 §5.2.2, §5.2.3).
fn revokes_the_key(signature: &[u8]) -> bool {
    let at = if matches!(signature.first(), Some(2 | 3)) { 2 } else { 1 };
    signature.get(at) == Some(&0x20)
}

/// The fingerprint the fetched key must have: `RELEASE_KEY_FPR`, but none under the fake API (debug builds only,
/// `make claude-pin`'s `cargo run` among them): the rig serves random bytes as the key. That stays safe because the
/// fake API runs only the curl and gpgv lab knobs' programs ([`lab_programs`]), never the real ones, and
/// [`status_ok`] takes only a VALIDSIG naming the `RELEASE_KEY_FPR` constant, whichever key was fetched.
fn pinned_key(knobs: &VmKnobs) -> Option<&'static str> {
    knobs.fake_api.is_none().then_some(RELEASE_KEY_FPR)
}

/// `armored`, the key file fetched from [`RELEASE_KEY_URL`], as the keyring gpgv is given: [`dearmor`]ed, and, when
/// `pinned`, only if its primary key is that one ([`primary_fingerprint`]) and nothing but that key's user ids, user
/// attributes and signatures follows it ([`pinned_shape`]). A file that does not start with a whole armored key is
/// `Fetch`: a proxy's page, say, which may pass again. Any other key is `Key`, refused and recorded, because no retry
/// helps: it says what is published, and leaves what to do about it to README's "The release key".
fn held_to(armored: &[u8], pinned: Option<&str>) -> Result<Vec<u8>, ReleaseError> {
    let refused = |what: String| {
        ReleaseError::Key(format!("{RELEASE_KEY_URL}: {what} (what to do: README.md, \"The release key\"; a new fingerprint is read at {RELEASE_KEY_DOCS}, never here)"))
    };
    let keyring = dearmor(armored).map_err(|e| match e {
        ArmorError::NoKey(e) => ReleaseError::Fetch(format!("{RELEASE_KEY_URL}: not an armored public key: {e}")),
        ArmorError::More(e) => refused(format!("the armored public key is not alone in its file: {e}")),
    })?;
    let Some(pinned) = pinned else {
        return Ok(keyring);
    };
    let fpr = primary_fingerprint(&keyring).map_err(|e| refused(format!("not one version 4 public key: {e}")))?;
    if fpr != pinned {
        return Err(refused(format!("the key's primary fingerprint is {fpr}, not the pinned {pinned}")));
    }
    pinned_shape(&keyring).map_err(|e| refused(format!("the pinned key {pinned} is not published as it was pinned: {e}")))?;
    Ok(keyring)
}

/// The fetched key file [`held_to`] the pin this run has ([`pinned_key`]).
fn accept_key(knobs: &VmKnobs, armored: &[u8]) -> Result<Vec<u8>, ReleaseError> {
    held_to(armored, pinned_key(knobs))
}

/// The release key fetched into `work` (curl, [`RELEASE_KEY_MAX_BYTES`]), read within that cap and accepted
/// ([`accept_key`]): the keyring gpgv is given.
fn release_key(knobs: &VmKnobs, work: &Path) -> Result<Vec<u8>, ReleaseError> {
    let path = work.join("claude-code.asc");
    fetch(knobs, RELEASE_KEY_URL, &path, FETCH_MAX_TIME_S, Some(RELEASE_KEY_MAX_BYTES))?;
    accept_key(knobs, &read_capped(&path, RELEASE_KEY_MAX_BYTES)?)
}

/// gpgv on the signature `sig` over `data` against the keyring `key` alone (LD-16; [`release_key`]'s): a temp
/// `--homedir` (0700) and absolute 0600 files there written from these bytes (`create_new`), so gpgv judges exactly
/// the bytes its caller keeps; the environment cleared but `PATH` and `LC_ALL`, [`GPGV_BOUND`]. Its stdout with
/// `exit=<n>` appended, judged by [`status_ok`].
fn gpgv(knobs: &VmKnobs, work: &Path, key: &[u8], sig: &[u8], data: &[u8]) -> Result<String, ReleaseError> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let program = gpgv_program(knobs)?;
    let home = work.join("gnupg");
    std::fs::DirBuilder::new().mode(0o700).create(&home).map_err(|e| ReleaseError::Gpgv(format!("cannot make gpgv's home {}: {e}", home.display())))?;
    let write = |name: &str, bytes: &[u8]| -> Result<PathBuf, ReleaseError> {
        let path = home.join(name);
        let cannot = |e: std::io::Error| ReleaseError::Gpgv(format!("cannot write {}: {e}", path.display()));
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(cannot)?;
        std::io::Write::write_all(&mut f, bytes).map_err(cannot)?;
        Ok(path)
    };
    let (keyring, sig, data) = (write("release.gpg", key)?, write("data.sig", sig)?, write("data", data)?);
    let mut cmd = bare(&program);
    cmd.arg("--status-fd").arg("1").arg("--homedir").arg(&home).arg("--keyring").arg(&keyring).arg(&sig).arg(&data);
    let got = crate::bridge::doctor::capture(cmd, None, GPGV_BOUND).map_err(|e| ReleaseError::Gpgv(format!("gpgv ({}): {e}", program.display())))?;
    let Some(code) = got.code else {
        return Err(ReleaseError::Gpgv(format!("gpgv ({}) ended on a signal", program.display())));
    };
    let mut lines = got.stdout;
    if !lines.is_empty() && !lines.ends_with('\n') {
        lines.push('\n');
    }
    lines.push_str(&format!("exit={code}\n"));
    status_ok(&lines).map_err(ReleaseError::Signature)
}

/// The darwin-arm64 checksum the manifest names, when it names one.
fn darwin_checksum(json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let sum = v.get("platforms")?.get(DARWIN)?.get("checksum")?.as_str()?;
    (sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then(|| sum.to_string())
}

/// The release key, then `version`'s manifest and signature fetched, gpgv on them, `status_ok`, the pin read and
/// its version `version`.
pub fn verified_manifest(paths: &Paths, knobs: &VmKnobs, version: &str) -> Result<Verified, ReleaseError> {
    use sha2::Digest as _;
    let _ = paths;
    if !crate::wire::pin::is_version(version) {
        return Err(ReleaseError::Version(format!("not a claude version (N.N.N): {version:?}")));
    }
    // Both programs are settled before anything is fetched: a missing gpgv fetches nothing.
    curl_program(knobs)?;
    gpgv_program(knobs)?;
    let work = tempfile::Builder::new().prefix("ai-env-claude-release-").tempdir().map_err(|e| ReleaseError::Fetch(format!("cannot make a temp dir: {e}")))?;
    // The key first: one that is not the pinned key's fetches nothing more.
    let keyring = release_key(knobs, work.path())?;
    let (json_path, sig_path) = (work.path().join("manifest.json"), work.path().join("manifest.json.sig"));
    fetch(knobs, &crate::wire::pin::manifest_url(version), &json_path, FETCH_MAX_TIME_S, Some(MANIFEST_MAX_BYTES))?;
    fetch(knobs, &crate::wire::pin::sig_url(version), &sig_path, FETCH_MAX_TIME_S, Some(MANIFEST_MAX_BYTES))?;
    let (json, sig) = (read_capped(&json_path, MANIFEST_MAX_BYTES)?, read_capped(&sig_path, MANIFEST_MAX_BYTES)?);
    // gpgv judges these bytes, the ones kept, never the fetched files again.
    let signer = gpgv(knobs, work.path(), &keyring, &sig, &json)?;
    // The callers name the version (`claude <v>: …`): these texts do not.
    let text = std::str::from_utf8(&json).map_err(|_| ReleaseError::Manifest("the manifest is not UTF-8".into()))?;
    let linux = crate::bridge::imagepin::pin_from_manifest(text, PLATFORM).map_err(|e| ReleaseError::Manifest(e.to_string()))?;
    if linux.version != version {
        return Err(ReleaseError::Version(format!("the signed manifest is for version {}, not {version}", linux.version)));
    }
    let manifest_sha256 = hex::encode(sha2::Sha256::digest(&json));
    Ok(Verified { darwin_sha256: darwin_checksum(text), json, sig, manifest_sha256, signer, linux })
}

/// `ai-env claude manifest <v> --out DIR` (hidden; `make claude-pin`): `DIR/manifest.json` and
/// `DIR/manifest.json.sig` (0644, each written atomically) only once verified; nothing is written otherwise. Exit
/// 1 for a fetch, no gpgv or a lab run without its knobs; 9 for a refused release key, signature or manifest.
pub fn cmd_manifest(version: &str, out: &Path) -> crate::errors::Result<()> {
    use crate::errors::CliError;
    if !crate::wire::pin::is_version(version) {
        return Err(CliError::Usage(format!("not a claude version (N.N.N): {version:?}")));
    }
    let paths = Paths::resolve()?;
    let knobs = crate::bridge::lab::vm_knobs();
    lab_programs(&knobs, &[LabProgram::Curl, LabProgram::Gpgv]).map_err(|e| CliError::Msg(format!("claude manifest {version}: {e}")))?;
    let verified = match verified_manifest(&paths, &knobs, version) {
        Ok(v) => v,
        Err(e) if e.may_pass_again() => return Err(CliError::Msg(format!("claude manifest {version}: {e}: nothing written"))),
        Err(e) => return Err(CliError::Policy(format!("claude {version}: {e}: nothing written"))),
    };
    std::fs::create_dir_all(out).map_err(|e| CliError::Msg(format!("cannot make {}: {e}", out.display())))?;
    crate::bridge::infra::write_atomic_mode(&out.join("manifest.json"), &verified.json, 0o644)?;
    crate::bridge::infra::write_atomic_mode(&out.join("manifest.json.sig"), &verified.sig, 0o644)?;
    crate::outln!("claude {version}: the release manifest's signature is the release key's ({}); linux-arm64 {} bytes, sha256 {}", verified.signer, verified.linux.size, verified.linux.sha256);
    crate::outln!("wrote {} and manifest.json.sig", out.join("manifest.json").display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const SUBKEY: &str = "1111222233334444555566667777888899990000";

    fn validsig(first: &str, last: &str) -> String {
        format!("[GNUPG:] VALIDSIG {first} 2026-10-22 1792627200 0 4 0 1 10 00 {last}")
    }

    /// The lines gpgv printed for 2.1.308's and 2.1.305's signatures (the part A log of 23 Oct), with the
    /// informational lines a gpgv 2.4 prints around them.
    fn real(date: &str) -> String {
        [
            "[GNUPG:] NEWSIG".to_string(),
            format!("[GNUPG:] KEY_CONSIDERED {RELEASE_KEY_FPR} 0"),
            format!("[GNUPG:] SIG_ID abcdefghijklmnopqrstuvwxyz0 {date} 1792627200"),
            format!("[GNUPG:] GOODSIG {} Anthropic Claude Code Release Signing", &RELEASE_KEY_FPR[24..]),
            format!("[GNUPG:] VALIDSIG {RELEASE_KEY_FPR} {date} 1792627200 0 4 0 1 10 00 {RELEASE_KEY_FPR}"),
            "[GNUPG:] VERIFICATION_COMPLIANCE_MODE 23".to_string(),
            "[GNUPG:] TRUST_UNDEFINED 0 pgp".to_string(),
            "exit=0".to_string(),
        ]
        .join("\n")
    }

    #[test]
    fn gpgv_status_needs_goodsig_and_the_pinned_primary() {
        // The real releases' lines pass (rule 1 never refuses them), and so does a subkey's VALIDSIG (primary last).
        assert_eq!(status_ok(&real("2026-10-22")), Ok(RELEASE_KEY_FPR.to_string()));
        assert_eq!(status_ok(&real("2026-10-20")), Ok(RELEASE_KEY_FPR.to_string()));
        let lower = format!("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG K x\n{}\nexit=0\n", validsig(SUBKEY, &RELEASE_KEY_FPR.to_ascii_lowercase()));
        assert_eq!(status_ok(&lower), Ok(RELEASE_KEY_FPR.to_string()), "uppercased");
        let goodsig = "[GNUPG:] GOODSIG 7777888899990000 Fake Release Signing";
        let ok_block = |first: &str, last: &str| format!("[GNUPG:] NEWSIG\n{goodsig}\n{}", validsig(first, last));
        let cases: Vec<(&str, String, Result<String, &str>)> = vec![
            ("a subkey-first VALIDSIG", format!("{}\nexit=0", ok_block(SUBKEY, RELEASE_KEY_FPR)), Ok(RELEASE_KEY_FPR.to_string())),
            // gpg.sh's mixed cases: the release key's revoked signature beside another key's good one, either order.
            (
                "mixed",
                format!("[GNUPG:] NEWSIG\n[GNUPG:] REVKEYSIG K Fake\n{}\n[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 0000111122223333 Else\n{}\nexit=0", validsig(SUBKEY, RELEASE_KEY_FPR), validsig(OTHER, OTHER)),
                Err("revoked"),
            ),
            (
                "mixed-other-first",
                format!("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 0000111122223333 Else\n{}\n[GNUPG:] NEWSIG\n[GNUPG:] REVKEYSIG K Fake\n{}\nexit=0", validsig(OTHER, OTHER), validsig(SUBKEY, RELEASE_KEY_FPR)),
                Err("revoked"),
            ),
            ("expired", format!("[GNUPG:] NEWSIG\n[GNUPG:] KEYEXPIRED 1790000000\n[GNUPG:] EXPKEYSIG K Fake\n{}\nexit=0", validsig(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("expired")),
            ("an expired signature", format!("[GNUPG:] NEWSIG\n[GNUPG:] EXPSIG K Fake\n{}\nexit=0", validsig(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("expired")),
            ("revoked", format!("[GNUPG:] NEWSIG\n[GNUPG:] REVKEYSIG K Fake\n{}\nexit=0", validsig(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("revoked")),
            ("a revoked key", format!("{}\n[GNUPG:] KEYREVOKED\nexit=0", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("revoked")),
            ("no_pubkey", "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG K 22 10 00 1792627200 9 -\n[GNUPG:] NO_PUBKEY K\nexit=2".into(), Err("no_pubkey")),
            ("errsig", "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG K 22 10 00 1792627200 4 -\nexit=2".into(), Err("errsig")),
            ("a bad signature", "[GNUPG:] NEWSIG\n[GNUPG:] BADSIG K Fake\nexit=1".into(), Err("bad")),
            ("a bad one beside a good one", format!("{}\n[GNUPG:] NEWSIG\n[GNUPG:] BADSIG K Fake\nexit=1", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("bad")),
            ("nodata", "[GNUPG:] NODATA 4\nexit=2".into(), Err("nodata")),
            ("unexpected", "[GNUPG:] UNEXPECTED 0\nexit=2".into(), Err("nodata")),
            ("badarmor", "[GNUPG:] BADARMOR 1\nexit=2".into(), Err("nodata")),
            ("failure", format!("{}\n[GNUPG:] FAILURE gpgv 33554433\nexit=0", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("failure")),
            ("a wrong key", format!("{}\nexit=0", ok_block(OTHER, OTHER)), Err("wrong_key")),
            ("the pin first, another primary last", format!("{}\nexit=0", ok_block(RELEASE_KEY_FPR, OTHER)), Err("wrong_key")),
            ("a non-zero exit", format!("{}\nexit=1", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("gpgv_exit")),
            ("no GOODSIG", format!("[GNUPG:] NEWSIG\n{}\nexit=0", validsig(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("no_goodsig")),
            ("no VALIDSIG", format!("[GNUPG:] NEWSIG\n{goodsig}\nexit=0"), Err("no_goodsig")),
            // The GOODSIG must not carry over a NEWSIG to another block's VALIDSIG.
            ("split blocks", format!("[GNUPG:] NEWSIG\n{goodsig}\n[GNUPG:] NEWSIG\n{}\nexit=0", validsig(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("no_goodsig")),
            ("nothing", "exit=0".into(), Err("no_goodsig")),
            // Rule 1: the shape.
            ("no exit line", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR), Err("failure")),
            ("an exit line not last", format!("exit=0\n{}", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("failure")),
            ("a bad exit line", format!("{}\nexit=x", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("failure")),
            ("a stray line", format!("{}\ngpgv: Good signature\nexit=0", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("failure")),
            ("an unknown keyword", format!("{}\n[GNUPG:] NOTATION_DATA x\nexit=0", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("failure")),
            ("a lowercase keyword", format!("{}\n[GNUPG:] goodsig x\nexit=0", ok_block(RELEASE_KEY_FPR, RELEASE_KEY_FPR)), Err("failure")),
            ("empty", String::new(), Err("failure")),
        ];
        for (what, lines, want) in cases {
            assert_eq!(status_ok(&lines), want, "{what}: {lines}");
        }
    }

    /// One key, by its fingerprint and its URL alone (H2): `RELEASE_KEY_FPR` is the Makefile's `CLAUDE_GPG_FPR`,
    /// whose comment names `RELEASE_KEY_URL`, an armored key on the releases' own host.
    #[test]
    fn the_release_key_is_pinned_by_its_fingerprint_and_url() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let makefile = std::fs::read_to_string(dir.join("../../Makefile")).unwrap();
        let line = makefile.lines().find(|l| l.starts_with("CLAUDE_GPG_FPR")).expect("CLAUDE_GPG_FPR in the Makefile");
        assert_eq!(line.split_whitespace().last(), Some(RELEASE_KEY_FPR));
        assert!(makefile.contains(RELEASE_KEY_URL), "the Makefile says where the key comes from");
        let host = |url: &str| url.strip_prefix("https://").and_then(|u| u.split('/').next()).map(str::to_string);
        assert_eq!(host(RELEASE_KEY_URL), host(crate::wire::pin::RELEASE_BASE));
        assert!(RELEASE_KEY_URL.ends_with(".asc"), "{RELEASE_KEY_URL}");
    }

    /// `n` random bytes.
    fn random(n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        getrandom::fill(&mut b).unwrap();
        b
    }

    /// `bytes` ASCII-armored as gpg writes a key: the BEGIN line of `begin`, no header, 64-character lines, the
    /// CRC24 line, the END line of `end`.
    fn armor_as(begin: &str, end: &str, bytes: &[u8]) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        let body: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        let crc = base64::engine::general_purpose::STANDARD.encode(&crc24(bytes).to_be_bytes()[1..]);
        format!("-----BEGIN {begin}-----\n\n{}\n={crc}\n-----END {end}-----\n", body.join("\n"))
    }

    fn armor(bytes: &[u8]) -> String {
        armor_as(PUBLIC_KEY_BLOCK, PUBLIC_KEY_BLOCK, bytes)
    }

    #[test]
    fn crc24_is_openpgps() {
        // CRC-24/OPENPGP's check value, and its initial register for no bytes.
        assert_eq!(crc24(b"123456789"), 0x0021_CF02);
        assert_eq!(crc24(b""), 0x00B7_04CE);
    }

    /// Random bytes of every length class (one to three past a 48-byte line, a key's size, a large one) come back
    /// whole through their armor, gpg's or with headers, CRLF line ends, blanks at line ends, no checksum line, or
    /// empty lines after the END line.
    #[test]
    fn dearmor_round_trips_random_bytes() {
        for n in [1, 2, 3, 47, 48, 49, 1188, 4096] {
            let bytes = random(n);
            let good = armor(&bytes);
            let no_crc: String = good.lines().filter(|l| !l.starts_with('=')).map(|l| format!("{l}\n")).collect();
            let blanks: String = good.lines().map(|l| format!("{l} \t\n")).collect();
            let forms = [
                good.clone(),
                good.replace('\n', "\r\n"),
                good.replacen("-----\n\n", "-----\nVersion: GnuPG v2\nComment: Fake Release Signing: a test\n\n", 1),
                blanks,
                no_crc,
                format!("{good}\n\n"),
                good.trim_end().to_string(),
            ];
            for (i, form) in forms.iter().enumerate() {
                assert_eq!(dearmor(form.as_bytes()).as_deref(), Ok(bytes.as_slice()), "{n} bytes, form {i}: {form}");
            }
        }
    }

    /// What does not start with one whole armored public key is refused (`NoKey`): a wrong checksum (its line or a
    /// body character changed; a second block after it changes nothing), another kind of block (BEGIN or END),
    /// anything before the BEGIN line, no empty line after the headers, a line base64 refuses or longer than 76, no
    /// END line, an empty key, text between the checksum and the END line, a checksum line of another length, bytes
    /// that are not text. A whole one with anything after it, a second block or text, is refused too (`More`). No
    /// refusal repeats the file's control characters, which would reach the terminal.
    #[test]
    fn dearmor_refuses_what_is_not_one_public_key_block() {
        let bytes = random(1188);
        let good = armor(&bytes);
        let crc_line = good.lines().find(|l| l.starts_with('=')).unwrap().to_string();
        let other_crc = format!("={}", if &crc_line[1..] == "AAAA" { "AAAB" } else { "AAAA" });
        let first_body = good.lines().nth(2).unwrap().to_string();
        let mut bent = first_body.clone().into_bytes();
        bent[10] = if bent[10] == b'A' { b'B' } else { b'A' };
        let bent = String::from_utf8(bent).unwrap();
        let long: String = {
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            let body: Vec<&str> = b64.as_bytes().chunks(80).map(|c| std::str::from_utf8(c).unwrap()).collect();
            good.replace(&good.lines().skip(2).take_while(|l| !l.starts_with('=')).collect::<Vec<_>>().join("\n"), &body.join("\n"))
        };
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("a wrong checksum", good.replace(&crc_line, &other_crc).into_bytes(), "CRC24"),
            ("a changed body", good.replacen(&first_body, &bent, 1).into_bytes(), "CRC24"),
            ("a changed body, then a second block", format!("{}{good}", good.replacen(&first_body, &bent, 1)).into_bytes(), "CRC24"),
            ("a signature", armor_as("PGP SIGNATURE", "PGP SIGNATURE", &bytes).into_bytes(), "\"PGP SIGNATURE\" block"),
            ("another END", armor_as(PUBLIC_KEY_BLOCK, "PGP MESSAGE", &bytes).into_bytes(), "closes a \"PGP MESSAGE\" block"),
            ("text before the BEGIN line", format!("a key:\n{good}").into_bytes(), "line 1: not an armor BEGIN line"),
            ("no empty line after the BEGIN line", good.replacen("-----\n\n", "-----\n", 1).into_bytes(), "not an armor header"),
            ("a character base64 refuses", good.replacen(&first_body, &first_body.replacen(&first_body[..1], "*", 1), 1).into_bytes(), "not a line of base64"),
            ("lines of 80 characters", long.into_bytes(), "not a line of base64"),
            ("bad padding", good.replacen(&first_body, &format!("{}==", &first_body[..62]), 1).into_bytes(), "base64"),
            ("no END line", good.lines().take_while(|l| !l.starts_with("-----END")).map(|l| format!("{l}\n")).collect::<String>().into_bytes(), "no END line"),
            ("an empty key", armor(&[]).into_bytes(), "line 3"),
            ("text after the checksum", good.replace(&crc_line, &format!("{crc_line}\n{first_body}")).into_bytes(), "between the checksum and the END line"),
            ("a short checksum line", good.replace(&crc_line, &crc_line[..4]).into_bytes(), "not four base64 characters"),
            ("a checksum line of escape sequences", good.replace(&crc_line, "=\u{1b}]0;x\u{7}").into_bytes(), "not four base64 characters"),
            ("a label of escape sequences", armor_as("\u{1b}[2K", PUBLIC_KEY_BLOCK, &bytes).into_bytes(), "line 1: a \"\\u{1b}[2K\" block"),
            ("not text", vec![0xFF, 0xFE, 0x00], "not UTF-8"),
            ("nothing", Vec::new(), "line 1"),
        ];
        for (what, text, want) in cases {
            let Err(ArmorError::NoKey(e)) = dearmor(&text) else { panic!("{what}: a key") };
            assert!(e.contains(want) && !e.contains(char::is_control), "{what}: {e:?}");
        }
        let line = |n: usize| good.lines().count() + n;
        let more = [
            (format!("{good}trailing\n"), format!("line {}: text after the END line", line(1))),
            (format!("{good}\u{1b}[2K\n"), format!("line {}: text after the END line", line(1))),
            (format!("{good}{good}"), format!("line {}: a second armored block", line(1))),
            (format!("{good}\n{}", armor(&random(32))), format!("line {}: a second armored block", line(2))),
        ];
        for (text, want) in more {
            assert_eq!(dearmor(text.as_bytes()), Err(ArmorError::More(want)), "{text:?}");
        }
    }

    /// A keyring of a v4 primary key with a `body` (old-format header 0x99 or the new-format 0xC6, a two-octet
    /// length either way), then a user id and a signature packet: the shape `gpg --export` gives. Random bytes,
    /// no key.
    fn keyring(body: &[u8], new_format: bool) -> Vec<u8> {
        let mut k = Vec::new();
        if new_format {
            let l = body.len() - 192;
            k.extend_from_slice(&[0xC6, u8::try_from((l >> 8) + 192).unwrap(), u8::try_from(l & 0xFF).unwrap()]);
        } else {
            k.push(0x99);
            k.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        }
        k.extend_from_slice(body);
        k.extend_from_slice(&[0xCD, 5]);
        k.extend_from_slice(b"Tests");
        k.extend_from_slice(&[0x88, 3, 4, 0x13, 1]);
        k
    }

    /// The body of a version 4 public key packet: noise under the version.
    fn v4_body() -> Vec<u8> {
        [vec![4], random(300)].concat()
    }

    /// One new-format packet of `tag` around `body` (under 192 bytes: a one-octet length).
    fn pkt(tag: u8, body: &[u8]) -> Vec<u8> {
        [vec![0xC0 | tag, u8::try_from(body.len()).unwrap()], body.to_vec()].concat()
    }

    /// A signature packet: `head`, its version and type first (0x10: a certification), then noise.
    fn sig(head: &[u8]) -> Vec<u8> {
        pkt(2, &[head.to_vec(), random(60)].concat())
    }

    /// `text` (a key file) must be refused as `Key` under `pinned`, saying `what` is published and where the way on
    /// is written.
    fn refused_as_the_key(text: &str, pinned: Option<&str>, what: &str) {
        let e = held_to(text.as_bytes(), pinned).expect_err(what);
        assert_eq!((e.word(), e.may_pass_again()), ("key", false), "{what}: {e}");
        assert_eq!(e.to_string(), format!("{RELEASE_KEY_URL}: {what} (what to do: README.md, \"The release key\"; a new fingerprint is read at {RELEASE_KEY_DOCS}, never here)"));
    }

    /// The v4 fingerprint: SHA-1 of 0x99, the two-octet length and the key packet's body, whatever the header's
    /// format and whatever packets follow; one changed body byte changes it. A keyring that is not one v4 primary
    /// key read whole is refused, another key after it (a secret key, a public key, a secret subkey) included.
    #[test]
    fn the_primary_fingerprint_is_v4s() {
        let body = v4_body();
        let mut hashed = vec![0x99];
        hashed.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        hashed.extend_from_slice(&body);
        let want = hex::encode_upper(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, &hashed).as_ref());
        assert_eq!(want.len(), 40);
        assert_eq!(primary_fingerprint(&keyring(&body, false)), Ok(want.clone()));
        assert_eq!(primary_fingerprint(&keyring(&body, true)), Ok(want.clone()), "the new-format header");
        let mut other = body.clone();
        other[100] ^= 1;
        assert_ne!(primary_fingerprint(&keyring(&other, false)), Ok(want));
        let k = keyring(&body, false);
        let mut v3 = body.clone();
        v3[0] = 3;
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("nothing", Vec::new(), "the keyring is empty"),
            ("a user id first", k[body.len() + 3..].to_vec(), "starts with a packet of tag 13"),
            ("two primary keys", [k.clone(), keyring(&body, true)].concat(), "packet 4: a second key (tag 6)"),
            ("a secret key after it", [k.clone(), pkt(5, &random(100))].concat(), "packet 4: a second key (tag 5)"),
            ("a secret subkey after it", [k.clone(), pkt(7, &random(100))].concat(), "packet 4: a second key (tag 7)"),
            ("a version 3 key", keyring(&v3, false), "version 3"),
            ("a cut signature", k[..k.len() - 1].to_vec(), "packet 3: a packet body of 3 bytes, 2 left"),
            ("a byte after the packets", [k.clone(), vec![0]].concat(), "packet 4: 0x00 is not a packet header"),
            ("a partial length", [&[0xC6, 0xE0][..], &body].concat(), "partial body length"),
            ("an indeterminate length", [&[0x9B][..], &body].concat(), "indeterminate"),
            ("a cut length", vec![0x99, 1], "truncated packet length"),
        ];
        for (what, ring, want) in cases {
            let e = primary_fingerprint(&ring).expect_err(what);
            assert!(e.contains(want), "{what}: {e}");
        }
    }

    /// The pinned key's shape: after its primary only user ids, user attributes and signatures pass. A subkey and its
    /// binding, a trust packet, a marker or a revocation of the key (of either signature format, wherever it stands: a
    /// revocation after the user id is one gpgv does not act on) is refused by name, the primary's fingerprint
    /// unchanged; a revocation is named before anything else. Another key after the primary (a secret key, tag 5) and a
    /// primary of another version are refused before any fingerprint is compared.
    #[test]
    fn the_pinned_key_comes_with_nothing_but_its_user_ids() {
        let body = v4_body();
        let ring = keyring(&body, false);
        let fpr = primary_fingerprint(&ring).unwrap();
        let (primary, after) = ring.split_at(3 + body.len());
        let with = |extra: &[Vec<u8>]| [std::slice::from_ref(&ring), extra].concat().concat();
        assert_eq!(pinned_shape(&ring), Ok(()));
        let attribute = with(&[pkt(17, &random(40)), sig(&[4, 0x10]), sig(&[3, 5, 0x10]), sig(&[4, 0x1F])]);
        assert_eq!(pinned_shape(&attribute), Ok(()), "a user attribute and its signature");
        assert_eq!(held_to(armor(&attribute).as_bytes(), Some(fpr.as_str())), Ok(attribute.clone()));
        let subkey = || pkt(14, &random(100));
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (with(&[subkey(), sig(&[4, 0x18])]), "packet 4: a subkey (tag 14)"),
            (with(&[pkt(17, &random(40)), subkey()]), "packet 5: a subkey (tag 14)"),
            (with(&[pkt(12, &[0, 0])]), "packet 4: a packet of tag 12, not a user id or a signature"),
            (with(&[pkt(10, b"PGP")]), "packet 4: a packet of tag 10, not a user id or a signature"),
            ([primary, &sig(&[4, 0x20]), after].concat(), "packet 2: a revocation of the key"),
            (with(&[sig(&[4, 0x20])]), "packet 4: a revocation of the key"),
            (with(&[sig(&[3, 5, 0x20])]), "packet 4: a revocation of the key"),
            (with(&[subkey(), sig(&[4, 0x20])]), "packet 5: a revocation of the key"),
        ];
        for (k, want) in cases {
            assert_eq!(pinned_shape(&k), Err(want.to_string()));
            assert_eq!(primary_fingerprint(&k).as_deref(), Ok(fpr.as_str()), "{want}: the same primary");
            refused_as_the_key(&armor(&k), Some(fpr.as_str()), &format!("the pinned key {fpr} is not published as it was pinned: {want}"));
            assert_eq!(held_to(armor(&k).as_bytes(), None), Ok(k.clone()), "{want}: nothing pinned (the fake API's rigs)");
        }
        let v3 = keyring(&[vec![3], random(300)].concat(), false);
        for (k, want) in [(with(&[pkt(5, &random(100))]), "packet 4: a second key (tag 5)"), (v3, "the primary key is of version 3, not 4")] {
            refused_as_the_key(&armor(&k), Some(fpr.as_str()), &format!("not one version 4 public key: {want}"));
        }
    }

    /// A fetched file is read whole up to its cap and refused past it (`Fetch`, its size and the cap named): the
    /// re-check after curl's `--max-filesize`. One that is not there is `Fetch` too.
    #[test]
    fn a_fetched_file_over_its_cap_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("claude-code.asc");
        std::fs::write(&p, vec![b'A'; 64]).unwrap();
        assert_eq!(read_capped(&p, 64), Ok(vec![b'A'; 64]));
        std::fs::write(&p, vec![b'A'; 65]).unwrap();
        let Err(ReleaseError::Fetch(m)) = read_capped(&p, 64) else { panic!("a file over its cap read") };
        assert!(m.ends_with("claude-code.asc is 65 bytes, over 64"), "{m}");
        let Err(ReleaseError::Fetch(m)) = read_capped(&t.path().join("none"), 64) else { panic!("a missing file read") };
        assert!(m.starts_with("cannot read the fetched"), "{m}");
    }

    /// The fetched armor as the keyring gpgv is given: a key whose primary is the pinned one passes; another primary
    /// (both fingerprints named) and a key that is not alone in its file are `Key`, refused and recorded, never tried
    /// again by itself; a file that does not start with a whole armored key is `Fetch`, which may pass again. The pin
    /// is `RELEASE_KEY_FPR`, always, but under the fake API, where nothing is pinned (the rig's random bytes pass).
    #[test]
    fn only_the_pinned_key_is_accepted() {
        let ring = keyring(&v4_body(), false);
        let fpr = primary_fingerprint(&ring).unwrap();
        assert_eq!(held_to(armor(&ring).as_bytes(), Some(fpr.as_str())), Ok(ring.clone()));
        let another = format!("the key's primary fingerprint is {fpr}, not the pinned {RELEASE_KEY_FPR}");
        refused_as_the_key(&armor(&ring), Some(RELEASE_KEY_FPR), &another);
        let real = accept_key(&VmKnobs::default(), armor(&ring).as_bytes()).expect_err("no pin outside the fake API");
        assert!(real.word() == "key" && real.to_string().contains(&another), "{real}");
        let noise = random(1188);
        let fake = VmKnobs { fake_api: Some("/t/fake.json".into()), ..VmKnobs::default() };
        assert_eq!(accept_key(&fake, armor(&noise).as_bytes()), Ok(noise.clone()), "the rig's bytes under the fake API");
        let e = held_to(armor(&noise).as_bytes(), Some(RELEASE_KEY_FPR)).expect_err("noise accepted");
        assert!(e.word() == "key" && e.to_string().contains("not one version 4 public key: "), "{e}");
        let bad = armor(&ring).replacen("\n=", "\nAAAA\n=", 1);
        let two = format!("{}{}", armor(&ring), armor(&noise));
        for pinned in [None, Some(fpr.as_str())] {
            let e = held_to(bad.as_bytes(), pinned).expect_err("a bad armor accepted");
            assert_eq!((e.word(), e.may_pass_again()), ("fetch", true));
            assert!(e.to_string().starts_with(&format!("{RELEASE_KEY_URL}: not an armored public key: ")), "{e}");
            refused_as_the_key(&two, pinned, &format!("the armored public key is not alone in its file: line {}: a second armored block", armor(&ring).lines().count() + 1));
        }
    }

    /// tests/fakes/curl.sh as the release curl's lab knob under the fake API, in `dir`: it serves `dir/release` and
    /// logs each call's argv and the names of its environment. (knobs, the served dir, the argv log, the env log).
    fn fake_release_curl(dir: &Path) -> (VmKnobs, PathBuf, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::fs::canonicalize(dir).unwrap();
        let (bin, served) = (root.join("release-curl"), root.join("release"));
        std::fs::create_dir_all(&served).unwrap();
        std::fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fakes/curl.sh"), &bin).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (log, env) = (root.join("curl.log"), root.join("curl-env.log"));
        let knobs_text = format!("export FAKE_CURL_DIR='{}'\nexport FAKE_CURL_LOG='{}'\nexport FAKE_CURL_ENV_LOG='{}'\n", served.display(), log.display(), env.display());
        std::fs::write(root.join("release-curl.knobs"), knobs_text).unwrap();
        (VmKnobs { fake_api: Some(root.join("fake.json")), release_curl: Some(bin), ..VmKnobs::default() }, served, log, env)
    }

    /// The key's curl under tests/fakes/curl.sh (the release curl's lab knob): `-q` first, https only,
    /// `--max-filesize` the key's cap, a cleared environment; the served armor comes back as its bytes; a missing
    /// key (404) and one over the cap (curl's exit 63, nothing written) are `Fetch`, naming the URL.
    #[test]
    fn the_key_is_fetched_by_the_release_curl() {
        let t = tempfile::tempdir().unwrap();
        let (knobs, served, log, env) = fake_release_curl(t.path());
        let key = served.join("claude-code.asc");
        let bytes = random(1188);
        std::fs::write(&key, armor(&bytes)).unwrap();
        let work = tempfile::tempdir().unwrap();
        assert_eq!(release_key(&knobs, work.path()), Ok(bytes));
        let lines = std::fs::read_to_string(&log).unwrap();
        let line = lines.lines().next().unwrap();
        assert!(line.starts_with(&format!("-q --proto =https --tlsv1.2 -fsSL --max-time 60 --max-filesize {RELEASE_KEY_MAX_BYTES} -o ")), "{line}");
        assert!(line.ends_with(&format!(" {RELEASE_KEY_URL}")), "{line}");
        assert_eq!(std::fs::read_to_string(&env).unwrap(), "LC_ALL PATH\n", "only PATH and LC_ALL reach curl");
        std::fs::remove_file(&key).unwrap();
        let work = tempfile::tempdir().unwrap();
        let Err(ReleaseError::Fetch(m)) = release_key(&knobs, work.path()) else { panic!("a missing key fetched") };
        assert!(m.starts_with(&format!("{RELEASE_KEY_URL}: curl exit 22")), "{m}");
        std::fs::write(&key, vec![b'A'; usize::try_from(RELEASE_KEY_MAX_BYTES).unwrap() + 1]).unwrap();
        let work = tempfile::tempdir().unwrap();
        let Err(ReleaseError::Fetch(m)) = release_key(&knobs, work.path()) else { panic!("an oversized key fetched") };
        assert!(m.starts_with(&format!("{RELEASE_KEY_URL}: curl exit 63")), "{m}");
        assert!(!work.path().join("claude-code.asc").exists(), "nothing written past the cap");
        std::fs::write(&key, armor(&random(64)).replacen("\n=", "\nAAAA\n=", 1)).unwrap();
        let work = tempfile::tempdir().unwrap();
        let Err(ReleaseError::Fetch(m)) = release_key(&knobs, work.path()) else { panic!("a bad armor accepted") };
        assert!(m.contains("not an armored public key"), "{m}");
        assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 4, "one curl each");
    }

    /// Live (never in the default run): the key published at `RELEASE_KEY_URL`, fetched by /usr/bin/curl as a
    /// verification fetches it, is one armored v4 key whose primary fingerprint is `RELEASE_KEY_FPR`.
    #[test]
    #[ignore = "live: fetches the release key from downloads.claude.ai; cargo test -p ai-env-cli --lib the_published_release_key -- --ignored"]
    fn the_published_release_key_is_the_pinned_one() {
        let work = tempfile::tempdir().unwrap();
        let keyring = release_key(&VmKnobs::default(), work.path()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(primary_fingerprint(&keyring).as_deref(), Ok(RELEASE_KEY_FPR));
    }

    #[test]
    fn the_release_curl_argv_is_q_first_https_only() {
        let args = curl_args("https://downloads.claude.ai/claude-code-releases/2.1.308/manifest.json", Path::new("/t/m.json"), 60, Some(MANIFEST_MAX_BYTES));
        assert_eq!(args, ["-q", "--proto", "=https", "--tlsv1.2", "-fsSL", "--max-time", "60", "--max-filesize", "1048576", "-o", "/t/m.json", "https://downloads.claude.ai/claude-code-releases/2.1.308/manifest.json"]);
        let bin = curl_args("https://x/claude", Path::new("/t/.partial"), 900, Some(290));
        assert_eq!(&bin[5..9], ["--max-time", "900", "--max-filesize", "290"]);
    }

    #[test]
    fn under_the_fake_api_the_real_programs_are_never_the_fallback() {
        let fake = VmKnobs { fake_api: Some("/t/fake.json".into()), ..VmKnobs::default() };
        let e = lab_programs(&fake, &[LabProgram::Curl, LabProgram::Gpgv]).unwrap_err();
        assert!(e.contains("AI_ENV_BRIDGE_LAB_RELEASE_CURL"), "{e}");
        let e = lab_programs(&VmKnobs { release_curl: Some("/bin/sh".into()), ..fake.clone() }, &[LabProgram::Curl, LabProgram::Gpgv, LabProgram::Make]).unwrap_err();
        assert!(e.contains("AI_ENV_BRIDGE_LAB_GPGV"), "{e}");
        assert!(lab_programs(&VmKnobs::default(), &[LabProgram::Curl, LabProgram::Gpgv, LabProgram::Make]).is_ok(), "no fake API: the real programs");
        let e = lab_programs(&VmKnobs { release_curl: Some("/bin/sh".into()), ..VmKnobs::default() }, &[LabProgram::Curl]).unwrap_err();
        assert!(e.contains("needs AI_ENV_BRIDGE_LAB_FAKE_API"), "a knob alone: {e}");
        assert!(matches!(verified_manifest(&Paths::from_root_and_env("/nonexistent".into(), None), &fake, "2.1.308"), Err(ReleaseError::Fetch(_))));
    }
}
