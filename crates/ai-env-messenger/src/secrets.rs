//! The filter for secrets: a text, or a text file, in which one is recognised is refused, before it is sent and again at the
//! relay. It knows forms and not values, so it does not find every secret.
//!
//! Agents write about code all day, so a form alone is not enough where code has the same one. A marker of a private key
//! needs a key's text behind it, a name such as `token` a value that looks drawn ([`random`]), and a password's name one
//! that is not made of words ([`password`]). What stands for a value (`$NAME`, `<token>`, `****`) is none.
//!
//! The relay runs this on files of 100 MB, for anybody with a token. So a [`Scan`] holds [`SCAN_MEMORY`] bytes and no more,
//! each place of the text is looked at once, and a rule reads at most [`AHEAD`] bytes from there, most of them far fewer.
//! There is no regular expression.

use std::collections::BTreeMap;

use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use serde::de::IgnoredAny;

/// What was recognised. It says the kind and nothing of the text, not even where or how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// A private key: PEM's kinds, OpenSSH's, PGP's, age's.
    PrivateKey,
    /// A JWT or a JWE with a real header, ai-env's session token too.
    Jwt,
    /// What follows `Bearer`, `Basic` or `Authorization`.
    Authorization,
    /// A password in a URL.
    UrlPassword,
    /// An AWS access key id with its secret key beside it.
    AwsKey,
    /// A token that starts as a known service's do.
    ServiceToken,
    /// A name such as `password`, `secret` or `token` that is given a value.
    NamedSecret,
    /// A credential for Docker work, `AI_DOCKER_…`.
    DockerCredential,
}

impl Rule {
    /// The word a log line holds.
    pub const fn word(self) -> &'static str {
        match self {
            Rule::PrivateKey => "private_key",
            Rule::Jwt => "jwt",
            Rule::Authorization => "authorization",
            Rule::UrlPassword => "url_password",
            Rule::AwsKey => "aws_key",
            Rule::ServiceToken => "service_token",
            Rule::NamedSecret => "named_secret",
            Rule::DockerCredential => "docker_credential",
        }
    }

    /// What a person reads: "this text holds …".
    pub const fn text(self) -> &'static str {
        match self {
            Rule::PrivateKey => "a private key",
            Rule::Jwt => "a signed token (JWT)",
            Rule::Authorization => "the value of an Authorization header",
            Rule::UrlPassword => "a URL with a password",
            Rule::AwsKey => "an AWS access key with its secret",
            Rule::ServiceToken => "a token of a known service",
            Rule::NamedSecret => "a password, secret or token with its value",
            Rule::DockerCredential => "a credential for Docker work (AI_DOCKER_)",
        }
    }
}

/// The first secret in `text`, by its kind.
pub fn find(text: &str) -> Option<Rule> {
    let mut scan = Scan::new();
    scan.piece(text.as_bytes()).or_else(|| scan.finish())
}

/// How much of a file's beginning says whether it is a text.
pub const TEXT_HEAD: usize = 8_192;

/// Whether a file that begins with `head` is searched: a zero byte in its first [`TEXT_HEAD`] bytes makes it none. What is
/// left includes texts in an old 8-bit alphabet, and small files of other kinds, which cost nothing.
pub fn is_text(head: &[u8]) -> bool {
    !head[..head.len().min(TEXT_HEAD)].contains(&0)
}

/// How far a rule reads from the place it starts at. The longest token of ai-env has less than half of it.
const AHEAD: usize = 16 * 1024;
/// How far it reads back.
const BACK: usize = 512;
/// How much a scan takes in at once.
const STEP: usize = 32 * 1024;
/// The bytes a [`Scan`] holds, however large the file is.
pub const SCAN_MEMORY: usize = BACK + 2 * STEP + AHEAD;

/// The filter for a file that is read in pieces. Where they are cut changes nothing.
pub struct Scan {
    /// The text from [`BACK`] bytes or more before `next` on, without colour codes.
    text: Vec<u8>,
    /// The first place that was not looked at yet.
    next: usize,
    /// The end of the last value that was judged: no sign before it is asked for its own value.
    judged: usize,
    colour: Colour,
    found: Option<Rule>,
}

/// Where a scan stands in a terminal's colour code: `ESC [`, digits and signs, one letter. Coloured output has them between a
/// name and its value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Colour {
    No,
    Escape,
    Open,
}

/// Without the text.
impl std::fmt::Debug for Scan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scan").field("found", &self.found).finish_non_exhaustive()
    }
}

impl Default for Scan {
    fn default() -> Scan {
        Scan::new()
    }
}

impl Scan {
    /// A scan of nothing yet.
    pub fn new() -> Scan {
        Scan { text: Vec::with_capacity(SCAN_MEMORY), next: 0, judged: 0, colour: Colour::No, found: None }
    }

    /// The next piece of the file. Once something is found, that is every later answer too.
    pub fn piece(&mut self, piece: &[u8]) -> Option<Rule> {
        for part in piece.chunks(STEP) {
            if self.found.is_some() {
                break;
            }
            self.take(part);
            self.look(self.text.len().saturating_sub(AHEAD));
            // Only now and then, so that many small pieces do not move the text at each one.
            if self.next > BACK + STEP {
                let done = self.next - BACK;
                self.text.drain(..done);
                (self.next, self.judged) = (BACK, self.judged.saturating_sub(done));
            }
        }
        self.found
    }

    /// The end of the file.
    pub fn finish(mut self) -> Option<Rule> {
        self.look(self.text.len());
        self.found
    }

    /// Adds `part` without its colour codes.
    fn take(&mut self, part: &[u8]) {
        const ESCAPE: u8 = 0x1b;
        if self.colour == Colour::No && !part.contains(&ESCAPE) {
            self.text.extend_from_slice(part);
            return;
        }
        for &b in part {
            self.colour = match (self.colour, b) {
                (_, ESCAPE) => Colour::Escape,
                (Colour::Escape, b'[') | (Colour::Open, 0x20..=0x3f) => Colour::Open,
                (Colour::Open, 0x40..=0x7e) => Colour::No,
                _ => {
                    self.text.push(b);
                    Colour::No
                }
            };
        }
    }

    /// Asks the rules at each place up to `end`.
    fn look(&mut self, end: usize) {
        while self.found.is_none() {
            let Some(step) = self.text[self.next..end].iter().position(|b| STARTS[usize::from(*b)]) else {
                self.next = end;
                return;
            };
            let at = self.next + step;
            let (back, ahead) = (&self.text[at.saturating_sub(BACK)..at], &self.text[at..self.text.len().min(at + AHEAD)]);
            self.found = match ahead[0] {
                b':' if ahead.starts_with(b"://") => url_password(back, &ahead[3..]).then_some(Rule::UrlPassword),
                // The same in JSON that escapes its slashes, as PHP writes it.
                b':' if ahead.starts_with(b":\\/\\/") => url_password(back, &ahead[5..]).then_some(Rule::UrlPassword),
                b':' | b'=' if at < self.judged => None,
                b':' | b'=' => {
                    let (rule, read) = named(back, ahead);
                    self.judged = at + read;
                    rule
                }
                b'-' => (back.last() != Some(&b'-') && private_key(ahead)).then_some(Rule::PrivateKey),
                _ if starts_word(back) => word(back, ahead),
                _ => None,
            };
            self.next = at + 1;
        }
    }
}

/// The bytes that a rule starts at: the signs, and the first letters of the words in [`word`].
const STARTS: [bool; 256] = {
    let (all, mut starts, mut i) = (b"-:=ABGLbdeghnrsvwxy", [false; 256], 0);
    while i < all.len() {
        starts[all[i] as usize] = true;
        i += 1;
    }
    starts
};

/// Whether a word begins behind `back`: also after an escape such as the `\n` of a JSON string or the `%3D` of a URL.
fn starts_word(back: &[u8]) -> bool {
    match back {
        [.., b'\\', b'n' | b'r' | b't'] | [.., b'%', _, _] | [] => true,
        [.., last] => !is_name(*last),
    }
}

/// The rules for a word of its own.
fn word(back: &[u8], ahead: &[u8]) -> Option<Rule> {
    match ahead[0] {
        b'A' if age_key(ahead) => Some(Rule::PrivateKey),
        b'A' if aws_key(back, ahead) => Some(Rule::AwsKey),
        b'L' if encoded_private_key(ahead) => Some(Rule::PrivateKey),
        b'e' | b'v' if jwt(ahead) => Some(Rule::Jwt),
        b'B' | b'b' if authorization(ahead) => Some(Rule::Authorization),
        _ if service_token(ahead) => Some(Rule::ServiceToken),
        _ => None,
    }
}

// ---- the text's parts -------------------------------------------------------

/// How many bytes at the start of `s` are such.
fn run(s: &[u8], such: impl Fn(u8) -> bool) -> usize {
    s.iter().take_while(|b| such(**b)).count()
}

/// How many bytes at the end of `s` are such.
fn run_back(s: &[u8], such: impl Fn(u8) -> bool) -> usize {
    s.iter().rev().take_while(|b| such(**b)).count()
}

/// Whether `what` stands in `s`, in any case.
fn holds(s: &[u8], what: &str) -> bool {
    s.windows(what.len()).any(|w| w.eq_ignore_ascii_case(what.as_bytes()))
}

/// Whether `s` starts with `what`, in any case.
fn starts(s: &[u8], what: &str) -> bool {
    s.get(..what.len()).is_some_and(|head| head.eq_ignore_ascii_case(what.as_bytes()))
}

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// A name's characters, and those of base64url.
fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

/// Those of base64, its padding left out.
fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')
}

fn is_quote(b: u8) -> bool {
    matches!(b, b'"' | b'\'' | b'`')
}

/// The words of a name, of letters alone: `DB_PASSWORD`, `dbPassword2` and `DBPassword` have two each.
fn words(mut name: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        name = &name[run(name, |b| !b.is_ascii_alphabetic())..];
        let capitals = run(name, |b| b.is_ascii_uppercase());
        let small = run(&name[capitals..], |b| b.is_ascii_lowercase());
        let len = match (capitals, small) {
            (0 | 1, _) => capitals + small,
            (_, 0) => capitals,
            // The last capital begins the next word.
            _ => capitals - 1,
        };
        let (word, rest) = name.split_at(len);
        name = rest;
        (len > 0).then_some(word)
    })
}

fn is_one_of(word: &[u8], list: &[&str]) -> bool {
    list.iter().any(|w| word.eq_ignore_ascii_case(w.as_bytes()))
}

// ---- what a value is ----------------------------------------------------------

/// Whether `s` stands in brackets: `<token>`, `[REDACTED]`, `(none)`. A generated password can begin as they do.
fn bracketed(s: &[u8]) -> bool {
    matches!((s.first(), s.last()), (Some(b'<'), Some(b'>')) | (Some(b'['), Some(b']')) | (Some(b'('), Some(b')')))
}

/// Whether `s` stands for a value and is none: a variable, a template, a mask, a path, an example's words.
fn placeholder(s: &[u8]) -> bool {
    let first = s.first().copied().unwrap_or(b' ');
    let variable = first == b'$' && s.get(1).is_some_and(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'{' | b'('));
    let template = s.iter().position(|b| *b == b'{').is_some_and(|open| s[open..].contains(&b'}')) || first == b'%' && s.last() == Some(&b'%');
    // One key in 64 begins with a slash in base64.
    let path = s.starts_with(b"./") || s.starts_with(b"~/") || first == b'/' && !drawn(&s[1..]);
    // `yourToken`, `change-me`: not the end of `Exchange`.
    let begins = |i: usize| i == 0 || !s[i - 1].is_ascii_alphabetic() || s[i - 1].is_ascii_lowercase() && s[i].is_ascii_uppercase();
    let inside = |i: usize| {
        let what = match s[i].to_ascii_lowercase() {
            b'*' => "****",
            b'.' => "...",
            // A format's `%s`; a password can hold the two characters.
            b'%' => return s.get(i + 1) == Some(&b's') && !s.get(i + 2).is_some_and(u8::is_ascii_alphanumeric),
            b'x' => "xxxx",
            b'e' => "example",
            b'p' => "placeholder",
            b'r' => "redacted",
            b'y' if begins(i) => "your",
            b'c' if begins(i) => "change",
            b'd' if begins(i) => "dummy",
            b'i' if begins(i) => "insert",
            0xe2 => "\u{2026}",
            _ => return false,
        };
        starts(&s[i..], what)
    };
    bracketed(s) || variable || template || path || (0..s.len()).any(inside)
}

/// Whether `s` looks drawn and stands for no value.
fn random(s: &[u8]) -> bool {
    drawn(s) && !placeholder(s)
}

/// Whether `s` looks drawn, as tokens and keys are: its letters and digits change kind so often that they form no words. A
/// drawn text changes at about every second character; a name keeps on for four or more.
fn drawn(s: &[u8]) -> bool {
    let separates = |b: &u8| matches!(b, b'-' | b'_' | b'.' | b'/' | b':');
    // A name's words stand between separators; of a drawn text, which may hold some too, the longest part tells enough.
    let longest = s.split(separates).max_by_key(|part| part.len()).unwrap_or_default();
    let judged = if longest.len() >= 16 { longest } else { s };
    let (mut parts, mut chars, mut seen, mut kinds) = (1, 0, [false; 256], [false; 4]);
    // The kind of the character before, and whether it was a capital that began a part.
    let (mut before, mut capital) = (None, false);
    for &b in judged {
        if separates(&b) {
            before = None;
            continue;
        }
        let kind = match b {
            b'a'..=b'z' => 0,
            b'A'..=b'Z' => 1,
            b'0'..=b'9' => 2,
            _ => 3,
        };
        let changes = before.is_some_and(|before| before != kind);
        // A capital and the small letters behind it are one word.
        if changes && !(kind == 0 && capital) {
            parts += 1;
        }
        capital = kind == 1 && before != Some(1);
        (before, chars) = (Some(kind), chars + 1);
        (seen[usize::from(b)], kinds[kind]) = (true, true);
    }
    // Without a digit a short one can be a name such as `isOkToGo`.
    let mixed = if kinds[2] { kinds[0] || kinds[1] } else { kinds[0] && kinds[1] && longest.len() >= 16 };
    // No name is of hex digits alone for so long, nor has it digits in so many places: a drawn text of capitals and digits, or
    // of small letters and digits, changes less often.
    let hex = longest.len() >= 32 && longest.iter().all(u8::is_ascii_hexdigit);
    let digits = longest.len() >= 16 && longest.split(|b| !b.is_ascii_digit()).filter(|group| !group.is_empty()).count() >= 3;
    longest.len() >= 8 && mixed && seen.iter().filter(|s| **s).count() >= 8 && (hex || digits || 2 * chars < 7 * parts)
}

/// Whether `s`, whose start already says that it is a key or a token, is one and no stand-in: of two kinds of characters or
/// more, and of more than a few.
fn genuine(s: &[u8]) -> bool {
    let kinds = [u8::is_ascii_uppercase, u8::is_ascii_lowercase, u8::is_ascii_digit].iter().filter(|kind| s.iter().any(**kind)).count();
    let mut seen = [false; 256];
    s.iter().filter(|b| b.is_ascii_alphanumeric()).for_each(|b| seen[usize::from(*b)] = true);
    kinds >= 2 && seen.iter().filter(|s| **s).count() >= 8 && !placeholder(s)
}

/// Whether `s` is a uuid, which names a thing and opens nothing.
fn is_uuid(s: &[u8]) -> bool {
    s.len() == 36 && s.iter().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { *b == b'-' } else { b.is_ascii_hexdigit() })
}

/// Words that examples, tests and descriptions have in the place of a password.
/// A password's own names stand last: a scanner of secrets takes the word behind one of them for its value.
const PLAIN: [&str; 64] = [
    "a", "abc", "abcdef", "admin", "alice", "anonymous", "app", "bar", "base", "baz", "bob", "changeme", "char", "client", "correct", "db", "demo", "fake", "foo", "guest", "hash", "here",
    "host", "int", "key", "letmein", "local", "md", "me", "ms", "my", "name", "new", "none", "oauth", "old", "postgres", "qwerty",
    "repo", "root", "s", "sample", "secret", "sha", "some", "someone", "str", "string", "temp", "test", "the", "token", "uint", "user", "utf", "value", "varchar", "wrong",
    "pass", "password", "passwd", "passphrase", "pw", "pwd",
];

/// Whether `s` holds a few plain words and no other, whatever digits and signs stand between them.
fn is_plain(s: &[u8]) -> bool {
    /// More of them are no example, and take time.
    const FEW: usize = 8;
    words(s).enumerate().all(|(i, word)| i < FEW && is_one_of(word, &PLAIN))
}

/// Whether `s`, which stands where only a password can, is one that somebody could use.
fn given(s: &[u8]) -> bool {
    s.len() >= 6 && !placeholder(s) && !is_plain(s)
}

/// Whether `s` is a number as programs write it, `0x` and its digits. A password can begin the same way and go on otherwise.
fn hex_number(s: &[u8]) -> bool {
    s.strip_prefix(b"0x").is_some_and(|rest| {
        let digits = run(rest, |b| b.is_ascii_hexdigit() || b == b'_');
        digits > 0 && !rest[digits..].first().is_some_and(u8::is_ascii_alphanumeric)
    })
}

/// Whether `s`, the value of a password's name, is a password and no word, type or name: letters with digits or signs, or
/// drawn ones.
fn password(s: &[u8], place: Place) -> bool {
    let letters = s.iter().any(u8::is_ascii_alphabetic);
    let more = s.iter().any(|b| match b {
        b'0'..=b'9' | b'!' | b'@' | b'#' | b'$' | b'%' | b'^' | b'&' | b'+' | b'=' | b'?' | b'~' => true,
        // In code and in sentences they stand around words.
        b'*' | b';' | b'|' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'<' | b'>' => place == Place::Variable,
        _ => false,
    });
    letters && (more || random(s)) && !holds(s, "://") && !hex_number(s) && given(s)
}

// ---- the rules ------------------------------------------------------------------

/// How a secret starts: `spaced` without the space at its end. In a program short texts stand side by side, and a start with
/// the next text behind it can look like a whole secret to `ai-env infra scan`, which every binary goes through; the space
/// stays there between them (as in ai-env-cli's `wire::redact`).
const fn start(spaced: &'static str) -> &'static [u8] {
    let (start, end) = spaced.as_bytes().split_at(spaced.len() - 1);
    assert!(end[0] == b' ', "a start is written with a space at its end");
    start
}

/// Whether a private key starts at the dashes: the marker of PEM's, PGP's or SSH2's kinds, and a key's text behind it. Code and
/// documents name the marker alone.
fn private_key(ahead: &[u8]) -> bool {
    /// Where the text begins at the latest: behind the few lines an encrypted key has first.
    const NEAR: usize = 1024;
    let dashes = run(ahead, |b| b == b'-');
    let rest = &ahead[dashes..];
    let Some(rest) = rest[run(rest, is_blank)..].strip_prefix(b"BEGIN ") else { return false };
    let (label, rest) = rest.split_at(run(rest, |b| b.is_ascii_alphanumeric() || b == b' '));
    if dashes < 4 || !holds(label, "PRIVATE KEY") {
        return false;
    }
    let text = &rest[run(rest, |b| b == b'-')..];
    let text = &text[..text.len().min(NEAR)];
    let text = &text[..text.windows(4).position(|w| w == b"----").unwrap_or(text.len())];
    let is_key = |line: &[u8]| line.len() >= 32 && [u8::is_ascii_uppercase, u8::is_ascii_lowercase, u8::is_ascii_digit].iter().all(|kind| line.iter().any(kind));
    text.split(|b| !is_base64(*b)).any(is_key)
}

/// Whether the word is a private key's PEM block in base64, as a kubeconfig holds it.
fn encoded_private_key(ahead: &[u8]) -> bool {
    /// The first characters that say which kind of block it is.
    const HEAD: usize = 64;
    // The base64 of `-----BEGI`.
    if !ahead.starts_with(b"LS0tLS1CRUdJ") {
        return false;
    }
    // `base64` writes lines, which a file may have indented.
    let near = &ahead[..ahead.len().min(4 * HEAD)];
    let text: Vec<u8> = near.split(|b| *b == b'\n').flat_map(<[u8]>::trim_ascii).copied().take(2 * HEAD).collect();
    text.len() == 2 * HEAD && text.iter().all(|b| is_base64(*b)) && ANY_BASE64.decode(&text[..HEAD]).is_ok_and(|marker| holds(&marker, "PRIVATE KEY"))
}

/// Whether the word is an age identity: a key, or a plugin's handle of one.
fn age_key(ahead: &[u8]) -> bool {
    let Some(rest) = ahead.strip_prefix(start("AGE-SECRET-KEY- ")).or_else(|| ahead.strip_prefix(start("AGE-PLUGIN- "))) else { return false };
    let name = &rest[..run(rest, is_name)];
    // The longest part is the key's text, in capitals and digits.
    name.split(|b| *b == b'-').any(|part| part.len() >= 40 && genuine(part))
}

/// Whether the word is a JWT: a header that names an algorithm, then two segments or more, which a JWE has. Of ai-env's session
/// token the first segment is `v1` and the claims say what it is.
fn jwt(ahead: &[u8]) -> bool {
    /// The fewest characters of a signature.
    const SIGNATURE_MIN: usize = 16;
    let (text, member, behind) = match ahead.strip_prefix(b"v1.") {
        Some(rest) => (rest, "session_id", 1),
        None => (ahead, "alg", 2),
    };
    // The base64 of `{"`.
    if !text.starts_with(start("eyJ ")) {
        return false;
    }
    let (json, rest) = text.split_at(run(text, is_name));
    let parsed = |json: Vec<u8>| serde_json::from_slice::<BTreeMap<String, IgnoredAny>>(&json).is_ok_and(|all| all.contains_key(member));
    if !URL_SAFE_NO_PAD.decode(json).is_ok_and(parsed) {
        return false;
    }
    // The segments between: the claims or, of a JWE, the encrypted key, which can be empty.
    let last = (0..behind).try_fold(rest, |rest, i| {
        let segment = rest.strip_prefix(b".")?;
        Some(if i + 1 == behind { segment } else { &segment[run(segment, is_name)..] })
    });
    last.is_some_and(|last| last.len() >= SIGNATURE_MIN && last[..SIGNATURE_MIN].iter().all(|b| is_name(*b) || *b == b'.'))
}

/// Whether the word is `Bearer` with a token behind it, or `Basic` with a user and a password.
fn authorization(ahead: &[u8]) -> bool {
    let bearer = starts(ahead, "bearer");
    let Some(rest) = ahead.get(if bearer { 6 } else { 5 }..).filter(|rest| rest.first().is_some_and(|b| is_blank(*b)) && (bearer || starts(ahead, "basic"))) else { return false };
    let value = &rest[run(rest, is_blank)..];
    let value = &value[..run(value, |b| is_name(b) || is_base64(b) || matches!(b, b'.' | b'~' | b'='))];
    if bearer {
        value.len() >= 16 && random(value)
    } else {
        basic(value)
    }
}

/// base64 with its padding or without.
const ANY_BASE64: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent));

/// Whether `value` is the base64 of `user:password`.
fn basic(value: &[u8]) -> bool {
    let Ok(pair) = ANY_BASE64.decode(value) else { return false };
    let Some(colon) = pair.iter().position(|b| *b == b':') else { return false };
    pair.iter().all(|b| matches!(b, 0x20..=0x7e)) && given(&pair[colon + 1..])
}

/// Whether a URL whose `://` stands between `back` and `rest` has a password: after a colon, before the `@` and the host.
fn url_password(back: &[u8], rest: &[u8]) -> bool {
    let host = &rest[..run(rest, |b| !matches!(b, b'/' | b'?' | b'#' | b'<' | b'>' | b'\\') && !is_quote(b) && !b.is_ascii_whitespace()).min(1024)];
    let Some(at) = host.iter().rposition(|b| *b == b'@') else { return false };
    let Some(colon) = host[..at].iter().position(|b| *b == b':') else { return false };
    let (user, password) = (&host[..colon], &host[colon + 1..at]);
    // A port, and behind it an address of somebody or another URL.
    let port = run(password, |b| b.is_ascii_digit());
    let is_port = (1..=5).contains(&port) && password.get(port).is_some_and(|b| matches!(b, b',' | b';' | b')' | b'|'));
    back.last().is_some_and(u8::is_ascii_alphanumeric) && !is_port && user != password && given(password)
}

/// Whether the word is an AWS access key id with a secret key near it. The id alone opens nothing.
fn aws_key(back: &[u8], ahead: &[u8]) -> bool {
    /// How far off the secret may stand.
    const NEAR: usize = 256;
    const ID: usize = 20;
    /// A secret key's characters.
    const SECRET: usize = 40;
    let capitals = run(ahead, |b| b.is_ascii_uppercase() || b.is_ascii_digit());
    if !(ahead.starts_with(start("AKIA ")) || ahead.starts_with(start("ASIA "))) || capitals != ID || ahead.get(ID).is_some_and(|b| is_name(*b)) {
        return false;
    }
    // A commit's id has 40 characters too, and no capital.
    let secret = |near: &[u8]| near.split(|b| !is_base64(*b)).any(|part| part.len() == SECRET && part.iter().any(u8::is_ascii_uppercase) && random(part));
    secret(&back[back.len().saturating_sub(NEAR)..]) || secret(&ahead[ID..ahead.len().min(ID + NEAR)])
}

/// How the tokens of known services start, and the fewest characters that follow.
const SERVICES: [(&[u8], usize); 40] = [
    // GitHub
    (start("ghp_ "), 36),
    (start("gho_ "), 36),
    (start("ghu_ "), 36),
    (start("ghs_ "), 36),
    (start("ghr_ "), 36),
    (start("github_pat_ "), 60),
    // GitLab
    (start("glpat- "), 20),
    (start("gldt- "), 20),
    (start("glrt- "), 20),
    (start("glptt- "), 20),
    (start("glcbt- "), 20),
    (start("glsoat- "), 20),
    (start("glagent- "), 20),
    // Slack
    (start("xoxb- "), 20),
    (start("xoxp- "), 20),
    (start("xoxa- "), 20),
    (start("xoxr- "), 20),
    (start("xoxs- "), 20),
    (start("xoxc- "), 20),
    (start("xoxd- "), 20),
    (start("xoxe- "), 20),
    (start("xoxe. "), 20),
    (start("xapp- "), 20),
    // Anthropic, OpenAI and those that took its form
    (start("sk-ant- "), 20),
    (start("sk-proj- "), 20),
    (start("sk-svcacct- "), 20),
    (start("sk-admin- "), 20),
    (start("sk- "), 32),
    // Google
    (start("AIza "), 35),
    (start("GOCSPX- "), 20),
    (start("ya29. "), 20),
    // npm
    (start("npm_ "), 36),
    // Docker
    (start("dckr_pat_ "), 20),
    (start("dckr_oat_ "), 20),
    // Stripe
    (start("sk_live_ "), 20),
    (start("sk_test_ "), 20),
    (start("rk_live_ "), 20),
    (start("rk_test_ "), 20),
    (start("whsec_ "), 24),
    // Hugging Face
    (start("hf_ "), 30),
];

/// Those of them that names in code have too, as in `npm_config_…`: a token has no words behind it.
const WORDY: [&[u8]; 3] = [start("sk- "), start("npm_ "), start("hf_ ")];

/// Whether the word is a known service's token.
fn service_token(ahead: &[u8]) -> bool {
    /// No word of a name is this long.
    const PART: usize = 24;
    SERVICES.iter().any(|(start, least)| {
        ahead.strip_prefix(*start).is_some_and(|rest| {
            let token = &rest[..run(rest, is_name).min(256)];
            let wordless = || token.split(|b| matches!(b, b'-' | b'_')).any(|part| part.len() >= PART) || random(token);
            token.len() >= *least && genuine(token) && (!WORDY.contains(start) || wordless())
        })
    })
}

/// What a name says its value is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Password,
    Secret,
    Token,
    /// A header's value: a scheme, and a token or a password behind it.
    Authorization,
    /// `"auth": "…"` of a Docker configuration: the base64 of a user and a password.
    Basic,
    /// Of a credential for Docker work, the secret behind this many other words.
    Docker { before: usize },
}

/// How the names of credentials for Docker work start (`ai-env-relay-client`'s `credentials::PREFIXES`), and the words that
/// stand before the secret in their values: `host user token`, `repository token`, `value`.
const DOCKER: [(&str, usize); 3] = [("AI_DOCKER_REGISTRY_", 2), ("AI_DOCKER_GIT_", 1), ("AI_DOCKER_SECRET_", 0)];
/// What makes a `key` a secret one, before it.
const KEYS: [&str; 9] = ["api", "access", "private", "secret", "signing", "encryption", "master", "auth", "account"];
/// Before `token`: one that marks a place in a list, or a form that a page sent.
const HARMLESS_TOKENS: [&str; 10] = ["next", "page", "continuation", "forward", "backward", "sync", "csrf", "xsrf", "cancel", "cancellation"];
/// Behind such a word: the value tells something of the secret and is not it.
const ABOUT: [&str; 65] = [
    "address", "addr", "age", "algorithm", "alg", "arn", "at", "budget", "cert", "certificate", "checksum", "class", "count",
    "digest", "encoding", "encryption", "env", "error", "expiry", "expires", "field", "file", "fingerprint", "format", "fp",
    "hash", "header", "hint", "id", "ids", "index", "kid", "kind", "label", "len", "length", "limit", "max", "message",
    "method", "min", "mode", "name", "path", "pattern", "policy", "prefix", "ref", "regex", "reset", "sha", "sig",
    "signature", "size", "status", "store", "suffix", "symbol", "template", "timeout", "ttl", "type", "uri", "url", "version",
];

/// The kind of value that goes with `name`; none for a name that holds no secret.
fn kind_of(name: &[u8]) -> Option<Kind> {
    if let Some((_, before)) = DOCKER.iter().find(|(prefix, _)| holds(name, prefix)) {
        return Some(Kind::Docker { before: *before });
    }
    // `pass` is a password's name by itself or at the end: not in `passThrough`, `STENCIL_PASS_OP` or a compiler's `pass2`.
    let alone = name.iter().filter(|b| b.is_ascii_alphanumeric()).count() == 4;
    let (mut kind, mut before): (Option<Kind>, &[u8]) = (None, b"");
    for word in words(name) {
        let ends = |list: &[&str]| list.iter().any(|w| word.len() >= w.len() && starts(&word[word.len() - w.len()..], w));
        if ends(&["password", "passwd", "passphrase", "pwd"]) || word.eq_ignore_ascii_case(b"pass") && (!before.is_empty() || alone) {
            kind = Some(Kind::Password);
        } else if ends(&["secret", "apikey"]) || word.eq_ignore_ascii_case(b"key") && is_one_of(before, &KEYS) {
            kind = Some(Kind::Secret);
        } else if ends(&["token"]) && !is_one_of(before, &HARMLESS_TOKENS) {
            kind = Some(Kind::Token);
        } else if ends(&["authorization"]) {
            kind = Some(Kind::Authorization);
        } else if word.eq_ignore_ascii_case(b"auth") {
            kind = Some(Kind::Basic);
        } else if is_one_of(word, &["public", "pub"]) {
            return None;
        } else if is_one_of(word, &ABOUT) || before.eq_ignore_ascii_case(b"pass") {
            kind = None;
        }
        before = word;
    }
    kind
}

/// The name that ends at the end of `back`, before a sign, and what stands before it: `NAME=`, `"name":`, `cfg["name"] =`,
/// `**Name:**`, `name?:`.
fn name_before(back: &[u8]) -> (&[u8], &[u8]) {
    /// The end of a longer one says what it is.
    const NAME_MAX: usize = 64;
    let back = &back[..back.len() - run_back(back, is_blank)];
    let back = back.strip_suffix(b"?").unwrap_or(back);
    let back = &back[..back.len() - run_back(back, |b| is_quote(b) || matches!(b, b'\\' | b'*' | b']'))];
    let mut start = back.len() - run_back(&back[back.len().saturating_sub(NAME_MAX)..], |b| is_name(b) || b == b'.');
    // The letter of an escape, as in a JSON string's `\nPASSWORD=`, is no part of the name.
    if start < back.len() && starts_word(&back[..=start]) && back[..start].ends_with(b"\\") {
        start += 1;
    }
    back.split_at(start)
}

/// Where a value stands. Without quotes that says where it ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In code, YAML, a URL or a sentence: a word, up to a blank or a sign that can end it.
    Text,
    /// Behind the `NAME=` of a `.env` or a shell: a word with any sign in it.
    Variable,
    /// There, and more than one word can belong to it.
    Words,
}

/// As much of a value as is enough to judge it.
const VALUE_MAX: usize = 128;

/// A value's text, up to [`VALUE_MAX`] bytes of it.
struct Value<'a> {
    text: &'a [u8],
    place: Place,
    quoted: bool,
    /// Where the text begins behind the sign.
    start: usize,
    /// Whether its line ends behind it.
    last: bool,
}

/// The value behind a sign: what stands in quotes, or what goes on without them at its place.
fn value_after(behind: &[u8], place: Place) -> Value<'_> {
    let blanks = run(behind, |b| is_blank(b) || b == b'*');
    // A literal's `b`, `r#` or `&`, and a quote of a JSON string within one.
    let mark = run(&behind[blanks..], |b| matches!(b, b'b' | b'r' | b'f' | b'u' | b'@' | b'#' | b'&' | b'\\'));
    let quote = behind.get(blanks + mark).copied().filter(|b| is_quote(*b));
    let start = blanks + quote.map_or(0, |_| mark + 1);
    let rest = &behind[start..behind.len().min(start + VALUE_MAX)];
    let rest = &rest[..run(rest, |b| !matches!(b, b'\n' | b'\r') && (place == Place::Words || !is_blank(b)))];
    let text = if let Some(quote) = quote {
        let escaped = mark > 0 && behind[start - 2] == b'\\';
        let end = (0..rest.len()).find(|i| rest[*i] == quote && (escaped || *i == 0 || rest[i - 1] != b'\\')).unwrap_or(rest.len());
        let text = &rest[..end];
        &text[..text.len() - if escaped { run_back(text, |b| b == b'\\') } else { 0 }]
    } else {
        let ends = |i: &usize| match (place, rest[*i], rest.get(i + 1).copied()) {
            // Of a variable's value they can be a part: what a quote closes or a JSON string escapes is not.
            (Place::Variable, b'"' | b'\'' | b'`', next) => !next.is_some_and(|b| b.is_ascii_alphanumeric()),
            (Place::Variable, b'\\', next) => next.is_none_or(|b| is_quote(b) || matches!(b, b'n' | b'r' | b't')),
            (_, b'"' | b'\'' | b'`' | b'\\', _) => true,
            (Place::Text, b',' | b';' | b')' | b']' | b'<' | b'>' | b'|' | b'&', _) => true,
            _ => false,
        };
        let text = &rest[..(0..rest.len()).find(ends).unwrap_or(rest.len())];
        // A brace that was not opened in the value ends what the value stands in.
        let brace = text.iter().position(|b| matches!(b, b'{' | b'}')).filter(|i| place != Place::Variable && text[*i] == b'}');
        &text[..brace.unwrap_or(text.len())]
    };
    let last = matches!(behind[start + text.len()..], [] | [b'\n' | b'\r', ..] | [b'\\', b'n' | b'r', ..]);
    Value { text, place, quoted: quote.is_some(), start, last }
}

/// Whether a value that is not in quotes is an expression: a call, a macro, an index, a path, a member or a constant's name.
fn is_code(value: &Value<'_>) -> bool {
    let marks = run(value.text, |b| matches!(b, b'!' | b'&' | b'*'));
    let s = &value.text[marks..];
    let name = run(s, |b| is_name(b) && b != b'-');
    // `D3D11_STENCIL_OP`, `pkcs12_password`.
    let (upper, lower) = (s.iter().any(u8::is_ascii_uppercase), s.iter().any(u8::is_ascii_lowercase));
    if name == s.len() && s.contains(&b'_') && (!lower || !upper && kind_of(s).is_some()) {
        return true;
    }
    // `os.environ[`, `Secret::new(`. A password can have a bracket in it too: then nothing closes it before the line ends.
    let path = run(s, |b| is_name(b) || matches!(b, b'.' | b':' | b'!'));
    if matches!(s.get(path), Some(b'(' | b'[' | b'{')) && !value.last {
        return true;
    }
    if value.place == Place::Variable {
        return false;
    }
    match s.get(name..).unwrap_or_default() {
        // YAML's `!vault` and `*anchor`.
        [] => marks > 0 && s.iter().all(u8::is_ascii_alphabetic),
        // A tuple, a list, a map or an optional type.
        [b'(' | b'[' | b'{' | b'?', ..] if name == 0 => true,
        // What goes on in the next line, `x?`, `x?.y`, `x ?? y`, `a::b` and `a->b`.
        [.., b'(' | b'[' | b'{'] | [b'?'] | [b'?', b'.' | b'?', ..] | [b':', b':', ..] | [b'-', b'>', ..] => true,
        // A long token can have dots in it too.
        [b'.', next, ..] => name > 0 && (next.is_ascii_alphabetic() || *next == b'_') && !(s.len() >= 20 && random(s)),
        _ => false,
    }
}

/// Whether the sign is that of a `.env` or a shell: `NAME=` in capitals at the start of a word, its value directly behind it. A
/// program puts blanks around the sign, or ends the word with a sign of its own.
fn is_variable(back: &[u8], ahead: &[u8]) -> bool {
    let (before, name) = name_before(back);
    let begins = before.last().is_none_or(|b| b.is_ascii_whitespace() || is_quote(*b) || *b == b'+') || before.ends_with(b"\\n");
    let end = ahead[run(&ahead[..ahead.len().min(VALUE_MAX)], |b| !b.is_ascii_whitespace()) - 1];
    begins && back.ends_with(name) && !name.iter().any(u8::is_ascii_lowercase) && ahead[0] == b'=' && !matches!(end, b'=' | b',' | b';' | b')' | b']' | b'}')
}

/// The rule for a name, a sign and a value: `NAME=value`, `name: value`, `"name": "value"`, `name: Type = "value"`, and the pair
/// `"name": "NAME", "value": "…"` of a list of variables. `ahead` begins with the sign. Also how much of it was judged: a sign
/// in there is asked for no value of its own, so that a word is not judged again at each of its signs.
fn named(back: &[u8], ahead: &[u8]) -> (Option<Rule>, usize) {
    // Of `==`, `=>` and `:=` the first character counts; `::` is a path's.
    if matches!(back.last(), Some(b'=' | b':' | b'<' | b'>')) || ahead.starts_with(b"::") {
        return (None, 1);
    }
    let (mut before, mut name) = name_before(back);
    let pair = name.eq_ignore_ascii_case(b"value");
    if pair {
        let pair = &before[..before.len() - run_back(before, |b| b.is_ascii_whitespace() || is_quote(b) || matches!(b, b',' | b'\\'))];
        (before, name) = name_before(pair);
    }
    // `arn:aws:…:secret:NAME` is a path too.
    if before.last() == Some(&b':') && ahead[0] == b':' {
        return (None, 1);
    }
    // Python's statement, before a line `value = …`, and the result of a test: `PASS: parser-2`.
    if pair && name == b"pass" || name == b"PASS" && ahead[0] == b':' {
        return (None, 1);
    }
    // `API key: …`: the word before says which key it is.
    let which = name.eq_ignore_ascii_case(b"key") && is_one_of(name_before(before).1, &KEYS);
    // A comparison and a typed name are a program's, which writes a text in quotes.
    let (mut kind, mut program) = (if which { Some(Kind::Secret) } else { kind_of(name) }, ahead.starts_with(b"=="));
    if kind.is_none() && ahead[0] == b'=' {
        // What stood there can be the name's type.
        let of_type = run_back(before, |b| is_name(b) || is_blank(b) || matches!(b, b'&' | b'\'' | b'<' | b'>' | b'[' | b'.'));
        kind = before[..before.len() - of_type].strip_suffix(b":").and_then(|named| kind_of(name_before(named).1));
        program = true;
    }
    let Some(kind) = kind else { return (None, 1) };
    let mut sign = run(ahead, |b| matches!(b, b'=' | b':' | b'>')).min(3);
    // `echo 'NAME='"$VALUE"`: the quote ends what began before the name.
    if ahead[0] == b'=' && ahead.get(sign).is_some_and(|b| is_quote(*b)) && ahead.get(sign) == before.last() {
        sign += 1;
    }
    let rule = match kind {
        Kind::Docker { .. } => Rule::DockerCredential,
        Kind::Authorization => Rule::Authorization,
        _ => Rule::NamedSecret,
    };
    // `[credential AI_DOCKER_GIT_A: stored in …]` is a sentence, which ai-env itself writes.
    let sentence = rule == Rule::DockerCredential && ahead[0] == b':' && !value_after(&ahead[sign..], Place::Text).quoted;
    let kind = if sentence { Kind::Password } else { kind };
    let place = match kind {
        Kind::Docker { .. } | Kind::Authorization => Place::Words,
        // A token has none of the signs that this is about.
        Kind::Password if is_variable(back, ahead) => Place::Variable,
        _ => Place::Text,
    };
    let value = value_after(&ahead[sign..], place);
    let secret = (value.quoted || !program) && is_secret(kind, &value);
    // A text in quotes can hold names with values of their own, as the JSON in a `SecretString` does.
    let holds_more = place == Place::Words || value.quoted && value.text.iter().any(|b| matches!(b, b'=' | b':'));
    (secret.then_some(rule), if holds_more { 1 } else { sign + value.start + value.text.len() })
}

/// Whether `value` is a secret of its `kind`.
fn is_secret(kind: Kind, value: &Value<'_>) -> bool {
    let s = value.text;
    if !value.quoted && !matches!(kind, Kind::Docker { .. }) && is_code(value) {
        return false;
    }
    let words = || s.split(|b| is_blank(*b)).filter(|word| !word.is_empty());
    let foreign = |b: &u8| is_quote(*b) || matches!(b, b'[' | b']' | b'{' | b'}' | b'<' | b'>' | b'|' | b'\\' | b',');
    let token = |word: &[u8]| word.len() >= 12 && !word.iter().any(foreign) && random(word);
    match kind {
        Kind::Docker { before } => {
            // Without quotes a line of a program or of prose goes on behind the value.
            let secret = if value.quoted { words().skip(before).any(given) } else { before == 0 && words().next().is_some_and(given) };
            // What ai-env leaves in a value's place, which can be longer than what was read of it.
            let note = s.starts_with(b"[credential") || bracketed(s);
            !note && (secret || words().take(4).any(token))
        }
        Kind::Authorization => words().take(2).any(token),
        Kind::Password => password(s, value.place),
        Kind::Basic => basic(s),
        Kind::Secret | Kind::Token => {
            // A `%` begins an escape of a URL.
            let s = &s[..run(s, |b| b != b'%')];
            let address = s.starts_with(b"0x") && (kind == Kind::Token || s.len() == 42);
            !address && !is_uuid(s) && token(s)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_env_worker::keys::SigningKey;
    use ai_env_worker::session::{self, SessionClaims};

    /// Values with the forms of secrets, drawn when a test runs: no file holds one.
    mod made {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use std::hash::BuildHasher;

        const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
        const DIGITS: &str = "0123456789";
        const HEX: &str = "0123456789abcdef";
        /// The alphabets that services and generators draw from, in parts.
        pub const BASE16: &[&str] = &[HEX];
        pub const BASE32: &[&str] = &[UPPER, "234567"];
        pub const BASE36: &[&str] = &[LOWER, DIGITS];
        pub const LETTERS: &[&str] = &[UPPER, LOWER];
        pub const BASE62: &[&str] = &[UPPER, LOWER, DIGITS];
        pub const BASE64: &[&str] = &[UPPER, LOWER, DIGITS, "+/"];
        pub const BASE64URL: &[&str] = &[UPPER, LOWER, DIGITS, "-_"];
        /// An age key's.
        pub const BECH32: &[&str] = &["023456789", "ACDEFGHJKLMNPQRSTUVWXYZ"];

        /// `n` random bytes, from the random keys of the standard library's hasher.
        pub fn bytes(n: usize) -> Vec<u8> {
            let state = std::collections::hash_map::RandomState::new();
            (0..n.div_ceil(8)).flat_map(|i| state.hash_one(i).to_ne_bytes()).take(n).collect()
        }

        /// `n` characters, one drawn from each of `sets` in turn: with a set for each kind a value never misses one.
        fn of(sets: &[&str], n: usize) -> String {
            bytes(n).iter().zip(sets.iter().cycle()).map(|(b, set)| char::from(set.as_bytes()[usize::from(*b) % set.len()])).collect()
        }

        /// A token's text.
        pub fn token(n: usize) -> String {
            of(&[UPPER, LOWER, DIGITS, &BASE62.concat()], n)
        }

        /// The same with nothing seen to, as a service draws it from its `alphabet`.
        pub fn unseen(alphabet: &[&str], n: usize) -> String {
            of(&[&alphabet.concat()], n)
        }

        pub fn hex(n: usize) -> String {
            of(&[DIGITS, "abcdef", HEX], n)
        }

        pub fn uuid() -> String {
            [8, 4, 4, 4, 12].map(hex).join("-")
        }

        pub fn password() -> String {
            of(&[LOWER, UPPER, DIGITS, LOWER, "!@#%+"], 10)
        }

        /// A password of 12 characters with `sign` in it, not as its first.
        pub fn password_with(sign: char) -> String {
            let mut password = token(11);
            password.insert(1 + usize::from(bytes(1)[0]) % 11, sign);
            password
        }

        /// The text of an age key.
        pub fn bech32(n: usize) -> String {
            of(BECH32, n)
        }

        pub fn base64(text: impl AsRef<[u8]>) -> String {
            STANDARD.encode(text)
        }

        /// A PEM block of 200 bytes.
        pub fn pem(label: &str) -> String {
            let text = base64(bytes(200));
            let lines: Vec<&str> = (0..text.len()).step_by(64).map(|i| &text[i..text.len().min(i + 64)]).collect();
            format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
        }

        /// A URL with a user and a password.
        pub fn url(scheme: &str, user: &str, password: &str) -> String {
            format!("{scheme}://{user}:{password}@db.test:5432/app")
        }

        /// A signed token of three segments.
        pub fn jwt(header: &str) -> String {
            let part = |bytes: &[u8]| super::URL_SAFE_NO_PAD.encode(bytes);
            format!("{}.{}.{}", part(header.as_bytes()), part(br#"{"sub":"someone"}"#), part(&bytes(64)))
        }

        /// An AWS key's id and its secret.
        pub fn aws() -> [String; 2] {
            [format!("AKIA{}", of(&[UPPER, "234567"], 16)), token(40)]
        }
    }

    /// The ways to give a name a value. The first three are a `.env`'s, YAML's and JSON's.
    fn forms(name: &str, value: &str) -> Vec<String> {
        vec![
            format!("{name}={value}"),
            format!("{name}: {value}"),
            format!("  \"{name}\" : \"{value}\","),
            format!("export {name}='{value}'"),
            format!("+{name} = \"{value}\""),
            format!("let {name} = \"{value}\";"),
            format!("const {name}: &[u8] = b\"{value}\";"),
            format!("const {name}: string = '{value}'"),
            format!("{name} := `{value}`"),
            format!("'{name}' => '{value}',"),
            format!("settings[\"{name}\"] = r#\"{value}\"#"),
            format!("connect(user=\"app\", {name}=\"{value}\")"),
            format!("Server=db;User Id=app;{name}={value};"),
            format!("https://app.test/?user=app&{name}={value}&page=2"),
            format!("- **{name}:** {value}"),
            format!("{name}?: {value}"),
            format!("{{\\\"{name}\\\":\\\"{value}\\\"}}"),
            format!("{{\"text\":\"so:\\n{name}: {value}\\n\"}}"),
            format!("- name: {name}\n  value: {value}"),
            format!("{{\"name\": \"{name}\",\n \"value\": \"{value}\"}}"),
            format!("docker run --rm -e {name}={value} app"),
            format!("--from-literal={name}={value}"),
            format!("{{{name}:{value}}}"),
        ]
    }

    /// A text for each form of each kind.
    fn secrets() -> Vec<(Rule, String)> {
        let mut all = Vec::new();
        let mut add = |rule: Rule, texts: Vec<String>| all.extend(texts.into_iter().map(|text| (rule, text)));
        let (token, hex, pw) = (made::token(40), made::hex(40), made::password());

        for label in ["PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"] {
            add(Rule::PrivateKey, vec![made::pem(label)]);
        }
        let pem = SigningKey::generate().and_then(|key| key.to_pkcs8_pem()).expect("a key").to_string();
        let in_lines = |text: &str, n: usize, end: &str| text.as_bytes().chunks(n).map(String::from_utf8_lossy).collect::<Vec<_>>().join(end);
        let armor = |head: &str| pem.replacen('\n', &format!("\n{head}\n"), 1);
        add(
            Rule::PrivateKey,
            vec![
                pem.clone(),
                pem.replace('\n', "\\n"),
                pem.replace('\n', "\r\n"),
                pem.lines().map(|l| format!("+    \"{l}\\n\" +\n")).collect(),
                armor("Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n"),
                made::pem("SSH2 ENCRYPTED PRIVATE KEY").replace("-----BEGIN", "---- BEGIN").replace("-----\n", " ----\n"),
                // As PGP has it, longer than a mail's.
                armor(&"Comment: made by a program that has much to say of itself, and says it in each line\n".repeat(4)),
                format!("client-key-data: {}", made::base64(&pem)),
                in_lines(&made::base64(&pem), 76, "\n"),
                in_lines(&made::base64(&pem), 60, "\r\n    "),
                format!("AGE-SECRET-KEY-1{}", made::bech32(58)),
                format!("AGE-PLUGIN-YUBIKEY-1{}", made::bech32(50)),
            ],
        );

        let claims = SessionClaims {
            kid: "mac".into(),
            aud: session::SESSION_AUD.into(),
            caller_id: "mac".into(),
            session_id: made::uuid(),
            chat_id: None,
            grant_id: "g".into(),
            vm_id: "vm".into(),
            iat: 1_800_000_000,
            exp: 1_800_000_600,
        };
        let session = session::mint(&SigningKey::generate().expect("a key"), &claims, 1_800_000_000).expect("a session token");
        let jwt = made::jwt(r#"{"alg":"ML-DSA-65","typ":"ai-env-agent+jwt","kid":"k"}"#);
        add(
            Rule::Jwt,
            vec![
                session,
                jwt.clone(),
                made::jwt(r#"{"typ":"JWT","alg":"none"}"#),
                format!("AI_ENV_JWT_LOGS={jwt}"),
                format!("https://app.test/?next=%2F&jwt%3D{jwt}"),
                format!("{{\"text\":\"it is\\n{jwt}\"}}"),
                // A JWE without an encrypted key: `header..iv.text.tag`.
                format!("{}..{}.{}.{}", made::jwt(r#"{"alg":"dir","enc":"A256GCM"}"#).split('.').next().expect("a header"), made::token(16), made::token(30), made::token(22)),
            ],
        );

        add(
            Rule::Authorization,
            vec![
                format!("Authorization: Bearer {token}"),
                format!("curl -H 'authorization: bearer {hex}' https://app.test/"),
                format!("Authorization: token {hex}"),
                format!("\"Authorization\": \"ApiKey {token}\","),
                format!("authorization={token}"),
                format!("Proxy-Authorization: Basic {}", made::base64(format!("me:{pw}"))),
                format!("it wants `Bearer {token}` there"),
            ],
        );

        add(
            Rule::UrlPassword,
            vec![
                made::url("postgres", "app", &pw.replace(['#', '@'], "%40")),
                made::url("jdbc:postgresql", "app", &made::token(6)),
                made::url("redis", "", &token),
                made::url("https", "x-access-token", "correcthorse"),
                format!("url = \"{}\"", made::url("amqp", "app", &token)),
                format!("{{\"dsn\":\"{}\"}}", made::url("postgres", "app", &token).replace('/', "\\/")),
            ],
        );

        let [id, key] = made::aws();
        add(Rule::AwsKey, vec![format!("{id} {key}"), format!("{key}\n{id}"), format!("id,key\n{id},{key}\n"), format!("[\"{id}\",\n  \"{key}\"]")]);

        for (start, least) in SERVICES.map(|(start, least)| (String::from_utf8_lossy(start), least)) {
            add(Rule::ServiceToken, vec![format!("{start}{}", made::token(least)), format!("a(\"{start}{}\")", made::token(least + 40))]);
        }

        let auth = made::base64(format!("app:{pw}"));
        for (name, value) in [("password", &pw), ("DB_PASSWORD", &pw), ("accessToken", &token), ("API_KEY", &hex), ("auth", &auth)] {
            add(Rule::NamedSecret, forms(name, value));
        }
        for name in ["PGPASSWORD", "dbPassword", "db.password", "MYSQL_PWD", "passphrase", "smtp_pass", "PASSWORD_PROD", "password2", "pass"] {
            add(Rule::NamedSecret, forms(name, &pw).into_iter().take(3).collect());
        }
        const SECRETS: [&str; 9] = ["secret", "CLIENT_SECRET", "clientSecret", "apiKey", "x-api-key", "AWS_SECRET_ACCESS_KEY", "private_key", "SECRET_KEY_BASE", "AccountKey"];
        const OF_WORDS: [&str; 4] = ["API key", "Secret access key", "private key", "Access Token"];
        for name in SECRETS.into_iter().chain(["token", "GITHUB_TOKEN", "x-amz-security-token", "TOKEN_MAIN"]).chain(OF_WORDS) {
            add(Rule::NamedSecret, forms(name, &token).into_iter().take(3).collect());
        }
        // A value that holds names with values of their own.
        let json = format!("{{\"username\":\"app\",\"password\":\"{pw}\"}}");
        let escaped = json.replace('"', "\\\"");
        add(
            Rule::NamedSecret,
            vec![
                format!("    \"SecretString\": \"{escaped}\",\n    \"VersionStages\": []"),
                format!("secret_string = \"{escaped}\""),
                format!("DB_SECRET='{json}'"),
                format!("TOKEN_RESPONSE='{{\"expires_in\":3600,\"client_secret\":\"{token}\"}}'"),
                format!("password: \"see user=app;password={pw}\""),
            ],
        );
        add(
            Rule::NamedSecret,
            vec![
                format!("PASS={pw}"),
                format!("- **API Key:** {token}"),
                // An example's word is one from its start.
                format!("DB_PASSWORD=Exchange{pw}"),
                format!("DB_PASSWORD=<{pw}"),
                // Without a digit.
                format!("DB_PASSWORD={}({}", made::unseen(made::LETTERS, 6), made::unseen(made::LETTERS, 6)),
            ],
        );
        // With dots in it, and longer than a rule reads.
        add(Rule::NamedSecret, forms("BOT_TOKEN", &format!("{}.{}.{}", made::token(24), made::token(6), made::token(27))));
        add(Rule::NamedSecret, vec![format!("token={}", made::token(5000)), format!("\"auth\": \"{}\"", made::base64(format!("app:{}", made::token(300))))]);

        add(
            Rule::DockerCredential,
            vec![
                format!("AI_DOCKER_REGISTRY_GHCR=\"ghcr.io someone {pw}\""),
                format!("AI_DOCKER_REGISTRY_GHCR='registry.example.com me {pw}'"),
                format!("AI_DOCKER_REGISTRY_GHCR=ghcr.io me {token}"),
                format!("AI_DOCKER_GIT_MAIN=\"someone/repo {pw}\""),
                format!("export AI_DOCKER_GIT_MAIN = 'https://git.test/a/b {token}'"),
                format!("AI_DOCKER_SECRET_NPM=\"{pw}\""),
                format!("AI_DOCKER_SECRET_NPM={pw}"),
                format!("AI_DOCKER_SECRET_NPM={}", "correcthorsebattery"),
                format!("AI_DOCKER_SECRET_NPM=\"[{pw}\""),
                format!("AI_DOCKER_SECRET_NPM='<{pw}'"),
                format!("AI_DOCKER_GIT_MAIN=$REPO AI_DOCKER_SECRET_NPM={pw}"),
                format!("{{\"AI_DOCKER_SECRET_NPM\":\"{pw}\"}}"),
                format!("AI_DOCKER_SECRET_NPM: {pw}"),
            ],
        );
        all
    }

    /// What stands where a secret would in a program: types and expressions.
    const CODE: [&str; 20] = [
        "String,",
        "Option<SecretKey<32>>,",
        "impl Into<String>, user2: &str",
        "os.environ[\"DB_NAME_2\"]",
        "process.env.VALUE_2;",
        "std::env::var(\"VALUE_2\")?;",
        "Value::new(&input.value2)?;",
        "parts.next().ok_or(Fault::Malformed2)?;",
        "Some(session_value2.clone());",
        "config.value_2",
        "x.fooBar2Baz",
        "schema.string().min(8).max(64),",
        "D3D11_STENCIL_OP,",
        "0x8007",
        "86u32;",
        "!vault |",
        "toOther:error:)",
        "?Component2 = null,",
        "input2?",
        "derive_key2(\n    salt)",
    ];

    /// What stands for a secret or in its place, in quotes or without.
    const STAND_INS: [&str; 22] = [
        "",
        "none",
        "$OTHER_2",
        "${OTHER_2:?not set}",
        "$(vault read -field=value2 app/x)",
        "{{ lookup('env', 'OTHER_2') }}",
        "{value2}",
        "%s-1",
        "<your value 2>",
        "[REDACTED:32]",
        "********************",
        "****1234",
        "sk-...4f2A",
        "your-own-1",
        "changeme123",
        "change-this-1",
        "example-value-1",
        "test1234",
        "correct-1",
        "!Ref DbParameter",
        "/run/secrets/db1",
        "at least 12 characters, 1 digit",
    ];

    /// What code, documents and logs hold all day.
    fn harmless() -> Vec<String> {
        let (hash, commit, uuid) = (made::hex(64), made::hex(40), made::uuid());
        let (scheme, scope) = ("AWS4-HMAC-SHA256", "ai-env/20270101/eu-central-1/s3/aws4_request");
        let marker = |label: &str| made::pem(label).lines().next().expect("a marker").to_string();
        // A marker without a key's text, as code has it.
        let mut all = vec![
            format!("if text.contains(\"{}\") {{ return Err(Refused) }}", marker("PRIVATE KEY")),
            format!("{0}\n{1}\n{0}", marker("RSA PRIVATE KEY"), "(the text of the key, 27 lines)"),
            format!("{}\n...\n", marker("OPENSSH PRIVATE KEY")),
            "-- {5}BEGIN [A-Z ]*PRIVATE KEY-{5}".to_string(),
            // An AWS key's id without its secret.
            format!("{} in commit {commit}", made::aws()[0]),
        ];
        for name in ["password", "API_KEY", "accessToken", "pass", "secret key"] {
            all.extend(CODE.iter().flat_map(|value| forms(name, value).into_iter().take(2)));
            all.extend(STAND_INS.iter().flat_map(|value| forms(name, value).into_iter().take(6)));
        }
        // A name that tells something of a secret, or that names another thing.
        for name in ["nextToken", "csrf_token", "token_url", "password_file", "secret_name", "token_sha256", "password_hash", "publicKeyToken", "max_tokens", "tokenizer", "passThrough", "commit"] {
            all.extend(forms(name, &commit));
        }
        // The line of a `.env`, as programs, JSON and URLs have it.
        let line = |value: &str| format!("DB_PASSWORD={value}");
        all.extend([
            line("os.environ[\"DB_PASSWORD_2\"]"),
            line("config(\"DB_PASSWORD_2\", default=\"\")"),
            format!("const {}", line("process.env.VALUE_2;")),
            format!("ok = check({}", line("password2.value)")),
            format!("{{\"text\":\"{}\"}}", line("\\nDB_NAME=app2\\nand more")),
            format!("[\"{}\"]", line("somewhere")),
            format!("sh -c \"echo '{}'\"", line("<vault-ref>")),
            format!("https://app.test/?{}", line("&page=2")),
        ]);
        // What a document has behind a known start.
        all.extend(SERVICES.map(|(start, least)| format!("{}{}", String::from_utf8_lossy(start), "your-own-token-1-".repeat(least / 16 + 1))));
        let lines = [
            // Code.
            "fn login(user: &str, password: &str, token: Option<&Token>) -> Result<Session, Error> {",
            "if password == other2 || token != expected_token1 { return Err(Error::BadPassword2) }",
            "token => TokenKind::Ident3,",
            "opt.pkcs12_password = pkcs12_password",
            "self.session_token = Some(session_token.clone());",
            "Secret::new(value)  Token::<T5>::default()",
            "#[serde(rename = \"accessToken\")]",
            "secretKeyRef: { name: app-secrets, key: password }",
            "const EC2_TOKEN_HEADER: &str = \"x-aws-ec2-metadata-token\";",
            "$password =~ s/^prefix2-//;",
            "let typed = prompt_password(\"Your password: \").unwrap();",
            // `pass` as other words have it.
            "PASS: parser-2/reads_v2",
            "except ValueError:\n    pass\nvalue = b\"bytes-2-x\"",
            "first pass: 12.34s, second pass: 1500ms, pass2: lower-2-x",
            // Headers.
            "Authorization: Bearer <your token>",
            "Authorization: Bearer $TOKEN",
            "curl -H \"Authorization: Bearer ${TOKEN}\" -H \"x-api-key: {{ api_key }}\"",
            "pub authorization: Option<Vec<String>>,",
            "Bearer realm=\"app\", a bearer of authentication-information-v2",
            "Basic authentication, basic language/script/region",
            // The credentials for Docker work.
            "[credential AI_DOCKER_GIT_MAIN: stored in this project's .env]",
            "[credential AI_DOCKER_SECRET_B: taken out of this message, its value cannot be stored]",
            "AI_DOCKER_SECRET_A=\"[credential AI_DOCKER_SECRET_A: stored in this project's .env]\"",
            "AI_DOCKER_SECRET_A='[credential AI_DOCKER_SECRET_A: stored in this project's .env]'",
            "AI_DOCKER_REGISTRY_<NAME>=\"<host> <user> <token>\"",
            "AI_DOCKER_REGISTRY_NAME=\"host user token\" AI_DOCKER_GIT_NAME=\"repo token\" AI_DOCKER_SECRET_NAME=\"value\"",
            "AI_DOCKER_REGISTRY_GHCR=\"ghcr.io someone $GHCR_TOKEN\"",
            "AI_DOCKER_REGISTRY_A=$LINE && python3 run.py",
            "echo 'AI_DOCKER_SECRET_A='\"$GHCR_2\" >> .env",
            // URLs.
            "https://app.test:8443/a@b ssh://git@github.com/a/b.git git@github.com:a/b.git",
            // Words that begin as tokens do.
            "class=\"sk-spinner sk-double-bounce-animation-container-x2\" npm_config_cache_directory_for_builds_v2",
            "eyJ is how a JWT begins: eyJhbGciOi...",
            "v1.eyJ v1.2.3 v1.35.0-beta1",
        ];
        all.extend(lines.map(String::from));
        all.extend([
            // Hashes, ids and addresses.
            commit.clone(),
            format!("Public key: {}\nCache key: {commit}", made::token(40)),
            format!("sha256:{hash}  image.tar\ncommit {commit}\nindex {}..{} 100644", &hash[..7], &hash[7..14]),
            format!("client_token = \"{uuid}\"\ntoken: {uuid}\nToken: 0x{commit}"),
            format!("[[package]]\nname = \"secrecy\"\nversion = \"0.10.3\"\nchecksum = \"{hash}\"\n"),
            format!("\"node_modules/js-tokens\": {{\"version\": \"4.0.0\", \"integrity\": \"sha512-{}\"}},", made::base64(made::bytes(64))),
            format!("SecretId=arn:aws:secretsmanager:eu-central-1:{}:secret:app-a1b2c3", "0".repeat(12)),
            format!("Authorization: {scheme} Credential={scope}, SignedHeaders=host, Signature={hash}"),
            format!("https://files.test/a?X-Amz-Credential={}&X-Amz-Signature={hash}", scope.replace('/', "%2F")),
            made::url("https", "user", "password"),
            made::url("postgres", "postgres", "postgres"),
            made::url("postgres", "app2", "app2"),
            made::url("postgres", "app", "$PASSWORD"),
            made::url("postgres", "{user}", "{password2}"),
            made::url("postgres", "app", "$PASSWORD").replace('/', "\\/"),
            // A port, and behind it an address of somebody.
            made::url("https", "app.test", "8080,me"),
            // What is public.
            made::pem("PUBLIC KEY"),
            made::pem("CERTIFICATE"),
            made::pem("CERTIFICATE REQUEST"),
            format!("ssh-ed25519 {} me@mac\nage1{}", made::base64(made::bytes(51)), made::bech32(58).to_lowercase()),
            // An unsigned JWT, and one that is none.
            made::jwt(r#"{"alg":"HS256"}"#).rsplit_once('.').expect("segments").0.to_string(),
            made::jwt(r#"{"kid":"no algorithm"}"#),
        ]);
        all
    }

    /// A failure names the text's place in its list, for the texts are drawn.
    #[test]
    fn each_form_of_a_secret_is_found() {
        let around = harmless().join("\n");
        for (i, (rule, text)) in secrets().into_iter().enumerate() {
            assert_eq!(find(&text), Some(rule), "{i}: {text}");
            assert_eq!(find(&format!("{around}\n{text}\n{around}")), Some(rule), "{i}, among other text: {text}");
        }
    }

    #[test]
    fn code_and_documents_pass() {
        for (i, text) in harmless().iter().enumerate() {
            assert_eq!(find(text), None, "{i}: {text}");
        }
        assert_eq!(find(&harmless().join("\n")), None);
    }

    /// How many of 1000 texts pass.
    fn missed(text: impl Fn() -> String) -> usize {
        (0..1000).filter(|_| find(&text()).is_none()).count()
    }

    /// Tokens as services draw them, with nothing seen to. Of the short ones a few in a thousand have too long a word in them, of
    /// those in one case of letters more.
    #[test]
    fn a_drawn_token_is_seldom_missed() {
        use made::{BASE16, BASE32, BASE36, BASE62, BASE64URL};
        for (alphabet, n, most) in [(BASE62, 36, 30), (BASE62, 20, 30), (BASE16, 64, 30), (BASE16, 32, 30), (BASE64URL, 43, 30), (BASE36, 40, 30), (BASE36, 25, 90), (BASE32, 32, 130)] {
            let missed = missed(|| format!("token={}", made::unseen(alphabet, n)));
            assert!(missed <= most, "{missed} of 1000 with {n} characters of {alphabet:?}");
        }
        // One in 64 begins with a slash, as a path does.
        for start in ["", "/"] {
            let missed = missed(|| format!("AWS_SECRET_ACCESS_KEY={start}{}", made::unseen(made::BASE64, 40 - start.len())));
            assert!(missed <= 15, "{missed} of 1000 AWS keys that start with {start:?}");
        }
    }

    /// The start says what it is, so hardly any other can pass.
    #[test]
    fn a_token_with_a_known_start_is_not_missed() {
        for (start, least) in SERVICES {
            let alphabet = if WORDY.contains(&start) { made::LETTERS } else { made::BASE64URL };
            let start = String::from_utf8_lossy(start);
            let missed = missed(|| format!("{start}{}", made::unseen(alphabet, least)));
            assert!(missed <= 5, "{missed} of 1000 that start with {start}");
        }
        for (start, n) in [("AGE-SECRET-KEY-", 58), ("AGE-PLUGIN-SE-", 50)] {
            let missed = missed(|| format!("{start}1{}", made::unseen(made::BECH32, n)));
            assert!(missed <= 5, "{missed} of 1000 that start with {start}");
        }
    }

    /// In a `.env` a password has any sign, those of a program too.
    #[test]
    fn a_password_of_an_env_file_can_have_any_sign() {
        for sign in (b'!'..=b'~').map(char::from).filter(|c| c.is_ascii_punctuation()) {
            for before in ["", "A=1\nexport ", "- \""] {
                let missed = missed(|| format!("{before}DB_PASSWORD={}\n", made::password_with(sign)));
                assert!(missed <= 60, "{missed} of 1000 with {sign} in it, behind {before}");
            }
        }
    }

    /// A number is no password, and a password may look like one at its start.
    #[test]
    fn a_password_can_begin_as_a_number_does() {
        for _ in 0..200 {
            for start in ["0xz", "0xA1z"] {
                let password = format!("{start}{}", made::password());
                assert!(find(&format!("DB_PASSWORD={password}\n")).is_some(), "{password}");
            }
        }
        for number in ["0x1F", "0xA1B2C3D4", "0xA1B2_C3D4", "0xa1b2c3d4, \"x\"", "0xA1B2C3D4;"] {
            assert!(find(&format!("PASSWORD_MASK={number}\n")).is_none(), "{number}");
        }
    }

    /// The answer has room for a kind and for nothing of the text, and each kind has its word and its name.
    #[test]
    fn an_answer_tells_the_kind_alone() {
        assert_eq!(std::mem::size_of::<Option<Rule>>(), 1);
        let kinds: std::collections::HashSet<Rule> = secrets().into_iter().map(|(rule, _)| rule).collect();
        assert_eq!(kinds.len(), 8);
        let words: std::collections::HashSet<&str> = kinds.iter().flat_map(|rule| [rule.word(), rule.text()]).collect();
        assert_eq!(words.len(), 16);
        // Nor does the scan's debug text hold any, and what the filter says of itself passes it.
        let mut scan = Scan::new();
        scan.piece(b"some text");
        assert_eq!(format!("{scan:?}"), "Scan { found: None, .. }");
        assert!(kinds.iter().all(|rule| find(&format!("{}: {}", rule.word(), rule.text())).is_none()));
    }

    fn in_pieces<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> Option<Rule> {
        let mut scan = Scan::new();
        for piece in pieces {
            scan.piece(piece);
        }
        scan.finish()
    }

    /// Wherever a file is cut the answer is the same.
    #[test]
    fn the_pieces_change_nothing() {
        for (i, (rule, text)) in secrets().into_iter().enumerate() {
            let bytes = text.as_bytes();
            assert_eq!(in_pieces(bytes.chunks(1)), Some(rule), "{i}, byte by byte: {text}");
            for cut in (0..bytes.len()).step_by(bytes.len() / 60 + 1) {
                assert_eq!(in_pieces([&bytes[..cut], &bytes[cut..]]), Some(rule), "{i}, cut at {cut}: {text}");
            }
        }
        let harmless = harmless().join("\n");
        for size in [1, 7, 1000] {
            assert_eq!(in_pieces(harmless.as_bytes().chunks(size)), None, "{size}");
        }
    }

    /// Nor where the secret stands: the text goes through the scan's memory many times.
    #[test]
    fn a_secret_is_found_anywhere_in_a_large_file() {
        let line = "let next = names.iter().map(|name| name.len()).sum::<usize>(); // and so on\n";
        let filler = line.repeat(3 * SCAN_MEMORY / line.len());
        let one_of_each: BTreeMap<&str, (Rule, String)> = secrets().into_iter().map(|(rule, text)| (rule.word(), (rule, text))).collect();
        assert_eq!(one_of_each.len(), 8);
        for (rule, text) in one_of_each.values() {
            for edge in [STEP, 2 * STEP, 2 * STEP - AHEAD, 3 * STEP - AHEAD, 4 * STEP] {
                for start in [edge - text.len() - 1, edge - text.len() / 2, edge - 1, edge + 1] {
                    let file = format!("{}\n{text}\n{}", &filler[..start], &filler[start..]);
                    assert_eq!(in_pieces(file.as_bytes().chunks(64 * 1024)), Some(*rule), "{start}: {text}");
                }
            }
        }
        assert_eq!(in_pieces([filler.as_bytes()]), None);
    }

    /// The texts that cost the most, a piece of each in turn. The workspace's test profile optimises this crate for it. A rule
    /// that read all it may from each place would need hours.
    #[test]
    fn the_worst_file_takes_little_time_and_no_more_memory() {
        const MB: usize = 100;
        const PIECE: usize = 64 * 1024;
        let texts = [
            "a=".to_string(),
            "a,value:".into(),
            "pwd=\"a ".into(),
            format!("{0}=\"{0}:'{0}:`a:a:a:", "pwd"),
            "PWD=$a+".into(),
            "a.pass=b1".into(),
            "pwd=a.member".into(),
            format!("token={}example.", made::token(8)),
            format!("{}token=", "a_".repeat(32)),
            "AI_DOCKER_GIT_=".into(),
            "authorization=".into(),
            "bearer a.".into(),
            "basic YTph ".into(),
            "eyJ.".into(),
            "v1.eyJ.".into(),
            "LS0tLS1CRUdJ/".into(),
            "LS0tLS1CRUdJ\n".into(),
            format!("a://{}", ":@".repeat(500)),
            format!("{}\n", made::aws()[0]),
            made::pem("PRIVATE KEY").lines().next().expect("a marker").to_string(),
            format!("sk-{}.", "a".repeat(40)),
        ];
        let pieces: Vec<Vec<u8>> = texts.iter().map(|text| text.bytes().cycle().take(PIECE - 1).chain(*b"\n").collect()).collect();
        let mut scan = Scan::new();
        let (memory, start) = (scan.text.capacity(), std::time::Instant::now());
        for i in 0..MB * 1_000_000 / PIECE {
            assert_eq!(scan.piece(&pieces[i % pieces.len()]), None, "{}", texts[i % texts.len()]);
        }
        assert_eq!((scan.text.capacity(), scan.finish()), (memory, None));
        assert_eq!(memory, SCAN_MEMORY);
        // A few seconds on a machine at rest; 43 s were seen on a very busy one.
        assert!(start.elapsed().as_secs() < 120, "{MB} MB in {:?}", start.elapsed());
    }

    /// `ls --color`, `grep --color` and logs put colours around a name and its value.
    #[test]
    fn colour_codes_hide_nothing() {
        let pw = made::password();
        let text = format!("\u{1b}[1;32mPASSWORD\u{1b}[0m=\u{1b}[01;31m\u{1b}[K{pw}\u{1b}[m\u{1b}[K");
        assert_eq!((find(&text), in_pieces(text.as_bytes().chunks(1))), (Some(Rule::NamedSecret), Some(Rule::NamedSecret)));
        // What is no colour code stays: a title's code, and an escape at the end.
        assert_eq!(find(&format!("\u{1b}]0;title PASSWORD={pw}\u{1b}")), Some(Rule::NamedSecret));
        assert_eq!(find("\u{1b}[31mpassword\u{1b}[0m: \u{1b}[32m****\u{1b}[0m"), None);
    }

    /// The names of the Docker credentials are those that `ai-env-relay-client` takes.
    #[test]
    fn the_docker_names_are_the_relay_clients() {
        let theirs = include_str!("../../ai-env-relay-client/src/credentials.rs");
        let ours: Vec<String> = DOCKER.iter().map(|(prefix, _)| format!("\"{prefix}\"")).collect();
        assert!(theirs.contains(&format!("pub const PREFIXES: [&str; 3] = [{}];", ours.join(", "))));
    }
}
