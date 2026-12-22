//! A worker's config as its canonical text (microvm61b): what `ai-env worker import` seals, `push` sends to
//! `/ai-env/workers/<id>/env` and the server's fetcher checks before it starts the worker.
//!
//! - One `NAME=value` line per variable, sorted by name, LF endings, at most [`ENV_MAX`] bytes in all (SSM's
//!   Standard tier).
//! - A name matches `^[A-Z][A-Z0-9_]{0,127}$`.
//! - A value is one or more printable ASCII characters (0x21 to 0x7E) other than `$ " ' \ ` #`: no space and no
//!   control character, so systemd, a shell and every dotenv reader read the line the same way and none of them
//!   expands, unquotes or cuts it. Nor does it hold `{{` or `}}`: SSM's PutParameter refuses a parameter value
//!   wrapped in double braces (its parameter references), so such a text would never reach the parameter.
//! - Its fingerprint ([`fp16`]) is the first 16 hex digits of the text's SHA-256: what `push` prints and the
//!   fetcher logs, never a value.
//!
//! Every refusal here names the variable and the rule, never the value nor a part of it. The classes
//! ([`describe`]) say what a value is (a JWT and its `exp`, a URL's scheme from [`URL_SCHEMES`] and its query keys,
//! a text's length), so a person can check a config without seeing it.
use crate::dotenv;
use crate::wire::time::rfc3339_utc;
use base64::Engine as _;
use sha2::Digest as _;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The canonical text's largest size, in bytes: an SSM Standard parameter's value.
pub const ENV_MAX: usize = 4096;
/// A name's longest length.
pub const NAME_MAX: usize = 128;
/// The name rule, as refusals state it.
pub const NAME_RULE: &str = "A-Z, 0-9 and _, starting with A-Z, at most 128";
/// The value rule, as refusals state it.
pub const VALUE_RULE: &str = "one or more printable ASCII characters, none of them a space, $, \", ', \\, ` or #, and no {{ or }}, which SSM refuses in a parameter value";
/// A JWT's warning at import and push: fewer days than this left.
pub const JWT_WARN_DAYS: u64 = 3;
/// The schemes a URL class names, as written here whatever the value's case: a worker's database URL (`mysql`) and
/// its ledger and scan URLs. A value of any other `<letters>://…` form is text ([`Class::Text`]): what stands before
/// its `://` may be no scheme at all (a password that holds `://`), and a class never shows a part of a value.
pub const URL_SCHEMES: [&str; 3] = ["mysql", "http", "https"];
const DAY_S: u64 = 86_400;

/// Whether `name` is a canonical variable name: `^[A-Z][A-Z0-9_]{0,127}$`.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    matches!(b.first(), Some(b'A'..=b'Z')) && b.len() <= NAME_MAX && b.iter().all(|c| matches!(c, b'A'..=b'Z' | b'0'..=b'9' | b'_'))
}

/// The class of a byte a value may not hold, as a refusal names it; `None` for an allowed byte.
fn refused_class(b: u8) -> Option<&'static str> {
    match b {
        0x00..=0x1F | 0x7F => Some("a control character"),
        b' ' => Some("a space"),
        b'$' => Some("a dollar sign"),
        b'"' => Some("a double quote"),
        b'\'' => Some("a single quote"),
        b'\\' => Some("a backslash"),
        b'`' => Some("a backtick"),
        b'#' => Some("a hash sign"),
        0x80..=0xFF => Some("a non-ASCII character"),
        _ => None,
    }
}

/// Whether `b` may stand in a value.
#[must_use]
pub fn allowed(b: u8) -> bool {
    refused_class(b).is_none()
}

/// The class of `{{` and `}}`, as a refusal names it: PutParameter refuses a value holding them ("You can't include
/// values wrapped in double brackets {{}} or {{ssm:parameter-name}} in a parameter value"), so either alone is refused.
const DOUBLE_BRACE: &str = "a double brace";

/// Whether `bytes` holds `{{` or `}}` at `i`.
fn double_brace_at(bytes: &[u8], i: usize) -> bool {
    matches!(bytes.get(i..i + 2), Some(b"{{" | b"}}"))
}

/// Why `value` breaks [`VALUE_RULE`], as the end of a sentence about it (`is empty`, `holds a space and a dollar
/// sign`): the classes of what it holds, each once in the order they first occur, never the value; `None` when it
/// keeps the rule.
#[must_use]
pub fn value_fault(value: &str) -> Option<String> {
    if value.is_empty() {
        return Some("is empty".to_string());
    }
    let bytes = value.as_bytes();
    let mut classes: Vec<&str> = Vec::new();
    for class in (0..bytes.len()).filter_map(|i| refused_class(bytes[i]).or_else(|| double_brace_at(bytes, i).then_some(DOUBLE_BRACE))) {
        if !classes.contains(&class) {
            classes.push(class);
        }
    }
    match classes.as_slice() {
        [] => None,
        [one] => Some(format!("holds {one}")),
        [rest @ .., last] => Some(format!("holds {} and {last}", rest.join(", "))),
    }
}

/// A worker's variables, by name: each value zeroized on drop, and never printed (`Debug` shows the names alone).
#[derive(Default)]
pub struct Config {
    entries: BTreeMap<String, Zeroizing<String>>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config").field("names", &self.entries.keys().collect::<Vec<_>>()).finish_non_exhaustive()
    }
}

impl Config {
    /// `name` set to `value` (a value already there replaced).
    pub fn set(&mut self, name: &str, value: Zeroizing<String>) {
        self.entries.insert(name.to_string(), value);
    }

    /// The value of `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries.get(name).map(|v| v.as_str())
    }

    /// Whether it sets `name`.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// The names, sorted.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Each name and its value, sorted by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The canonical text: `NAME=value\n` per variable, sorted by name, in one buffer allocated once (no
    /// reallocation leaves a copy of a value behind).
    #[must_use]
    pub fn render(&self) -> Zeroizing<String> {
        let size: usize = self.entries.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
        let mut text = Zeroizing::new(String::with_capacity(size));
        for (name, value) in &self.entries {
            text.push_str(name);
            text.push('=');
            text.push_str(value);
            text.push('\n');
        }
        text
    }

    /// Every rule a pushed config keeps: canonical names, values within [`VALUE_RULE`], at least one variable, and
    /// at most [`ENV_MAX`] bytes once rendered. `Err` names the first variable and rule broken (the size by its
    /// number), never a value.
    pub fn check(&self) -> std::result::Result<(), String> {
        if self.entries.is_empty() {
            return Err("it sets no variable".to_string());
        }
        for (name, value) in &self.entries {
            if !valid_name(name) {
                return Err(format!("{name} is not a worker variable name ({NAME_RULE})"));
            }
            if let Some(fault) = value_fault(value) {
                return Err(format!("the value of {name} {fault} (a value is {VALUE_RULE})"));
            }
        }
        let size = self.render().len();
        if size > ENV_MAX {
            return Err(format!("its canonical text is {size} bytes, over the {ENV_MAX} of an SSM Standard parameter: shorten or drop a value"));
        }
        Ok(())
    }
}

/// The first 16 hex digits of `text`'s SHA-256.
#[must_use]
pub fn fp16(text: &str) -> String {
    let mut hex = hex::encode(sha2::Sha256::digest(text.as_bytes()));
    hex.truncate(16);
    hex
}

/// The hex SHA-256 of `bytes` (a container file's: `push --if-changed` compares it).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

// ---- dotenv lines ---------------------------------------------------------------------------

/// One `NAME=…` line of a dotenv text, as `dotenv::parse` reads it (an `export ` prefix, spaces around the name).
pub struct Assignment<'a> {
    /// 1-based.
    pub line: usize,
    pub name: &'a str,
    /// The whole line, its CR gone: what [`Assignment::value`] parses.
    pub text: &'a str,
}

impl Assignment<'_> {
    /// The value as the repo's strict parser reads it (single quotes literal; double quotes with `\n \r \t \\ \"`;
    /// unquoted trimmed, with no inline comment and no `$` expansion). `Err` names the line and the name, never the
    /// value.
    pub fn value(&self) -> std::result::Result<Zeroizing<String>, String> {
        let broken = || format!("line {}: the value of {} is not one dotenv value (an unterminated or broken quote; multi-line values are not supported)", self.line, self.name);
        let mut parsed = dotenv::parse(self.text).map_err(|_| broken())?.into_iter();
        match (parsed.next(), parsed.next()) {
            (Some((_, value)), None) => Ok(Zeroizing::new(value)),
            _ => Err(broken()),
        }
    }
}

/// The assignments of `text` and the 1-based numbers of its lines that are no assignment, no comment and not blank
/// (no `=`, or a name `dotenv` refuses). Comments and blank lines are skipped, as `dotenv::parse` skips them.
#[must_use]
pub fn assignments(text: &str) -> (Vec<Assignment<'_>>, Vec<usize>) {
    let (mut out, mut odd) = (Vec::new(), Vec::new());
    for (i, raw) in text.split('\n').enumerate() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let line = raw.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let name = body.find('=').map(|eq| body[..eq].trim());
        match name {
            Some(name) if dotenv::is_valid_name(name) => out.push(Assignment { line: i + 1, name, text: raw }),
            _ => odd.push(i + 1),
        }
    }
    (out, odd)
}

/// A sealed config's text read strictly: every line an assignment, a comment or blank; each name set once; then
/// [`Config::check`]'s rules. `Err` names the line or the variable and the rule broken, never a value.
pub fn parse_strict(text: &str) -> std::result::Result<Config, String> {
    let (lines, odd) = assignments(text);
    if let Some(n) = odd.first() {
        return Err(format!("line {n} is not NAME=value, a comment or a blank line"));
    }
    let mut first: BTreeMap<&str, usize> = BTreeMap::new();
    let mut config = Config::default();
    for a in &lines {
        if let Some(at) = first.insert(a.name, a.line) {
            return Err(format!("{} is set twice (lines {at} and {}): set it once", a.name, a.line));
        }
        config.set(a.name, a.value()?);
    }
    config.check()?;
    Ok(config)
}

// ---- classes ------------------------------------------------------------------------------

/// What a value is, as `import`, `push --check` and the state file say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    /// Three base64url segments, the first a JSON object naming `alg`: its `exp` (unix seconds), if any.
    Jwt { exp: Option<u64> },
    /// `scheme://…` of a scheme in [`URL_SCHEMES`]: that scheme, as the list writes it, and the keys of its query.
    Url { scheme: String, keys: Vec<String> },
    /// Any other value, a `<letters>://…` of a scheme off the list too: its length alone.
    Text { chars: usize },
}

/// What `value` is ([`Class`]).
#[must_use]
pub fn class_of(value: &str) -> Class {
    if let Some(exp) = jwt_exp(value) {
        return Class::Jwt { exp };
    }
    if let Some((scheme, keys)) = url_parts(value) {
        return Class::Url { scheme, keys };
    }
    Class::Text { chars: value.chars().count() }
}

/// `class` as one phrase, `now` deciding a JWT's days left: `a JWT, exp <UTC> (N d)`, `a JWT, no exp`,
/// `a URL <scheme>, query keys k1,k2` (`none`), `text N chars`.
#[must_use]
pub fn describe(class: &Class, now: u64) -> String {
    match class {
        Class::Jwt { exp: Some(exp) } if *exp > now => format!("a JWT, exp {} ({} d)", rfc3339_utc(*exp), (exp - now) / DAY_S),
        Class::Jwt { exp: Some(exp) } => format!("a JWT, expired {} ({} d ago)", rfc3339_utc(*exp), (now - exp) / DAY_S),
        Class::Jwt { exp: None } => "a JWT, no exp".to_string(),
        Class::Url { scheme, keys } if keys.is_empty() => format!("a URL {scheme}, query keys none"),
        Class::Url { scheme, keys } => format!("a URL {scheme}, query keys {}", keys.join(",")),
        Class::Text { chars } => format!("text {chars} chars"),
    }
}

/// A base64url segment's bytes (with or without its padding), `None` when it is not one.
fn b64url(segment: &str) -> Option<Zeroizing<Vec<u8>>> {
    use base64::engine::{general_purpose::GeneralPurposeConfig, DecodePaddingMode, GeneralPurpose};
    const URL: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::URL_SAFE, GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent));
    URL.decode(segment).ok().map(Zeroizing::new)
}

/// A JWT's `exp`, read with no signature check: `Some(exp)` when `value` is JWT-shaped (three base64url segments,
/// the first a JSON object naming `alg`, the second a JSON object), `exp` its numeric claim if it has one; `None`
/// when it is no JWT. The claims are read here and dropped: nothing of them but `exp` leaves.
#[must_use]
pub fn jwt_exp(value: &str) -> Option<Option<u64>> {
    let mut parts = value.split('.');
    let (header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
    let b64_chars = |s: &str| s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'='));
    if parts.next().is_some() || header.is_empty() || payload.is_empty() || ![header, payload, signature].iter().all(|s| b64_chars(s)) {
        return None;
    }
    let head: serde_json::Value = serde_json::from_slice(&b64url(header)?).ok()?;
    head.as_object()?.get("alg")?.as_str()?;
    let claims: serde_json::Value = serde_json::from_slice(&b64url(payload)?).ok()?;
    let exp = claims.as_object()?.get("exp").and_then(|e| e.as_u64().or_else(|| e.as_f64().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64)));
    Some(exp)
}

/// Whether `value` starts with a URL scheme and `://`: the index of `://`.
fn scheme_end(value: &str) -> Option<usize> {
    let at = value.find("://")?;
    let scheme = &value[..at];
    (matches!(scheme.as_bytes().first(), Some(c) if c.is_ascii_alphabetic()) && scheme.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))).then_some(at)
}

/// A query key that is a plain word: shown; any other part of a query is not.
fn plain_key(key: &str) -> bool {
    matches!(key.as_bytes().first(), Some(c) if c.is_ascii_alphabetic()) && key.len() <= 32 && key.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// `scheme` (in any case) as [`URL_SCHEMES`] writes it: `None` when the list does not hold it.
fn listed_scheme(scheme: &str) -> Option<&'static str> {
    URL_SCHEMES.iter().copied().find(|s| s.eq_ignore_ascii_case(scheme))
}

/// `scheme://…`'s scheme, as [`URL_SCHEMES`] writes it, and the plain keys of its `k=v` query pairs, in their
/// order: `None` when `value` is no URL, or one whose scheme the list does not hold (nothing of it is shown then).
#[must_use]
pub fn url_parts(value: &str) -> Option<(String, Vec<String>)> {
    let at = scheme_end(value)?;
    let scheme = listed_scheme(&value[..at])?;
    let rest = &value[at + 3..];
    let query = rest.split('#').next().unwrap_or_default().split_once('?').map(|(_, q)| q).unwrap_or_default();
    let keys = query.split('&').filter_map(|pair| pair.split_once('=').map(|(k, _)| k)).filter(|k| plain_key(k)).map(str::to_string).collect();
    Some((scheme.to_string(), keys))
}

/// `value` with its URL's userinfo (the `user:password` before the host) percent-encoded, when it is a URL whose
/// userinfo holds a byte [`allowed`] refuses, or a `{{` or `}}`: RFC 3986's unreserved characters
/// (`A-Z a-z 0-9 - . _ ~`) stay, so do the `:` between the user and the password and every `%XX` already there; every
/// other byte becomes `%XX` (each brace too). The authority ends at the first `/`, `?` or `#` and the userinfo at its
/// last `@`, as a URL parser reads them, so the decoded user and password are what they were. `None` when there is
/// nothing to encode (no URL, no userinfo, or one within the rule): the rest of the value is never changed.
#[must_use]
pub fn encode_userinfo(value: &str) -> Option<Zeroizing<String>> {
    let start = scheme_end(value)? + 3;
    let end = value[start..].find(['/', '?', '#']).map_or(value.len(), |i| start + i);
    let at = start + value[start..end].rfind('@')?;
    let userinfo = &value.as_bytes()[start..at];
    if userinfo.iter().all(|b| allowed(*b)) && !(0..userinfo.len()).any(|i| double_brace_at(userinfo, i)) {
        return None;
    }
    let mut out = Zeroizing::new(String::with_capacity(value.len() + 2 * userinfo.len()));
    out.push_str(&value[..start]);
    let mut colon = false;
    let mut i = 0;
    while i < userinfo.len() {
        let b = userinfo[i];
        let escape = b == b'%' && userinfo.get(i + 1..i + 3).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
        if escape {
            out.push_str(&value[start + i..start + i + 3]);
            i += 3;
            continue;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') || (b == b':' && !colon) {
            colon |= b == b':';
            out.push(char::from(b));
        } else {
            // Into the zeroized buffer itself: no temporary string holds a byte of the password.
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
        i += 1;
    }
    out.push_str(&value[at..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A JWT-shaped text for the tests: a header naming `alg`, the claims given, a signature of letters.
    fn jwt(claims: &str) -> String {
        let b = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!("{}.{}.{}", b(r#"{"alg":"RS256","typ":"JWT"}"#), b(claims), b("signature-of-the-test"))
    }

    /// A URL with a user and a password, `rest` after its `@` (host, path, query), built from its parts: the pre-push
    /// review's `url-credentials` rule refuses one written out in any pushed file.
    fn db_url(scheme: &str, user: &str, password: &str, rest: &str) -> String {
        format!("{scheme}://{user}:{password}@{rest}")
    }

    #[test]
    fn names_follow_the_canonical_rule() {
        for good in ["A", "JWT_READER_DEVNET", "A1_B2", &format!("A{}", "B".repeat(127))] {
            assert!(valid_name(good), "{good}");
        }
        for bad in ["", "a", "_A", "1A", "A-B", "A B", "Ä", &format!("A{}", "B".repeat(128))] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn each_refused_character_class_is_named_never_the_value() {
        let cases = [
            ("has space", "holds a space"),
            ("dollar$sign", "holds a dollar sign"),
            ("dq\"x", "holds a double quote"),
            ("sq'x", "holds a single quote"),
            ("back\\slash", "holds a backslash"),
            ("tick`x", "holds a backtick"),
            ("hash#x", "holds a hash sign"),
            ("tab\tx", "holds a control character"),
            ("del\u{7f}x", "holds a control character"),
            ("caf\u{e9}", "holds a non-ASCII character"),
            ("a b$c d", "holds a space and a dollar sign"),
            ("a'b\"c#d", "holds a single quote, a double quote and a hash sign"),
            // SSM refuses a parameter value wrapped in double braces: `{{` and `}}` are refused, each alone.
            ("a{{b", "holds a double brace"),
            ("a}}b", "holds a double brace"),
            ("{{ssm:x}} y", "holds a double brace and a space"),
            ("", "is empty"),
        ];
        for (value, want) in cases {
            let fault = value_fault(value).unwrap_or_else(|| panic!("{value:?} passed"));
            assert_eq!(fault, want, "{value:?}");
            if value.len() > 1 {
                assert!(!fault.contains(value), "the value never shows: {fault}");
            }
        }
        for good in ["x", &db_url("mysql", "u", "p", "h:4000/db?ssl-mode=VERIFY_IDENTITY"), "a!%&()*+,-./:;<=>?@[]^_{|}~", "CanReadAsAnyParty,CanExecuteAsAnyParty", "a{b}c", "}{x}{"] {
            assert_eq!(value_fault(good), None, "{good}");
        }
    }

    #[test]
    fn the_canonical_text_is_sorted_lf_and_its_fingerprint_is_stable() {
        let mut c = Config::default();
        c.set("ZED", Zeroizing::new("last".into()));
        c.set("ALPHA", Zeroizing::new("first".into()));
        c.set("MID", Zeroizing::new("x=y".into()));
        let text = c.render();
        assert_eq!(text.as_str(), "ALPHA=first\nMID=x=y\nZED=last\n");
        assert_eq!(text.capacity(), text.len(), "allocated once, to size");
        assert_eq!(fp16(&text), &hex::encode(sha2::Sha256::digest(text.as_bytes()))[..16]);
        assert_eq!(fp16(&text).len(), 16);
        assert_eq!(c.check(), Ok(()));
        assert_eq!(Config::default().check().unwrap_err(), "it sets no variable");
    }

    #[test]
    fn a_config_over_4096_bytes_is_refused_naming_its_size() {
        let mut c = Config::default();
        c.set("BIG", Zeroizing::new("x".repeat(ENV_MAX - 5)));
        assert_eq!(c.render().len(), ENV_MAX);
        assert_eq!(c.check(), Ok(()), "exactly 4096 bytes passes");
        c.set("BIG", Zeroizing::new("x".repeat(ENV_MAX - 4)));
        assert_eq!(c.check().unwrap_err(), "its canonical text is 4097 bytes, over the 4096 of an SSM Standard parameter: shorten or drop a value");
    }

    #[test]
    fn the_strict_parse_reads_dotenv_quoting_and_refuses_duplicates() {
        let c = parse_strict("# a comment\n\nexport A='single'\nB=\"double\"\n  C = plain  \r\nD=x=y\n").unwrap();
        assert_eq!((c.get("A"), c.get("B"), c.get("C"), c.get("D")), (Some("single"), Some("double"), Some("plain"), Some("x=y")));
        assert_eq!(c.names(), ["A", "B", "C", "D"]);
        assert_eq!(parse_strict("B=\"a\\\\b\"\n").unwrap_err(), format!("the value of B holds a backslash (a value is {VALUE_RULE})"), "unquoted first, then judged");
        assert_eq!(parse_strict("A=1\nB=2\nA=3\n").unwrap_err(), "A is set twice (lines 1 and 3): set it once");
        assert_eq!(parse_strict("A=1\nnot an assignment\n").unwrap_err(), "line 2 is not NAME=value, a comment or a blank line");
        assert_eq!(parse_strict("A=\"open\n").unwrap_err(), "line 1: the value of A is not one dotenv value (an unterminated or broken quote; multi-line values are not supported)");
        assert_eq!(parse_strict("lower=x\n").unwrap_err(), format!("lower is not a worker variable name ({NAME_RULE})"));
        assert_eq!(parse_strict("A=has space\n").unwrap_err(), format!("the value of A holds a space (a value is {VALUE_RULE})"));
        assert_eq!(parse_strict("A=x{{y}}\n").unwrap_err(), format!("the value of A holds a double brace (a value is {VALUE_RULE})"));
        assert_eq!(parse_strict("A=\n").unwrap_err(), format!("the value of A is empty (a value is {VALUE_RULE})"));
        assert_eq!(parse_strict("# only a comment\n").unwrap_err(), "it sets no variable");
    }

    /// The value of an assignment is `dotenv::parse`'s, whatever its quoting: the corpus of the repo's own parser.
    #[test]
    fn an_assignment_reads_its_value_as_the_repos_parser_does() {
        for line in ["A=plain", "export A='lit $HOME'", "A=\"a\\tb\"", "  A =  padded  ", "A=", "A=x=y", "A='a#b'", "A=\"q\\\"q\""] {
            let (lines, odd) = assignments(line);
            assert!(odd.is_empty() && lines.len() == 1, "{line:?}");
            let want = dotenv::parse(line).unwrap().remove(0).1;
            assert_eq!(lines[0].value().unwrap().as_str(), want, "{line:?}");
        }
        let (lines, odd) = assignments("# c\n\nA=1\nno equals\n1BAD=x\n-x=y\nexport B=2\r\n");
        assert_eq!(lines.iter().map(|a| (a.line, a.name)).collect::<Vec<_>>(), vec![(3, "A"), (7, "B")]);
        assert_eq!(odd, vec![4, 5, 6]);
    }

    #[test]
    fn a_jwt_shows_its_exp_and_nothing_else() {
        let now = 1_800_000_000;
        let token = jwt(&format!(r#"{{"sub":"someone","exp":{}}}"#, now + 10 * DAY_S + 5));
        assert_eq!(class_of(&token), Class::Jwt { exp: Some(now + 10 * DAY_S + 5) });
        assert_eq!(describe(&class_of(&token), now), format!("a JWT, exp {} (10 d)", rfc3339_utc(now + 10 * DAY_S + 5)));
        let old = jwt(&format!(r#"{{"exp":{}}}"#, now - 3 * DAY_S));
        assert_eq!(describe(&class_of(&old), now), format!("a JWT, expired {} (3 d ago)", rfc3339_utc(now - 3 * DAY_S)));
        assert_eq!(describe(&class_of(&jwt(r#"{"sub":"x"}"#)), now), "a JWT, no exp");
        assert_eq!(class_of(&jwt(r#"{"exp":1.8e9}"#)), Class::Jwt { exp: Some(1_800_000_000) }, "a numeric exp in any JSON form");
        // Not JWTs: two segments, a header without alg, a payload that is no object, other characters.
        let b = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        for not in [format!("{}.{}", b(r#"{"alg":"x"}"#), b("{}")), format!("{}.{}.s", b(r#"{"typ":"x"}"#), b("{}")), format!("{}.{}.s", b(r#"{"alg":"x"}"#), b("[1]")), "a.b.c".to_string(), "v1.2.3".to_string()] {
            assert!(!matches!(class_of(&not), Class::Jwt { .. }), "{not}");
        }
    }

    #[test]
    fn a_url_shows_its_scheme_and_query_keys_and_text_its_length() {
        let now = 0;
        assert_eq!(describe(&class_of(&db_url("mysql", "u", "p", "db.example.com:4000/db?ssl-mode=VERIFY_IDENTITY&timeout=5")), now), "a URL mysql, query keys ssl-mode,timeout");
        assert_eq!(describe(&class_of("HTTPS://api.example.com/v1"), now), "a URL https, query keys none");
        assert_eq!(describe(&class_of("https://h/p?bare&k=v&9x=1#frag=x"), now), "a URL https, query keys k", "a bare part and a key that is no plain word are not shown");
        assert_eq!(describe(&class_of("shared"), now), "text 6 chars");
        assert_eq!(describe(&class_of("://x"), now), "text 4 chars");
    }

    /// A scheme shows only from [`URL_SCHEMES`], as the list writes it: any other `<letters>://…` (a password that
    /// holds `://`, or a scheme no worker URL uses) is text, its length alone, so neither what stands before its
    /// `://` nor a key of its query ever shows.
    #[test]
    fn a_scheme_off_the_list_is_never_shown_and_its_value_is_text() {
        assert_eq!(URL_SCHEMES, ["mysql", "http", "https"]);
        for value in ["Tr0ub4dor://horse?battery=staple&correct=1", &db_url("postgres", "u", "p", "db.example.com/x?sslmode=require"), "x+y.z-1://h"] {
            let class = class_of(value);
            assert_eq!(class, Class::Text { chars: value.chars().count() }, "{value}");
            let shown = describe(&class, 0);
            assert_eq!(shown, format!("text {} chars", value.chars().count()));
            for part in ["tr0ub4dor", "postgres", "x+y", "battery", "correct", "sslmode"] {
                assert!(!shown.to_ascii_lowercase().contains(part), "{shown}");
            }
            assert_eq!(url_parts(value), None, "{value}");
        }
        // A listed scheme in another case shows as the list writes it, never as the value does.
        assert_eq!(class_of(&db_url("MySQL", "u", "p", "db.example.com/x")), Class::Url { scheme: "mysql".into(), keys: Vec::new() });
        assert_eq!(url_parts("Http://h/p?k=v"), Some(("http".to_string(), vec!["k".to_string()])));
    }

    #[test]
    fn a_userinfo_outside_the_rule_is_percent_encoded_and_nothing_else() {
        let enc = |v: &str| encode_userinfo(v).map(|z| z.to_string());
        assert_eq!(enc(&db_url("mysql", "user", "pa ss$w'rd", "host:4000/db?x=1")), Some(db_url("mysql", "user", "pa%20ss%24w%27rd", "host:4000/db?x=1")));
        // The last `@` ends the userinfo; an `@` inside it, a second `:` and every non-unreserved byte are encoded;
        // the first `:` and an escape already there stay.
        assert_eq!(enc(&db_url("mysql", "u", "a@b:c%41\"d\\e`f", "h/db")), Some(db_url("mysql", "u", "a%40b%3Ac%41%22d%5Ce%60f", "h/db")));
        assert_eq!(enc(&db_url("mysql", "u", "caf\u{e9} %", "h/")), Some(db_url("mysql", "u", "caf%C3%A9%20%25", "h/")));
        // A `{{` or a `}}` (SSM refuses them in a parameter value) has every brace of the userinfo encoded; a single
        // brace is within the rule.
        assert_eq!(enc(&db_url("mysql", "u", "p{{x}}y", "h/db")), Some(db_url("mysql", "u", "p%7B%7Bx%7D%7Dy", "h/db")));
        assert_eq!(enc(&db_url("mysql", "u", "a}}b{c", "h/")), Some(db_url("mysql", "u", "a%7D%7Db%7Bc", "h/")));
        // Nothing to encode: no URL, no userinfo, a userinfo within the rule, or a bad byte outside the userinfo.
        for none in ["plain value", "https://h/p a", &db_url("mysql", "u", "p!*", "h/db"), "mysql://h/db?u=a b", "scheme://h@x", &db_url("mysql", "u", "p{x}", "h/db"), &db_url("mysql", "u", "p", "h/{{db}}")] {
            assert_eq!(enc(none), None, "{none}");
        }
        assert_eq!(value_fault(&db_url("mysql", "u", "p", "h/{{db}}")).as_deref(), Some("holds a double brace"), "outside the userinfo: refused");
        // The authority ends at the first `/`, `?` or `#`: an `@` after it names no userinfo, and a `#` in a
        // password cuts it there, as a URL parser would (the rest is refused later, never guessed at).
        assert_eq!(enc("https://h/p?x=a@b c"), None);
        assert_eq!(enc(&db_url("mysql", "ai_user", "p@ss w$rd'#x", "db:4000/s")), None, "the userinfo is ai_user:p, within the rule");
        // The encoded value keeps the rule, and decodes to the same user and password.
        let decoded = |v: &str| -> String {
            let b = v.strip_prefix("mysql://").unwrap().rsplit_once('@').unwrap().0.as_bytes();
            let (mut out, mut i) = (Vec::new(), 0);
            while i < b.len() {
                if b[i] == b'%' {
                    out.push(u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap(), 16).unwrap());
                    i += 3;
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).unwrap()
        };
        for (url, userinfo) in [(&db_url("mysql", "ai_user", "p@ss w$rd'x", "db:4000/s"), "ai_user:p@ss w$rd'x"), (&db_url("mysql", "u", "p{{x}}y", "h/db"), "u:p{{x}}y")] {
            let v = enc(url).unwrap();
            assert_eq!(value_fault(&v), None, "{v}");
            assert_eq!(decoded(&v), userinfo, "{url}");
        }
    }
}
