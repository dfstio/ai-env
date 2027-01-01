//! Signature Version 4, the services' side: from the request as it came to the signature that it should have. Written from
//! AWS's description and not with `aws-sigv4`, which the relay signs with: two that agree are worth more than one.

use aws_lc_rs::{digest, hmac};
use http::HeaderMap;

/// Keys that the stand-in gave out.
#[derive(Clone)]
pub struct Keys {
    pub id: String,
    pub secret: String,
    pub token: String,
    /// Their end, unix seconds.
    pub ends: u64,
}

/// A request as it came: the path and the query are still encoded.
pub struct Asked<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    /// Empty if there was too much of it.
    pub body: &'a [u8],
    pub size: u64,
    /// The body's SHA-256.
    pub sum: [u8; 32],
}

/// Why a request is not from the holder of the keys, in the order of the checks.
#[derive(Debug, PartialEq, Eq)]
pub enum Wrong {
    /// It has no signature.
    Unsigned,
    /// It has two.
    Twice,
    /// The header is not of its form, or its scope is not this service, region and day.
    Header(String),
    /// The same of a link's parameters.
    Link(&'static str),
    /// Nobody has a key with this id, or its session token is missing.
    UnknownKey,
    /// The session token is another one.
    OtherToken,
    /// The keys have ended.
    Ended,
    /// The time in it is more than 15 minutes off.
    Skewed,
    /// The link has ended, or begins later.
    LinkOver(&'static str),
    /// These headers of the request are not among the signed ones.
    LeftOut(String),
    /// Another signature belongs to this request, whose canonical form is this.
    Signature(String),
    /// The body is not the one of `x-amz-content-sha256`.
    Payload,
}

/// How far a request's time may be off, seconds.
const SKEW_S: u64 = 900;
/// The longest life of a link, seconds.
const LINK_MAX_S: u64 = 604_800;

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, bytes).as_ref());
    out
}

fn hmac(key: &[u8], text: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text.as_bytes())
}

/// Percent-decodes; None if it is no text. In a query a plus is a space, as the services read it.
pub fn decode(text: &str, query: bool) -> Option<String> {
    let (bytes, mut out, mut i) = (text.as_bytes(), Vec::new(), 0);
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                out.push(u8::from_str_radix(std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?, 16).ok()?);
                i += 2;
            }
            b'+' if query => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Percent-encodes as Signature Version 4 says: everything but letters, digits and `-._~`; a slash only outside a path.
pub fn encode(text: &str, path: bool) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || (path && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The query's names and values, decoded; None if one is no text.
pub fn pairs(query: &str) -> Option<Vec<(String, String)>> {
    query.split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').unwrap_or((p, ""))).map(|(n, v)| Some((decode(n, true)?, decode(v, true)?))).collect()
}

/// The unix seconds of `YYYYMMDDTHHMMSSZ`.
fn unix(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    let n = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (n(0, 4)?, n(4, 6)?, n(6, 8)?);
    let y = if month <= 2 { year - 1 } else { year };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * ((month + 9) % 12) + 2) / 5 + day - 1 - 719_468;
    u64::try_from(days * 86_400 + n(9, 11)? * 3600 + n(11, 13)? * 60 + n(13, 15)?).ok()
}

/// The parts of a signature, from the header or from a link.
struct Signed {
    credential: String,
    names: String,
    signature: String,
    time: String,
    token: Option<String>,
    /// A link's life in seconds.
    expires: Option<u64>,
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn of_header(asked: &Asked, text: &str) -> Result<Signed, Wrong> {
    let malformed = |what: &str| Wrong::Header(what.to_owned());
    let rest = text.strip_prefix("AWS4-HMAC-SHA256 ").ok_or_else(|| malformed("the algorithm is not AWS4-HMAC-SHA256"))?;
    let part = |name: &str| rest.split(',').find_map(|p| p.trim().strip_prefix(name)).map(str::to_owned).ok_or_else(|| malformed(&format!("there is no {name}")));
    Ok(Signed {
        credential: part("Credential=")?,
        names: part("SignedHeaders=")?,
        signature: part("Signature=")?,
        time: header(asked.headers, "x-amz-date").ok_or_else(|| malformed("there is no x-amz-date"))?.to_owned(),
        token: header(asked.headers, "x-amz-security-token").map(str::to_owned),
        expires: None,
    })
}

fn of_link(query: &[(String, String)]) -> Result<Signed, Wrong> {
    let one = |name: &str| query.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
    let need = |name: &str| one(name).ok_or(Wrong::Link("X-Amz-Algorithm, X-Amz-Credential, X-Amz-Signature, X-Amz-Date, X-Amz-SignedHeaders and X-Amz-Expires are all required"));
    if need("X-Amz-Algorithm")? != "AWS4-HMAC-SHA256" {
        return Err(Wrong::Link("X-Amz-Algorithm only supports AWS4-HMAC-SHA256"));
    }
    let expires = need("X-Amz-Expires")?.parse().map_err(|_| Wrong::Link("X-Amz-Expires should be a number"))?;
    if expires > LINK_MAX_S {
        return Err(Wrong::Link("X-Amz-Expires must be less than a week"));
    }
    Ok(Signed {
        credential: need("X-Amz-Credential")?,
        names: need("X-Amz-SignedHeaders")?,
        signature: need("X-Amz-Signature")?,
        time: need("X-Amz-Date")?,
        token: one("X-Amz-Security-Token"),
        expires: Some(expires),
    })
}

/// Whether the request is signed with keys that are good now, for this service and region. `links`: whether the service takes
/// a signature in the query, and wants to be told the body's hash (S3), or neither (DynamoDB).
pub fn check(asked: &Asked, service: &str, region: &str, links: bool, keys: &[Keys], now: u64) -> Result<(), Wrong> {
    let query = pairs(asked.query).ok_or(Wrong::Link("the query is no text"))?;
    let in_link = links && query.iter().any(|(n, _)| n == "X-Amz-Signature" || n == "X-Amz-Algorithm");
    let signed = match (header(asked.headers, "authorization"), in_link) {
        (Some(_), true) => return Err(Wrong::Twice),
        (Some(text), false) => of_header(asked, text)?,
        (None, true) => of_link(&query)?,
        (None, false) => return Err(Wrong::Unsigned),
    };
    let form = |what: &'static str| if in_link { Wrong::Link(what) } else { Wrong::Header(what.to_owned()) };

    let time = unix(&signed.time).ok_or_else(|| form("the time is not of its form"))?;
    let day = &signed.time[..8];
    let (id, scope) = signed.credential.split_once('/').ok_or_else(|| form("the credential is not of its form"))?;
    let keys = keys.iter().find(|k| k.id == id).ok_or(Wrong::UnknownKey)?;
    if signed.token.as_deref().ok_or(Wrong::UnknownKey)? != keys.token {
        return Err(Wrong::OtherToken);
    }
    if now >= keys.ends {
        return Err(Wrong::Ended);
    }
    if scope != format!("{day}/{region}/{service}/aws4_request") {
        return Err(form("the scope is not of this day, region and service"));
    }
    match signed.expires {
        None if time.abs_diff(now) > SKEW_S => return Err(Wrong::Skewed),
        Some(_) if time > now + SKEW_S => return Err(Wrong::LinkOver("Request is not valid yet")),
        Some(life) if now > time + life => return Err(Wrong::LinkOver("Request has expired")),
        _ => {}
    }

    let mut names: Vec<&str> = signed.names.split(';').collect();
    names.sort_unstable();
    let mut left_out: Vec<&str> = asked.headers.keys().map(|n| n.as_str()).filter(|n| (*n == "host" || n.starts_with("x-amz-")) && !names.contains(n)).collect();
    left_out.dedup();
    if !left_out.is_empty() {
        return Err(Wrong::LeftOut(left_out.join(", ")));
    }
    let mut lines = String::new();
    for name in &names {
        let values: Vec<String> = asked.headers.get_all(*name).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).split_whitespace().collect::<Vec<_>>().join(" ")).collect();
        lines.push_str(&format!("{name}:{}\n", values.join(",")));
    }
    let mut query: Vec<(String, String)> = query.iter().filter(|(n, _)| !in_link || n != "X-Amz-Signature").map(|(n, v)| (encode(n, false), encode(v, false))).collect();
    query.sort_unstable();
    let query: Vec<String> = query.into_iter().map(|(n, v)| format!("{n}={v}")).collect();
    let real = hex::encode(asked.sum);
    let payload = match header(asked.headers, "x-amz-content-sha256") {
        Some(told) if links => told,
        None if in_link => "UNSIGNED-PAYLOAD",
        None if links => return Err(Wrong::Header("there is no x-amz-content-sha256".to_owned())),
        _ => &real,
    };
    let path = encode(&decode(asked.path, false).ok_or_else(|| form("the path is no text"))?, true);
    let canonical = format!("{}\n{path}\n{}\n{lines}\n{}\n{payload}", asked.method, query.join("&"), names.join(";"));

    let text = format!("AWS4-HMAC-SHA256\n{}\n{scope}\n{}", signed.time, hex::encode(sha256(canonical.as_bytes())));
    let mut key = hmac(format!("AWS4{}", keys.secret).as_bytes(), day);
    for part in [region, service, "aws4_request"] {
        key = hmac(key.as_ref(), part);
    }
    if signed.signature != hex::encode(hmac(key.as_ref(), &text)) {
        return Err(Wrong::Signature(canonical));
    }
    if payload != "UNSIGNED-PAYLOAD" && payload != real {
        return Err(Wrong::Payload);
    }
    Ok(())
}
