//! The agent token: a JWT that the owner mints on the Mac with a Secure Enclave key, and that the relay and the worker
//! each verify by themselves. It says which sources its holder may read ([`Scope`]) and until when.
//!
//! `b64url(header).b64url(claims).b64url(signature)`: a compact JWS, signed with ML-DSA-65 (FIPS 204, empty context) over
//! the ASCII bytes before the second dot. Header and claims have one byte form each. A verifier compares the header with
//! it, and writes the claims it parsed again and compares those: a repeated key, an escape, a space or a `null` is refused.
//!
//! It opens data sources only. The session token (`session`), with which a chat reaches the relay, is another thing and
//! travels beside it.

use ai_env_source::scope::{rule_match, Narrow, Scope};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::globs::{valid_id, valid_kid, valid_relay_id, valid_uuid7};
use crate::mldsa::{self, MlDsa65Public};
pub use crate::agent_lists::Revoked;
use crate::session::SESSION_SKEW_S;

/// The longest token a verifier reads; the longest there is has 7273 characters.
pub const TOKEN_MAX: usize = 7_424;
/// The longest claims JSON.
pub const CLAIMS_MAX: usize = 2_048;
/// The four lifetimes, the shortest first: 1 h, 8 h, 24 h and 7 days.
pub const TTLS_S: [u64; 4] = [3_600, 28_800, 86_400, 604_800];

/// The header around its `kid`.
const HEADER_HEAD: &str = r#"{"alg":"ML-DSA-65","typ":"ai-env-agent+jwt","kid":""#;
const HEADER_TAIL: &str = r#""}"#;
/// The segments' lengths in characters: a header of 96 bytes, claims of at most [`CLAIMS_MAX`], a signature of 3309.
const HEADER_CHARS: usize = 128;
const CLAIMS_CHARS_MAX: usize = 2_731;
const SIGNATURE_CHARS: usize = 4_412;

/// The claims, in the order a token holds them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentClaims {
    /// Who minted it: the signing key's `iss`.
    pub iss: String,
    /// The agent it was minted for, a label the owner chose (an id).
    pub sub: String,
    /// The relay it is for: `[relay].relay_id`.
    pub aud: String,
    /// Issued at, unix seconds.
    pub iat: u64,
    /// Ends at, unix seconds: `iat + ttl`.
    pub exp: u64,
    /// One of [`TTLS_S`].
    pub ttl: u64,
    /// The token's id, a version 7 uuid: what the logs name and `ai-env relay token revoke` takes.
    pub jti: String,
    /// What it may reach.
    pub scope: Scope,
}

/// A public key that agent tokens are verified with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingKey {
    /// The issuer its tokens name.
    pub iss: String,
    /// Its id, [`MlDsa65Public::kid`].
    pub kid: String,
    /// The key.
    pub key: MlDsa65Public,
    /// Unix seconds: no token of it may end later.
    pub not_after: u64,
    /// The `source/op` rules its tokens are held to, whatever their scope says (the relay); `None`: no ceiling (a worker).
    pub allow: Option<Vec<String>>,
    /// The `source/op` rules that need the chat's own approval too (the relay).
    pub restricted: Vec<String>,
}

/// What a verifier knows of keys. A relay cannot be named here without its list of revoked tokens.
#[derive(Debug, Clone, Copy)]
pub enum Trust<'a> {
    /// A list is absent, refused or too old: no token verifies.
    NotLoaded,
    /// The relay.
    Relay {
        /// The published keys.
        ring: &'a [RingKey],
        /// What the owner took back.
        revoked: &'a Revoked,
    },
    /// A worker: its ring file's keys.
    Worker {
        /// The keys.
        ring: &'a [RingKey],
    },
}

/// Why a token was refused: for the verifier's own log. The caller hears one text for all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentFault {
    /// Not a token's shape.
    Malformed,
    /// Not the one header.
    BadHeader,
    /// Not claims in their one form.
    BadClaims,
    /// The verifier has no keys to verify with, or no list of revoked tokens.
    NotLoaded,
    /// No key has its `kid`.
    UnknownKid,
    /// The signature is not the key's.
    BadSignature,
    /// The token or its key is revoked.
    Revoked,
    /// `ttl` is none of [`TTLS_S`], or `exp` is not `iat + ttl`.
    BadLifetime,
    /// A claim out of its grammar.
    BadClaim,
    /// `iat` is in the future beyond the skew.
    NotYetValid,
    /// `exp` passed.
    Expired,
    /// It ends after its key does.
    KeyExpired,
    /// It is for another relay.
    BadAud,
    /// It names an issuer other than its key's.
    BadIss,
}

impl AgentFault {
    /// The word a log line holds.
    pub const fn word(self) -> &'static str {
        match self {
            AgentFault::Malformed => "malformed",
            AgentFault::BadHeader => "bad_header",
            AgentFault::BadClaims => "bad_claims",
            AgentFault::NotLoaded => "not_loaded",
            AgentFault::UnknownKid => "unknown_kid",
            AgentFault::BadSignature => "bad_signature",
            AgentFault::Revoked => "revoked",
            AgentFault::BadLifetime => "bad_lifetime",
            AgentFault::BadClaim => "bad_claim",
            AgentFault::NotYetValid => "not_yet_valid",
            AgentFault::Expired => "expired",
            AgentFault::KeyExpired => "key_expired",
            AgentFault::BadAud => "bad_aud",
            AgentFault::BadIss => "bad_iss",
        }
    }
}

impl std::fmt::Display for AgentFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.word())
    }
}

/// A refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRefusal {
    /// Why.
    pub fault: AgentFault,
    /// The token's id, once its signature was found good: nobody else can put a text into a log.
    pub jti: Option<String>,
}

impl AgentRefusal {
    fn new(fault: AgentFault) -> AgentRefusal {
        AgentRefusal { fault, jti: None }
    }
}

/// A token that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAgent {
    /// Its claims.
    pub claims: AgentClaims,
    /// Its key's id.
    pub kid: String,
    /// Its key's ceiling, [`RingKey::allow`].
    pub allow: Option<Vec<String>>,
    /// Its key's [`RingKey::restricted`].
    pub restricted: Vec<String>,
}

impl VerifiedAgent {
    /// Whether the scope names `source` and `op`, within the key's ceiling: asked before any lookup.
    pub fn names(&self, source: &str, op: &str) -> bool {
        let within = |rules: &Vec<String>| rules.iter().any(|rule| rule_match(rule, source, op));
        self.claims.scope.names(source, op) && self.allow.as_ref().is_none_or(within)
    }

    /// What it grants of a source of `kind` ([`Scope::grant`]), within the key's ceiling.
    pub fn grant(&self, kind: i32, honors_scope: bool, source: &str, op: &str) -> Option<Narrow> {
        if !self.names(source, op) {
            return None;
        }
        self.claims.scope.grant(kind, honors_scope, source, op)
    }

    /// Whether `source` and `op` also need the owner's approval of the chat that calls.
    pub fn needs_approval(&self, source: &str, op: &str) -> bool {
        self.restricted.iter().any(|rule| rule_match(rule, source, op))
    }
}

/// A token's parts, its signature not checked yet.
struct Shape {
    kid: String,
    claims: AgentClaims,
    signature: Vec<u8>,
}

/// The shape: three segments of their lengths, the header's bytes, the claims in their one form. Unpadded base64url
/// refuses `=`, `+`, `/` and set trailing bits, so a token has one text.
fn parse(token: &str) -> Result<Shape, AgentFault> {
    if token.len() > TOKEN_MAX || !token.is_ascii() {
        return Err(AgentFault::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(AgentFault::Malformed);
    };
    if header.len() != HEADER_CHARS || claims.is_empty() || claims.len() > CLAIMS_CHARS_MAX || signature.len() != SIGNATURE_CHARS {
        return Err(AgentFault::Malformed);
    }
    let bytes = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| AgentFault::Malformed);
    let (header, json, signature) = (bytes(header)?, bytes(claims)?, bytes(signature)?);
    let kid = std::str::from_utf8(&header).ok().and_then(|h| h.strip_prefix(HEADER_HEAD)?.strip_suffix(HEADER_TAIL)).filter(|kid| valid_kid(kid)).ok_or(AgentFault::BadHeader)?;
    let claims: AgentClaims = serde_json::from_slice(&json).map_err(|_| AgentFault::BadClaims)?;
    if serde_json::to_vec(&claims).map_err(|_| AgentFault::BadClaims)? != json {
        return Err(AgentFault::BadClaims);
    }
    Ok(Shape { kid: kid.to_string(), claims, signature })
}

/// The lifetime, then every grammar.
fn check_claims(c: &AgentClaims) -> Result<(), AgentFault> {
    if !TTLS_S.contains(&c.ttl) || c.iat.checked_add(c.ttl) != Some(c.exp) {
        return Err(AgentFault::BadLifetime);
    }
    if !valid_id(&c.iss) || !valid_id(&c.sub) || !valid_relay_id(&c.aud) || !valid_uuid7(&c.jti) || c.scope.check().is_err() {
        return Err(AgentFault::BadClaim);
    }
    Ok(())
}

/// The one ML-DSA verify of a token; the unit tests count the calls.
fn verify_once(key: &MlDsa65Public, input: &[u8], signature: &[u8]) -> bool {
    #[cfg(test)]
    tests::VERIFIES.with(|n| n.set(n.get() + 1));
    key.verify(input, signature)
}

/// Verifies `token` for the relay named `aud` at `now`, stopping at the first fault, in this order: the shape, the header,
/// the claims' form; keys to verify with; one signature check, against nobody's key when no key has the token's `kid`, so
/// that the time says nothing of which there are (a `kid` is a public key's hash and no secret: the relay counts a forged
/// token against its connection, an unknown `kid` never); revocation; the claims; the times; `aud` and `iss`. What the token
/// grants is asked of the answer, call by call.
pub fn verify(token: &str, trust: Trust<'_>, aud: &str, now: u64) -> Result<VerifiedAgent, AgentRefusal> {
    let shape = parse(token).map_err(AgentRefusal::new)?;
    let (ring, revoked) = match trust {
        Trust::NotLoaded => return Err(AgentRefusal::new(AgentFault::NotLoaded)),
        Trust::Relay { ring, revoked } => (ring, Some(revoked)),
        Trust::Worker { ring } => (ring, None),
    };
    let key = ring.iter().find(|k| k.kid == shape.kid);
    let input = token.rsplit_once('.').map_or("", |(input, _)| input);
    let asked = match key {
        Some(k) => &k.key,
        None => mldsa::decoy(),
    };
    let good = verify_once(asked, input.as_bytes(), &shape.signature);
    let Some(key) = key else { return Err(AgentRefusal::new(AgentFault::UnknownKid)) };
    if !good {
        return Err(AgentRefusal::new(AgentFault::BadSignature));
    }
    let c = &shape.claims;
    let checked = if revoked.is_some_and(|r| r.holds(&c.jti, &shape.kid)) {
        Err(AgentFault::Revoked)
    } else {
        check_claims(c).and_then(|()| match () {
            () if c.iat > now.saturating_add(SESSION_SKEW_S) => Err(AgentFault::NotYetValid),
            () if now >= c.exp => Err(AgentFault::Expired),
            () if c.exp > key.not_after => Err(AgentFault::KeyExpired),
            () if c.aud != aud => Err(AgentFault::BadAud),
            () if c.iss != key.iss => Err(AgentFault::BadIss),
            () => Ok(()),
        })
    };
    if let Err(fault) = checked {
        return Err(AgentRefusal { fault, jti: valid_uuid7(&c.jti).then(|| c.jti.clone()) });
    }
    Ok(VerifiedAgent { claims: shape.claims, kid: shape.kid, allow: key.allow.clone(), restricted: key.restricted.clone() })
}

/// What a key named `kid` signs for `claims`: the token up to its second dot. Refuses claims that no verifier would take.
pub fn signing_input(kid: &str, claims: &AgentClaims) -> Result<String, AgentFault> {
    if !valid_kid(kid) {
        return Err(AgentFault::BadHeader);
    }
    let json = serde_json::to_vec(claims).map_err(|_| AgentFault::BadClaims)?;
    if json.len() > CLAIMS_MAX {
        return Err(AgentFault::BadClaims);
    }
    check_claims(claims)?;
    Ok(format!("{}.{}", URL_SAFE_NO_PAD.encode(format!("{HEADER_HEAD}{kid}{HEADER_TAIL}")), URL_SAFE_NO_PAD.encode(json)))
}

/// The token of a [`signing_input`] and its signature. Checks nothing: whoever mints verifies the token next.
pub fn assemble(signing_input: &str, signature: &[u8]) -> String {
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// The claims, unverified: for display, and for choosing among tokens one holds oneself.
pub fn peek(token: &str) -> Result<AgentClaims, AgentFault> {
    parse(token).map(|shape| shape.claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mldsa::MlDsa65Key;
    use crate::agent_lists::RevokedEntry;
    use crate::test_keys::{key_seed, test_mldsa_key};
    use ai_env_source::scope::{DbEntry, LogsEntry, UrlEntry};
    use ai_env_source::SourceKind;

    thread_local! {
        /// `verify_once`'s calls on this thread.
        pub(super) static VERIFIES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    const NOW: u64 = 1_800_000_000;
    const RELAY: &str = "relay-test";
    const JTI: &str = "0199a1b2-0000-7000-8000-000000000001";
    const JTI_2: &str = "0199a1b2-0000-7000-8000-000000000002";

    fn scope() -> Scope {
        Scope { db: vec![DbEntry { source: "shop-*".into(), ops: vec!["query".into()], tables: None }], ..Scope::default() }
    }

    fn claims() -> AgentClaims {
        AgentClaims { iss: "mac".into(), sub: "research".into(), aud: RELAY.into(), iat: NOW, exp: NOW + 3_600, ttl: 3_600, jti: JTI.into(), scope: scope() }
    }

    fn ring_key(n: u8) -> RingKey {
        let key = test_mldsa_key(n).public_key().clone();
        RingKey { iss: "mac".into(), kid: key.kid(), key, not_after: NOW + 90 * 86_400, allow: Some(vec!["*/*".into()]), restricted: vec![] }
    }

    fn header(kid: &str) -> String {
        format!("{HEADER_HEAD}{kid}{HEADER_TAIL}")
    }

    /// A token of any header and claims bytes under `key`'s signature.
    fn forge(key: &MlDsa65Key, header: &str, claims: &[u8]) -> String {
        let input = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(claims));
        let signature = key.sign(input.as_bytes()).expect("signs");
        assemble(&input, &signature)
    }

    fn token_of(c: &AgentClaims) -> String {
        let key = test_mldsa_key(1);
        forge(&key, &header(&key.public_key().kid()), &serde_json::to_vec(c).expect("json"))
    }

    fn json_token(json: &str) -> String {
        let key = test_mldsa_key(1);
        forge(&key, &header(&key.public_key().kid()), json.as_bytes())
    }

    /// The refusal of `token` at a relay and at a worker with keys 1 and 2, the same at both, and the count of verifies.
    fn refused(token: &str) -> (AgentFault, Option<String>, u32) {
        let ring = [ring_key(1), ring_key(2)];
        let revoked = Revoked::default();
        let ask = |trust| {
            VERIFIES.with(|n| n.set(0));
            let r = verify(token, trust, RELAY, NOW).expect_err("refused");
            (r.fault, r.jti, VERIFIES.with(std::cell::Cell::get))
        };
        let at_relay = ask(Trust::Relay { ring: &ring, revoked: &revoked });
        assert_eq!(at_relay, ask(Trust::Worker { ring: &ring }), "one answer at both");
        at_relay
    }

    fn early(token: &str, fault: AgentFault) {
        assert_eq!(refused(token), (fault, None, 0), "{fault}");
    }

    fn late(token: &str, fault: AgentFault) {
        assert_eq!(refused(token), (fault, Some(JTI.to_string()), 1), "{fault}");
    }

    /// J-T310: the sizes, a round trip, and what `signing_input` refuses.
    #[test]
    fn a_token_is_minted_and_verifies() {
        let key = test_mldsa_key(1);
        let kid = key.public_key().kid();
        assert_eq!((header(&kid).len(), HEADER_HEAD.len()), (96, 51));
        let input = signing_input(&kid, &claims()).expect("an input");
        let token = assemble(&input, &key.sign(input.as_bytes()).expect("signs"));
        let ring = [ring_key(1)];
        let revoked = Revoked::default();
        for trust in [Trust::Relay { ring: &ring, revoked: &revoked }, Trust::Worker { ring: &ring }] {
            VERIFIES.with(|n| n.set(0));
            let v = verify(&token, trust, RELAY, NOW).expect("verifies");
            assert_eq!((v.claims, v.kid.as_str(), VERIFIES.with(std::cell::Cell::get)), (claims(), kid.as_str(), 1));
        }
        assert_eq!(peek(&token), Ok(claims()));

        // The largest claims: 2048 bytes, a token of 7273 characters.
        let values = |n: usize, len: usize| (0..n).map(|i| format!("{i}{}", "t".repeat(len - 1))).collect::<Vec<_>>();
        let entry = |tables: Vec<String>| DbEntry { source: "a".into(), ops: vec!["b".into()], tables: Some(tables) };
        let mut big = claims();
        big.scope.db = vec![entry(values(8, 100)), entry(values(8, 100))];
        let left = CLAIMS_MAX - serde_json::to_vec(&big).expect("json").len();
        let more = left - r#","","tables":[]{"source":"a","ops":["b"]}"#.len();
        big.scope.db.push(entry(vec!["t".repeat(more.min(128))]));
        let left = CLAIMS_MAX - serde_json::to_vec(&big).expect("json").len();
        big.scope.db[2].source = "a".repeat(1 + left);
        assert_eq!(serde_json::to_vec(&big).expect("json").len(), CLAIMS_MAX);
        let input = signing_input(&kid, &big).expect("2048 bytes");
        let token = assemble(&input, &key.sign(input.as_bytes()).expect("signs"));
        assert_eq!(token.len(), 7_273);
        assert!(verify(&token, Trust::Worker { ring: &ring }, RELAY, NOW).is_ok());
        big.scope.db[2].source.push('a');
        assert_eq!(signing_input(&kid, &big), Err(AgentFault::BadClaims), "2049 bytes");

        assert_eq!(signing_input(&kid[1..], &claims()), Err(AgentFault::BadHeader));
        assert_eq!(signing_input(&kid, &AgentClaims { ttl: 60, ..claims() }), Err(AgentFault::BadLifetime));
        assert_eq!(signing_input(&kid, &AgentClaims { sub: "Research".into(), ..claims() }), Err(AgentFault::BadClaim));
    }

    /// J-T320 to J-T324: the segments.
    #[test]
    fn a_token_has_three_segments_of_their_lengths_in_one_encoding() {
        let good = token_of(&claims());
        let part = |i: usize| good.split('.').nth(i).expect("a segment").to_string();
        let (h, c, s) = (part(0), part(1), part(2));
        for bad in [
            String::new(),
            ".".into(),
            "..".into(),
            "A".repeat(TOKEN_MAX + 1),
            format!("{h}.{c}"),
            format!("{good}."),
            format!("{h}..{s}"),
            format!("{}.{c}.{s}", &h[1..]),
            format!("A{h}.{c}.{s}"),
            format!("{h}.{}.{s}", "A".repeat(CLAIMS_CHARS_MAX + 1)),
            format!("{h}.{c}.{}", &s[1..]),
            format!("{h}.{c}.{s}A"),
            format!("v1.{c}.{s}"),
        ] {
            early(&bad, AgentFault::Malformed);
        }
        for odd in ['=', '+', '/', ' ', '\u{e9}'] {
            for (i, seg) in [&h, &c, &s].into_iter().enumerate() {
                let changed = format!("{}{odd}", &seg[..seg.len() - 1]);
                let parts = [&h, &c, &s].into_iter().enumerate().map(|(j, p)| if i == j { changed.clone() } else { p.clone() }).collect::<Vec<_>>();
                early(&parts.join("."), AgentFault::Malformed);
            }
        }
        // Set trailing bits: another text of the same claims bytes.
        let with = |pad: usize| AgentClaims { sub: "a".repeat(1 + pad), ..claims() };
        let pad = (0..3).find(|p| serde_json::to_vec(&with(*p)).expect("json").len() % 3 == 1).expect("one of three lengths");
        let token = token_of(&with(pad));
        let segment = token.split('.').nth(1).expect("claims");
        let last = segment.chars().last().expect("a character");
        assert!("AQgw".contains(last), "two characters of four hold one byte: {last}");
        let changed = token.replacen(segment, &format!("{}{}", &segment[..segment.len() - 1], (last as u8 + 1) as char), 1);
        early(&changed, AgentFault::Malformed);
    }

    /// J-T325 to J-T327: the header has one form.
    #[test]
    fn any_other_header_is_refused() {
        let key = test_mldsa_key(1);
        let kid = key.public_key().kid();
        let json = serde_json::to_vec(&claims()).expect("json");
        let good = header(&kid);
        for i in (0..HEADER_HEAD.len()).chain([94, 95]) {
            let mut bytes = good.clone().into_bytes();
            bytes[i] ^= 1;
            early(&forge(&key, std::str::from_utf8(&bytes).expect("ascii"), &json), AgentFault::BadHeader);
        }
        let padded = |h: String| format!("{h:<96}");
        for bad in [
            good.replace(r#""alg":"ML-DSA-65","typ":"ai-env-agent+jwt""#, r#""typ":"ai-env-agent+jwt","alg":"ML-DSA-65""#),
            good.replace("ML-DSA-65", "ML-DSA-87"),
            good.replace("+jwt", "+JWT"),
            padded(good.replace("ML-DSA-65", "none")),
            padded(good.replace("ML-DSA-65", "EdDSA")),
            padded(good.replace("ML-DSA-65", "HS256")),
            padded(good.replace("ai-env-agent+jwt", "JWT")),
            header(&format!("+{}", &kid[1..])),
        ] {
            early(&forge(&key, &bad, &json), AgentFault::BadHeader);
        }
        early(&forge(&key, &good.replace("ML-DSA-65", "none"), &json), AgentFault::Malformed);
    }

    /// J-T328 to J-T333: the claims have one form.
    #[test]
    fn any_other_claims_text_is_refused() {
        let good = serde_json::to_string(&claims()).expect("json");
        assert!(verify(&json_token(&good), Trust::Worker { ring: &[ring_key(1)] }, RELAY, NOW).is_ok());
        let swap = |from: &str, to: &str| {
            assert_eq!(good.matches(from).count(), 1, "{from}");
            good.replace(from, to)
        };
        let mut bad = vec![
            swap(r#""iss":"mac""#, r#""iss":"mac","iss":"mac""#),
            swap(r#""ops":["query"]"#, r#""ops":["query"],"ops":["query"]"#),
            swap(r#""iss":"mac""#, r#""iss":"mac","x":1"#),
            swap(r#""ops":["query"]"#, r#""ops":["query"],"paths":["/"]"#),
            swap(r#""iss":"mac""#, r#""iss":"\u006dac""#),
            swap(r#""iss":"mac""#, r#""iss": "mac""#),
            swap(r#""iss":"mac","sub":"research""#, r#""sub":"research","iss":"mac""#),
            swap(r#""ops":["query"]"#, r#""ops":["query"],"tables":null"#),
            format!("{good}\n"),
            good.replace(r#""iat":1800000000"#, r#""iat":"1800000000""#),
            good.replace(r#""iat":1800000000"#, r#""iat":1800000000.0"#),
            good.replace(r#""iat":1800000000"#, r#""iat":-1"#),
            format!(r#"["mac","research","{RELAY}",{NOW},{},3600,"{JTI}",{}]"#, NOW + 3_600, serde_json::to_string(&scope()).expect("json")),
            "null".into(),
            "{}".into(),
        ];
        let whole: serde_json::Value = serde_json::from_str(&good).expect("json");
        for field in ["iss", "sub", "aud", "iat", "exp", "ttl", "jti", "scope"] {
            let mut less = whole.clone();
            less.as_object_mut().expect("an object").remove(field);
            bad.push(less.to_string());
        }
        for json in bad {
            assert_ne!(json, good);
            early(&json_token(&json), AgentFault::BadClaims);
        }
    }

    /// J-T334, J-T335, J-T336 to J-T338: which key, and whose signature.
    #[test]
    fn only_a_known_keys_signature_counts() {
        let good = token_of(&claims());
        for (token, fault) in [(good.as_str(), AgentFault::NotLoaded), ("x", AgentFault::Malformed)] {
            VERIFIES.with(|n| n.set(0));
            assert_eq!(verify(token, Trust::NotLoaded, RELAY, NOW), Err(AgentRefusal::new(fault)));
            assert_eq!(VERIFIES.with(std::cell::Cell::get), 0);
        }

        // An unknown key costs one verify too, against nobody's key.
        let stranger = test_mldsa_key(9);
        let json = serde_json::to_vec(&claims()).expect("json");
        assert_eq!(refused(&forge(&stranger, &header(&stranger.public_key().kid()), &json)), (AgentFault::UnknownKid, None, 1));
        VERIFIES.with(|n| n.set(0));
        assert_eq!(verify(&good, Trust::Worker { ring: &[] }, RELAY, NOW), Err(AgentRefusal::new(AgentFault::UnknownKid)));
        assert_eq!(VERIFIES.with(std::cell::Cell::get), 1);

        let (input, signature) = good.rsplit_once('.').expect("three segments");
        let raw = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
        for at in [0, raw.len() / 2, raw.len() - 1] {
            let mut bent = raw.clone();
            bent[at] ^= 1;
            assert_eq!(refused(&assemble(input, &bent)), (AgentFault::BadSignature, None, 1), "byte {at}");
        }
        let other = token_of(&AgentClaims { jti: JTI_2.into(), ..claims() });
        let claims_of = |t: &str| t.split('.').nth(1).expect("claims").to_string();
        assert_eq!(refused(&good.replace(&claims_of(&good), &claims_of(&other))), (AgentFault::BadSignature, None, 1), "another token's claims");
        assert_eq!(refused(&forge(&test_mldsa_key(2), &header(&ring_key(1).kid), &json)), (AgentFault::BadSignature, None, 1), "a known kid, another key");
        assert_ne!(key_seed(1), key_seed(2));
    }

    /// J-T340, J-T341: the relay's list of revoked tokens and keys.
    #[test]
    fn a_revoked_token_or_key_is_refused_at_the_relay() {
        let ring = [ring_key(1), ring_key(2)];
        let token = token_of(&claims());
        let ask = |token: &str, entry: RevokedEntry| {
            let revoked = Revoked::new(&[entry]);
            verify(token, Trust::Relay { ring: &ring, revoked: &revoked }, RELAY, NOW).map(|v| v.claims.jti).map_err(|r| (r.fault, r.jti))
        };
        let by_jti = |jti: &str| RevokedEntry { jti: Some(jti.into()), exp: Some(NOW + 3_600), kid: None };
        let by_kid = |kid: &str| RevokedEntry { jti: None, exp: None, kid: Some(kid.into()) };
        let revoked = Err((AgentFault::Revoked, Some(JTI.to_string())));
        assert_eq!(ask(&token, by_jti(JTI)), revoked);
        assert_eq!(ask(&token, by_kid(&ring[0].kid)), revoked);
        assert_eq!(ask(&token, by_jti(JTI_2)), Ok(JTI.to_string()));
        assert_eq!(ask(&token, by_kid(&ring[1].kid)), Ok(JTI.to_string()));
        assert!(verify(&token, Trust::Worker { ring: &ring }, RELAY, NOW).is_ok(), "a worker has no such list");
    }

    /// J-T342 to J-T350: lifetime, grammar, times, `aud`, `iss`; a refusal names the token.
    #[test]
    fn each_claim_is_held_to_its_rule() {
        let with = |change: &dyn Fn(&mut AgentClaims)| {
            let mut c = claims();
            change(&mut c);
            token_of(&c)
        };
        let ttl = |ttl: u64| with(&|c| (c.ttl, c.exp) = (ttl, c.iat + ttl));
        assert_eq!(TTLS_S, [3_600, 28_800, 86_400, 7 * 86_400]);
        for bad in [0, 3_601, 86_401, 2 * 86_400, 604_799, 604_801] {
            late(&ttl(bad), AgentFault::BadLifetime);
        }
        for good in TTLS_S {
            let ask = |now: u64| verify(&ttl(good), Trust::Worker { ring: &[ring_key(1)] }, RELAY, now).map(|_| ()).map_err(|r| r.fault);
            assert_eq!((ask(NOW), ask(NOW + good - 1), ask(NOW + good)), (Ok(()), Ok(()), Err(AgentFault::Expired)), "{good}");
        }
        late(&with(&|c| c.exp += 1), AgentFault::BadLifetime);
        late(&with(&|c| c.exp -= 1), AgentFault::BadLifetime);
        late(&with(&|c| c.iat = u64::MAX), AgentFault::BadLifetime);

        late(&with(&|c| c.iss = "Mac".into()), AgentFault::BadClaim);
        late(&with(&|c| c.sub = "a b".into()), AgentFault::BadClaim);
        late(&with(&|c| c.sub = String::new()), AgentFault::BadClaim);
        late(&with(&|c| c.aud = "Relay".into()), AgentFault::BadClaim);
        late(&with(&|c| c.scope = Scope::default()), AgentFault::BadClaim);
        late(&with(&|c| c.scope.logs = vec![LogsEntry { source: "a".into(), ops: vec!["b".into()], units: None, lookback_s: None, lines: Some(1_001) }]), AgentFault::BadClaim);
        // A `jti` out of its grammar is refused and not repeated.
        assert_eq!(refused(&with(&|c| c.jti = "0199a1b2-0000-4000-8000-000000000001".into())), (AgentFault::BadClaim, None, 1));

        let at = |iat: u64| with(&|c| (c.iat, c.exp) = (iat, iat + 3_600));
        late(&at(NOW + 301), AgentFault::NotYetValid);
        late(&at(NOW - 3_600), AgentFault::Expired);
        for good in [NOW + 300, NOW - 3_599] {
            assert!(verify(&at(good), Trust::Worker { ring: &[ring_key(1)] }, RELAY, NOW).is_ok(), "{good}");
        }
        for (end, good) in [(NOW + 3_600, true), (NOW + 3_599, false)] {
            let ring = [RingKey { not_after: end, ..ring_key(1) }];
            let got = verify(&token_of(&claims()), Trust::Worker { ring: &ring }, RELAY, NOW).map(|_| ()).map_err(|r| r.fault);
            assert_eq!(got, if good { Ok(()) } else { Err(AgentFault::KeyExpired) });
        }
        late(&with(&|c| c.aud = "relay-other".into()), AgentFault::BadAud);
        late(&with(&|c| c.iss = "mac-2".into()), AgentFault::BadIss);
    }

    /// J-T351: with two faults the earlier check answers.
    #[test]
    fn the_first_fault_answers() {
        let ring = [ring_key(1)];
        let ask = |c: &AgentClaims, revoked: &[RevokedEntry], ring: &[RingKey]| {
            let revoked = Revoked::new(revoked);
            verify(&token_of(c), Trust::Relay { ring, revoked: &revoked }, RELAY, NOW).expect_err("refused").fault
        };
        let denied = [RevokedEntry { jti: Some(JTI.into()), exp: Some(0), kid: None }];
        assert_eq!(ask(&AgentClaims { ttl: 1, ..claims() }, &denied, &[]), AgentFault::UnknownKid);
        assert_eq!(ask(&AgentClaims { ttl: 1, ..claims() }, &denied, &ring), AgentFault::Revoked);
        assert_eq!(ask(&AgentClaims { ttl: 1, iss: "Mac".into(), ..claims() }, &[], &ring), AgentFault::BadLifetime);
        let late = AgentClaims { iat: NOW - 3_600, exp: NOW, ..claims() };
        assert_eq!(ask(&AgentClaims { sub: "A".into(), ..late.clone() }, &[], &ring), AgentFault::BadClaim);
        let short = [RingKey { not_after: NOW - 1, ..ring_key(1) }];
        assert_eq!(ask(&late, &[], &short), AgentFault::Expired);
        assert_eq!(ask(&AgentClaims { aud: "other".into(), ..claims() }, &[], &short), AgentFault::KeyExpired);
        assert_eq!(ask(&AgentClaims { aud: "other".into(), iss: "other".into(), ..claims() }, &[], &ring), AgentFault::BadAud);
    }

    /// J-T311: the scope, the key's ceiling and its restricted rules.
    #[test]
    fn a_verified_token_answers_for_its_scope_within_its_keys_ceiling() {
        let mut c = claims();
        c.scope.url = vec![UrlEntry { source: "prices".into(), ops: vec!["*".into()], paths: None }];
        let token = token_of(&c);
        let (sql, http) = (SourceKind::Sql.wire(), SourceKind::HttpApi.wire());
        let relay = |allow: Option<Vec<String>>| {
            let ring = [RingKey { allow, restricted: vec!["shop-prod/*".into()], ..ring_key(1) }];
            verify(&token, Trust::Relay { ring: &ring, revoked: &Revoked::default() }, RELAY, NOW).expect("verifies")
        };
        let v = relay(Some(vec!["shop-*/*".into()]));
        assert!(v.names("shop-db", "query") && !v.names("shop-db", "exec") && !v.names("prices", "get"), "the ceiling leaves out prices");
        assert_eq!((v.grant(sql, false, "shop-db", "query"), v.grant(http, false, "prices", "get")), (Some(Narrow::default()), None));
        assert!(v.needs_approval("shop-prod", "query") && !v.needs_approval("shop-db", "query"));
        let none = relay(Some(vec![]));
        assert!(!none.names("shop-db", "query"), "a ceiling with no rule reaches nothing");
        let free = relay(None);
        assert!(free.names("prices", "get") && free.grant(http, false, "prices", "get").is_some());
    }
}
