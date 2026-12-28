//! The messenger token: a JWT that the owner signs on the Mac with a Secure Enclave key, one for each agent. It says who
//! its holder is and whom it may write to, and it is the only key to the messenger's port.
//!
//! It has the agent token's form (`ai_env_worker::agent_jwt`) and is signed by the same key:
//! `b64url(header).b64url(claims).b64url(signature)`, ML-DSA-65 over the ASCII bytes before the second dot, one byte form
//! each of header and claims. The header's `typ` keeps the two kinds apart: a messenger token opens no data source, and an
//! agent token sends no message.

use ai_env_source::wire::ML_DSA_65_SIGNATURE_LEN;
use ai_env_worker::agent_jwt::{Revoked, RingKey};
use ai_env_worker::globs::{valid_id, valid_kid, valid_relay_id, valid_uuid7};
use ai_env_worker::mldsa::{self, MlDsa65Public};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::limits::{CLOCK_SKEW_S, PER_HOUR_MAX, TOKEN_TTL_S, TO_MAX};
use crate::names::valid_name;
use crate::wire::Code;

/// The longest text the Mac's signing program takes (tools/agent-signer).
pub const SIGNING_INPUT_MAX: usize = 2_860;
/// The longest claims JSON. 64 names of 24 characters fit beside an `iss` and a relay id of 32.
pub const CLAIMS_MAX: usize = 2_048;
/// The longest token.
pub const TOKEN_MAX: usize = HEADER_CHARS + 1 + CLAIMS_CHARS_MAX + 1 + SIGNATURE_CHARS;

/// The header around its `kid`.
const HEADER_HEAD: &str = r#"{"alg":"ML-DSA-65","typ":"ai-env-msg+jwt","kid":""#;
const HEADER_TAIL: &str = r#""}"#;
/// A `kid`'s characters.
const KID_CHARS: usize = 43;
/// What follows the relay's id in `aud`.
const AUD_TAIL: &str = "/messenger";
/// The segments' lengths in characters.
const HEADER_CHARS: usize = encoded(HEADER_HEAD.len() + KID_CHARS + HEADER_TAIL.len());
const CLAIMS_CHARS_MAX: usize = encoded(CLAIMS_MAX);
const SIGNATURE_CHARS: usize = encoded(ML_DSA_65_SIGNATURE_LEN);
const _: () = assert!(HEADER_CHARS + 1 + CLAIMS_CHARS_MAX <= SIGNING_INPUT_MAX);

/// The length of `bytes` bytes in unpadded base64.
const fn encoded(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

/// The claims, in the order a token holds them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    /// Who signed it: the signing key's `iss`.
    pub iss: String,
    /// The holder's name.
    pub sub: String,
    /// The messenger it is for: [`audience`] of the relay's id.
    pub aud: String,
    /// Issued at, unix seconds. Of two tokens of one name the later one counts.
    pub iat: u64,
    /// Ends at, unix seconds: `iat + ttl`.
    pub exp: u64,
    /// [`TOKEN_TTL_S`], the only lifetime.
    pub ttl: u64,
    /// The token's id, a version 7 uuid.
    pub jti: String,
    /// How many messages an hour it may send to each name in `to`: 1 to [`PER_HOUR_MAX`].
    pub per_hour: u32,
    /// The names it may write to: 1 to [`TO_MAX`], sorted, each once, never `sub`.
    pub to: Vec<String>,
}

/// Why a token was refused: for the verifier's own log. The caller hears [`code_of`] it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Not a token's shape.
    Malformed,
    /// Not the one header; an agent token has another.
    BadHeader,
    /// Not claims in their one form.
    BadClaims,
    /// No key has its `kid`.
    UnknownKid,
    /// The signature is not the key's.
    BadSignature,
    /// The token or its key is revoked.
    Revoked,
    /// `ttl` is not the one lifetime, or `exp` is not `iat + ttl`.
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

impl Fault {
    /// The word a log line holds, the same as of an agent token's fault.
    pub const fn word(self) -> &'static str {
        match self {
            Fault::Malformed => "malformed",
            Fault::BadHeader => "bad_header",
            Fault::BadClaims => "bad_claims",
            Fault::UnknownKid => "unknown_kid",
            Fault::BadSignature => "bad_signature",
            Fault::Revoked => "revoked",
            Fault::BadLifetime => "bad_lifetime",
            Fault::BadClaim => "bad_claim",
            Fault::NotYetValid => "not_yet_valid",
            Fault::Expired => "expired",
            Fault::KeyExpired => "key_expired",
            Fault::BadAud => "bad_aud",
            Fault::BadIss => "bad_iss",
        }
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.word())
    }
}

/// What the caller hears of a fault.
pub const fn code_of(fault: Fault) -> Code {
    match fault {
        Fault::Expired => Code::TokenEnded,
        Fault::Revoked => Code::TokenRevoked,
        _ => Code::TokenRefused,
    }
}

/// Whether it can only be a forgery. Every other fault can be an honest holder's old, foreign or damaged token.
pub const fn is_attack(fault: Fault) -> bool {
    matches!(fault, Fault::BadSignature)
}

/// A refusal. The name and the id are there once the signature was found good and they have their form: nobody else can
/// put a text into a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Why.
    pub fault: Fault,
    /// The holder's name.
    pub name: Option<String>,
    /// The token's id.
    pub jti: Option<String>,
}

impl Refusal {
    fn new(fault: Fault) -> Refusal {
        Refusal { fault, name: None, jti: None }
    }
}

/// A token that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Its claims.
    pub claims: Claims,
    /// Its key's id.
    pub kid: String,
}

/// The `aud` of the tokens for the messenger at the relay named `relay_id`.
pub fn audience(relay_id: &str) -> String {
    format!("{relay_id}{AUD_TAIL}")
}

/// A token's parts, its signature not checked yet.
struct Shape {
    kid: String,
    claims: Claims,
    signature: Vec<u8>,
}

/// The shape: three segments of their lengths, the header's bytes, the claims in their one form. Unpadded base64url
/// refuses `=`, `+`, `/` and set trailing bits, so a token has one text.
fn parse(token: &str) -> Result<Shape, Fault> {
    if token.len() > TOKEN_MAX || !token.is_ascii() {
        return Err(Fault::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(Fault::Malformed);
    };
    // An agent token is as well formed as this kind: its header, two characters longer, is what is wrong with it.
    if claims.is_empty() || claims.len() > CLAIMS_CHARS_MAX || signature.len() != SIGNATURE_CHARS {
        return Err(Fault::Malformed);
    }
    let bytes = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| Fault::Malformed);
    let (header, json, signature) = (bytes(header)?, bytes(claims)?, bytes(signature)?);
    let kid = std::str::from_utf8(&header).ok().and_then(|h| h.strip_prefix(HEADER_HEAD)?.strip_suffix(HEADER_TAIL)).filter(|kid| valid_kid(kid)).ok_or(Fault::BadHeader)?;
    let claims: Claims = serde_json::from_slice(&json).map_err(|_| Fault::BadClaims)?;
    if serde_json::to_vec(&claims).map_err(|_| Fault::BadClaims)? != json {
        return Err(Fault::BadClaims);
    }
    Ok(Shape { kid: kid.to_string(), claims, signature })
}

/// The lifetime, then every grammar.
fn check_claims(c: &Claims) -> Result<(), Fault> {
    if c.ttl != TOKEN_TTL_S || c.iat.checked_add(c.ttl) != Some(c.exp) {
        return Err(Fault::BadLifetime);
    }
    let aud = c.aud.strip_suffix(AUD_TAIL).is_some_and(valid_relay_id);
    let sorted = c.to.windows(2).all(|two| two[0] < two[1]);
    let to = (1..=TO_MAX).contains(&c.to.len()) && sorted && c.to.iter().all(|name| valid_name(name) && *name != c.sub);
    if !valid_id(&c.iss) || !valid_name(&c.sub) || !aud || !valid_uuid7(&c.jti) || !(1..=PER_HOUR_MAX).contains(&c.per_hour) || !to {
        return Err(Fault::BadClaim);
    }
    Ok(())
}

/// The one ML-DSA verify of a token; the unit tests count the calls.
fn verify_once(key: &MlDsa65Public, input: &[u8], signature: &[u8]) -> bool {
    #[cfg(test)]
    tests::VERIFIES.with(|n| n.set(n.get() + 1));
    key.verify(input, signature)
}

/// Verifies `token` for the messenger at the relay named `relay_id`, stopping at the first fault, in this order: the shape,
/// the header, the claims' form; one signature check, against nobody's key when no key has the token's `kid`, so that the
/// time says nothing of which there are; revocation; the claims; the times; `aud` and `iss`. Of a key, [`RingKey::allow`]
/// and [`RingKey::restricted`] mean nothing here: they are about data sources. Whether the name is blocked, or has a newer
/// token, the relay asks next.
pub fn verify(token: &str, ring: &[RingKey], revoked: &Revoked, relay_id: &str, now: u64) -> Result<Verified, Refusal> {
    let shape = parse(token).map_err(Refusal::new)?;
    let key = ring.iter().find(|k| k.kid == shape.kid);
    let input = token.rsplit_once('.').map_or("", |(input, _)| input);
    let asked = match key {
        Some(k) => &k.key,
        None => mldsa::decoy(),
    };
    let good = verify_once(asked, input.as_bytes(), &shape.signature);
    let Some(key) = key else { return Err(Refusal::new(Fault::UnknownKid)) };
    if !good {
        return Err(Refusal::new(Fault::BadSignature));
    }
    let c = &shape.claims;
    let checked = if revoked.holds(&c.jti, &shape.kid) {
        Err(Fault::Revoked)
    } else {
        check_claims(c).and_then(|()| match () {
            () if c.iat > now.saturating_add(CLOCK_SKEW_S) => Err(Fault::NotYetValid),
            () if now >= c.exp => Err(Fault::Expired),
            () if c.exp > key.not_after => Err(Fault::KeyExpired),
            () if c.aud != audience(relay_id) => Err(Fault::BadAud),
            () if c.iss != key.iss => Err(Fault::BadIss),
            () => Ok(()),
        })
    };
    if let Err(fault) = checked {
        return Err(Refusal { fault, name: valid_name(&c.sub).then(|| c.sub.clone()), jti: valid_uuid7(&c.jti).then(|| c.jti.clone()) });
    }
    Ok(Verified { claims: shape.claims, kid: shape.kid })
}

/// What a key named `kid` signs for `claims`: the token up to its second dot, at most [`SIGNING_INPUT_MAX`] characters.
/// Refuses claims that no verifier would take, and those that do not fit.
pub fn signing_input(kid: &str, claims: &Claims) -> Result<String, Fault> {
    if !valid_kid(kid) {
        return Err(Fault::BadHeader);
    }
    let json = serde_json::to_vec(claims).map_err(|_| Fault::BadClaims)?;
    if json.len() > CLAIMS_MAX {
        return Err(Fault::BadClaims);
    }
    check_claims(claims)?;
    Ok(format!("{}.{}", URL_SAFE_NO_PAD.encode(format!("{HEADER_HEAD}{kid}{HEADER_TAIL}")), URL_SAFE_NO_PAD.encode(json)))
}

/// The token of a [`signing_input`] and its signature. Checks nothing: whoever signs verifies the token next.
pub fn assemble(signing_input: &str, signature: &[u8]) -> String {
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// The claims, unverified: for display, and for a token one holds oneself.
pub fn peek(token: &str) -> Result<Claims, Fault> {
    parse(token).map(|shape| shape.claims)
}

/// Whether a token of this kind stands in `text`, whole or not: its header, whose first 64 characters are the same in every
/// one. A terminal's copy breaks a token with line ends and spaces, which a JSON string holds as `\n`, `\r` and `\t`.
pub fn looks_like(text: &str) -> bool {
    let head = URL_SAFE_NO_PAD.encode(&HEADER_HEAD[..HEADER_HEAD.len() / 3 * 3]);
    let joined = ["\\n", "\\r", "\\t"].iter().fold(text.to_string(), |text, blank| text.replace(blank, ""));
    joined.replace(char::is_whitespace, "").contains(&head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_env_source::scope::{LogsEntry, Scope};
    use ai_env_worker::agent_jwt::{self, AgentClaims, AgentFault, Trust};
    use ai_env_worker::agent_lists::RevokedEntry;
    use ai_env_worker::mldsa::MlDsa65Key;
    use std::sync::OnceLock;

    thread_local! {
        /// `verify_once`'s calls on this thread.
        pub(super) static VERIFIES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    const NOW: u64 = 1_800_000_000;
    const RELAY: &str = "relay-test";
    const JTI: &str = "0199a1b2-0000-7000-8000-000000000001";
    const JTI_2: &str = "0199a1b2-0000-7000-8000-000000000002";

    /// This process's test key number `n`, 0 to 2, drawn at its first use.
    fn key(n: usize) -> &'static MlDsa65Key {
        static KEYS: [OnceLock<MlDsa65Key>; 3] = [const { OnceLock::new() }; 3];
        KEYS[n].get_or_init(|| MlDsa65Key::generate().expect("a key"))
    }

    fn ring_key(n: usize) -> RingKey {
        let public = key(n).public_key().clone();
        // A ceiling that reaches no data source, which is nothing to the messenger.
        RingKey { iss: "mac".into(), kid: public.kid(), key: public, not_after: NOW + 90 * 86_400, allow: Some(vec![]), restricted: vec!["*/*".into()] }
    }

    fn claims() -> Claims {
        let to = ["gemini-1", "lead", "vm-2"].map(String::from).to_vec();
        Claims { iss: "mac".into(), sub: "vm-1".into(), aud: audience(RELAY), iat: NOW, exp: NOW + TOKEN_TTL_S, ttl: TOKEN_TTL_S, jti: JTI.into(), per_hour: 60, to }
    }

    fn with(change: impl FnOnce(&mut Claims)) -> Claims {
        let mut c = claims();
        change(&mut c);
        c
    }

    fn header(kid: &str) -> String {
        format!("{HEADER_HEAD}{kid}{HEADER_TAIL}")
    }

    /// A token of any header and claims bytes under key `n`'s signature.
    fn forge(n: usize, header: &str, claims: &[u8]) -> String {
        let input = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(claims));
        assemble(&input, &key(n).sign(input.as_bytes()).expect("signs"))
    }

    fn json_token(json: &str) -> String {
        forge(0, &header(&key(0).public_key().kid()), json.as_bytes())
    }

    fn token_of(c: &Claims) -> String {
        json_token(&serde_json::to_string(c).expect("json"))
    }

    fn ask(token: &str) -> Result<Verified, Refusal> {
        verify(token, &[ring_key(0), ring_key(1)], &Revoked::default(), RELAY, NOW)
    }

    /// The refusal of `token`, and how many signatures it took.
    fn refused(token: &str) -> (Refusal, u32) {
        VERIFIES.with(|n| n.set(0));
        (ask(token).expect_err("refused"), VERIFIES.with(std::cell::Cell::get))
    }

    /// Refused before a signature was looked at.
    fn early(token: &str, fault: Fault) {
        assert_eq!(refused(token), (Refusal::new(fault), 0), "{fault}");
    }

    /// Refused after a good signature, so the refusal names the holder and the token.
    fn late(c: &Claims, fault: Fault) {
        let named = Refusal { fault, name: Some("vm-1".into()), jti: Some(JTI.into()) };
        assert_eq!(refused(&token_of(c)), (named, 1), "{fault}: {c:?}");
    }

    #[test]
    fn a_token_is_signed_and_verifies() {
        let kid = key(0).public_key().kid();
        let input = signing_input(&kid, &claims()).expect("an input");
        let token = assemble(&input, &key(0).sign(input.as_bytes()).expect("signs"));
        assert_eq!(ask(&token), Ok(Verified { claims: claims(), kid: kid.clone() }));
        assert_eq!(peek(&token), Ok(claims()));
        assert_eq!(claims().aud, "relay-test/messenger");

        // The claims' order and names are the token's one form.
        let order = ["iss", "sub", "aud", "iat", "exp", "ttl", "jti", "per_hour", "to"];
        let json = serde_json::to_string(&claims()).expect("json");
        let places: Vec<_> = order.iter().map(|name| json.find(&format!("\"{name}\":")).expect("a claim")).collect();
        assert!(places.is_sorted(), "{json}");

        assert_eq!(signing_input(&kid[1..], &claims()), Err(Fault::BadHeader));
        assert_eq!(signing_input(&kid, &with(|c| c.ttl = 3_600)), Err(Fault::BadLifetime));
        assert_eq!(signing_input(&kid, &with(|c| c.sub = "Lead".into())), Err(Fault::BadClaim));
    }

    /// The most and the longest names there are, beside the longest `iss` and relay id: every token that its rules allow
    /// fits the program that signs it.
    #[test]
    fn sixty_four_long_names_fit_the_signer() {
        let kid = key(0).public_key().kid();
        let to: Vec<String> = (0..TO_MAX).map(|i| format!("{}-{i:02}", "a".repeat(21))).collect();
        for id in [32, 64] {
            let (iss, relay) = ("m".repeat(id), "r".repeat(id));
            let big = Claims { iss: iss.clone(), sub: "s".repeat(24), aud: audience(&relay), per_hour: PER_HOUR_MAX, to: to.clone(), ..claims() };
            let input = signing_input(&kid, &big).expect("fits");
            assert!(input.len() <= SIGNING_INPUT_MAX, "{}", input.len());
            let token = assemble(&input, &key(0).sign(input.as_bytes()).expect("signs"));
            assert!(token.len() <= TOKEN_MAX, "{}", token.len());
            let ring = [RingKey { iss, ..ring_key(0) }];
            assert_eq!(verify(&token, &ring, &Revoked::default(), &relay, NOW).map(|v| v.claims), Ok(big));
        }
        assert_eq!((HEADER_CHARS, CLAIMS_CHARS_MAX, SIGNATURE_CHARS, TOKEN_MAX), (126, 2_731, 4_412, 7_271));

        // What is over a limit is refused before anybody is asked to sign it, and by the verifier.
        let many = with(|c| c.to = (0..200).map(|i| format!("agent-{i:03}")).collect());
        assert_eq!(signing_input(&kid, &many), Err(Fault::BadClaims));
        early(&token_of(&many), Fault::Malformed);
        early(&"A".repeat(TOKEN_MAX + 1), Fault::Malformed);
    }

    /// One key signs both kinds: only the header tells them apart, at both verifiers.
    #[test]
    fn neither_verifier_takes_the_other_kind() {
        let kid = key(0).public_key().kid();
        let scope = Scope { logs: vec![LogsEntry { source: "a".into(), ops: vec!["b".into()], units: None, lookback_s: None, lines: None }], ..Scope::default() };
        let agent = AgentClaims { iss: "mac".into(), sub: "vm-1".into(), aud: RELAY.into(), iat: NOW, exp: NOW + 3_600, ttl: 3_600, jti: JTI.into(), scope };
        let input = agent_jwt::signing_input(&kid, &agent).expect("an agent token");
        let agent_token = agent_jwt::assemble(&input, &key(0).sign(input.as_bytes()).expect("signs"));
        let (ring, revoked) = ([RingKey { allow: None, ..ring_key(0) }], Revoked::default());
        let agents = |token: &str| agent_jwt::verify(token, Trust::Relay { ring: &ring, revoked: &revoked }, RELAY, NOW).map(|v| v.claims).map_err(|r| r.fault);
        assert_eq!(agents(&agent_token), Ok(agent.clone()));
        early(&agent_token, Fault::BadHeader);
        assert!(!looks_like(&agent_token) && peek(&agent_token).is_err());

        let token = token_of(&claims());
        assert!(ask(&token).is_ok() && looks_like(&token));
        assert_eq!(agents(&token), Err(AgentFault::Malformed), "a shorter header");
        // Nor under the other kind's header: each knows its own claims alone.
        early(&forge(0, &header(&kid), &serde_json::to_vec(&agent).expect("json")), Fault::BadClaims);
        let agents_header = header(&kid).replace("ai-env-msg", "ai-env-agent");
        assert_eq!(agents(&forge(0, &agents_header, &serde_json::to_vec(&claims()).expect("json"))), Err(AgentFault::BadClaims));
    }

    #[test]
    fn a_token_has_three_segments_in_one_encoding() {
        let good = token_of(&claims());
        let part = |i: usize| good.split('.').nth(i).expect("a segment").to_string();
        let (h, c, s) = (part(0), part(1), part(2));
        assert_eq!((h.len(), s.len()), (HEADER_CHARS, SIGNATURE_CHARS));
        for bad in [
            String::new(),
            "..".into(),
            format!("{h}.{c}"),
            format!("{good}."),
            format!("{h}..{s}"),
            format!("{h}.{}.{s}", "A".repeat(CLAIMS_CHARS_MAX + 1)),
            format!("{h}.{c}.{}", &s[1..]),
            format!("{h}.{c}.{s}A"),
            format!(" {good}"),
        ] {
            early(&bad, Fault::Malformed);
        }
        for odd in ['=', '+', '/', ' ', '\u{e9}'] {
            for i in 0..3 {
                let mut parts = [h.clone(), c.clone(), s.clone()];
                parts[i].pop();
                parts[i].push(odd);
                early(&parts.join("."), Fault::Malformed);
            }
        }
        // Set trailing bits: another text of the same signature. 3309 bytes leave none over, a header of 94 leaves four.
        let last = h.chars().last().expect("a character");
        early(&good.replacen(&h, &format!("{}{}", &h[..h.len() - 1], (last as u8 + 1) as char), 1), Fault::Malformed);
    }

    #[test]
    fn any_other_header_is_refused() {
        let kid = key(0).public_key().kid();
        let json = serde_json::to_vec(&claims()).expect("json");
        let good = header(&kid);
        for i in (0..HEADER_HEAD.len()).chain([good.len() - 2, good.len() - 1]) {
            let mut bytes = good.clone().into_bytes();
            bytes[i] ^= 1;
            early(&forge(0, std::str::from_utf8(&bytes).expect("ascii"), &json), Fault::BadHeader);
        }
        for bad in [
            good.replace(r#""alg":"ML-DSA-65","typ":"ai-env-msg+jwt""#, r#""typ":"ai-env-msg+jwt","alg":"ML-DSA-65""#),
            good.replace("ML-DSA-65", "none"),
            good.replace("ML-DSA-65", "HS256"),
            good.replace("ai-env-msg+jwt", "JWT"),
            good.replace(r#""}"#, r#"","x":1}"#),
            format!("{good} "),
            header(&format!("+{}", &kid[1..])),
            header(&kid[1..]),
        ] {
            early(&forge(0, &bad, &json), Fault::BadHeader);
        }
    }

    #[test]
    fn any_other_claims_text_is_refused() {
        let good = serde_json::to_string(&claims()).expect("json");
        assert!(ask(&json_token(&good)).is_ok());
        let swap = |from: &str, to: &str| {
            assert_eq!(good.matches(from).count(), 1, "{from}");
            good.replace(from, to)
        };
        let mut bad = vec![
            swap(r#""iss":"mac""#, r#""iss":"mac","iss":"mac""#),
            swap(r#""iss":"mac""#, r#""iss":"mac","x":1"#),
            swap(r#""iss":"mac""#, r#""iss":"\u006dac""#),
            swap(r#""iss":"mac""#, r#""iss": "mac""#),
            swap(r#""iss":"mac","sub":"vm-1""#, r#""sub":"vm-1","iss":"mac""#),
            swap(r#""per_hour":60"#, r#""per_hour":60.0"#),
            swap(r#""per_hour":60"#, r#""per_hour":null"#),
            swap(r#""per_hour":60"#, r#""per_hour":4294967356"#),
            swap(r#""iat":1800000000"#, r#""iat":"1800000000""#),
            format!("{good}\n"),
            "null".into(),
            "{}".into(),
        ];
        let whole: serde_json::Value = serde_json::from_str(&good).expect("json");
        for field in ["iss", "sub", "aud", "iat", "exp", "ttl", "jti", "per_hour", "to"] {
            let mut less = whole.clone();
            less.as_object_mut().expect("an object").remove(field);
            bad.push(less.to_string());
        }
        for json in bad {
            assert_ne!(json, good);
            early(&json_token(&json), Fault::BadClaims);
        }
    }

    #[test]
    fn only_a_known_keys_signature_counts() {
        let json = serde_json::to_vec(&claims()).expect("json");
        // An unknown key costs one verify too, against nobody's key.
        assert_eq!(refused(&forge(2, &header(&key(2).public_key().kid()), &json)), (Refusal::new(Fault::UnknownKid), 1));
        let good = token_of(&claims());
        VERIFIES.with(|n| n.set(0));
        assert_eq!(verify(&good, &[], &Revoked::default(), RELAY, NOW), Err(Refusal::new(Fault::UnknownKid)));
        assert_eq!(VERIFIES.with(std::cell::Cell::get), 1);

        let forged = (Refusal::new(Fault::BadSignature), 1);
        let (input, signature) = good.rsplit_once('.').expect("three segments");
        let mut bent = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
        bent[7] ^= 1;
        assert_eq!(refused(&assemble(input, &bent)), forged);
        let claims_of = |t: &str| t.split('.').nth(1).expect("claims").to_string();
        let other = token_of(&with(|c| c.to = vec!["lead".into()]));
        assert_eq!(refused(&good.replace(&claims_of(&good), &claims_of(&other))), forged, "another token's claims");
        assert_eq!(refused(&forge(1, &header(&key(0).public_key().kid()), &json)), forged, "a known kid, another key");
    }

    #[test]
    fn a_revoked_token_or_key_is_refused() {
        let ring = [ring_key(0), ring_key(1)];
        let token = token_of(&claims());
        let ask = |entry: RevokedEntry| verify(&token, &ring, &Revoked::new(&[entry]), RELAY, NOW).map(|v| v.claims.jti);
        let by_jti = |jti: &str| RevokedEntry { jti: Some(jti.into()), exp: Some(NOW), kid: None };
        let by_kid = |kid: &str| RevokedEntry { jti: None, exp: None, kid: Some(kid.into()) };
        let revoked = Err(Refusal { fault: Fault::Revoked, name: Some("vm-1".into()), jti: Some(JTI.into()) });
        assert_eq!((ask(by_jti(JTI)), ask(by_kid(&ring[0].kid))), (revoked.clone(), revoked));
        assert_eq!((ask(by_jti(JTI_2)), ask(by_kid(&ring[1].kid))), (Ok(JTI.to_string()), Ok(JTI.to_string())));
    }

    #[test]
    fn each_claim_is_held_to_its_rule() {
        for ttl in [0, 86_400, TOKEN_TTL_S - 1, TOKEN_TTL_S + 1] {
            late(&with(|c| (c.ttl, c.exp) = (ttl, c.iat + ttl)), Fault::BadLifetime);
        }
        late(&with(|c| c.exp += 1), Fault::BadLifetime);
        late(&with(|c| c.exp -= 1), Fault::BadLifetime);
        late(&with(|c| c.iat = u64::MAX), Fault::BadLifetime);

        type Change = fn(&mut Claims);
        let bad: [Change; 14] = [
            |c| c.iss = "Mac".into(),
            |c| c.aud = RELAY.into(),
            |c| c.aud = AUD_TAIL.into(),
            |c| c.aud = "Relay/messenger".into(),
            |c| c.per_hour = 0,
            |c| c.per_hour = PER_HOUR_MAX + 1,
            |c| c.to = vec![],
            |c| c.to = (0..=TO_MAX).map(|i| format!("a-{i:02}")).collect(),
            |c| c.to = vec!["Lead".into()],
            |c| c.to = vec!["off".into()],
            |c| c.to = vec!["vm-*".into()],
            |c| c.to = vec!["lead".into(), "gemini-1".into()],
            |c| c.to = vec!["lead".into(), "lead".into()],
            |c| c.to = vec!["lead".into(), "vm-1".into()],
        ];
        for change in bad {
            late(&with(change), Fault::BadClaim);
        }
        for per_hour in [1, PER_HOUR_MAX] {
            assert!(ask(&token_of(&with(|c| c.per_hour = per_hour))).is_ok(), "{per_hour}");
        }
        // A name or an id out of its grammar is refused and not repeated.
        let (no_name, no_id) = (with(|c| c.sub = "vm 1".into()), with(|c| c.jti = "0199a1b2-0000-4000-8000-000000000001".into()));
        assert_eq!(refused(&token_of(&no_name)).0, Refusal { fault: Fault::BadClaim, name: None, jti: Some(JTI.into()) });
        assert_eq!(refused(&token_of(&no_id)).0, Refusal { fault: Fault::BadClaim, name: Some("vm-1".into()), jti: None });

        let at = |iat: u64| with(|c| (c.iat, c.exp) = (iat, iat + TOKEN_TTL_S));
        late(&at(NOW + CLOCK_SKEW_S + 1), Fault::NotYetValid);
        late(&at(NOW - TOKEN_TTL_S), Fault::Expired);
        for good in [NOW + CLOCK_SKEW_S, NOW - TOKEN_TTL_S + 1] {
            assert!(ask(&token_of(&at(good))).is_ok(), "{good}");
        }
        for (end, good) in [(claims().exp, Ok(())), (claims().exp - 1, Err(Fault::KeyExpired))] {
            let ring = [RingKey { not_after: end, ..ring_key(0) }];
            assert_eq!(verify(&token_of(&claims()), &ring, &Revoked::default(), RELAY, NOW).map(|_| ()).map_err(|r| r.fault), good);
        }
        late(&with(|c| c.aud = audience("relay-other")), Fault::BadAud);
        late(&with(|c| c.iss = "mac-2".into()), Fault::BadIss);
    }

    #[test]
    fn the_first_fault_answers() {
        let ask = |c: &Claims, ring: &[RingKey], revoked: &[RevokedEntry]| verify(&token_of(c), ring, &Revoked::new(revoked), RELAY, NOW).expect_err("refused").fault;
        let denied = [RevokedEntry { jti: Some(JTI.into()), exp: Some(0), kid: None }];
        let bad = with(|c| (c.ttl, c.sub) = (1, "A".into()));
        assert_eq!(ask(&bad, &[], &denied), Fault::UnknownKid);
        assert_eq!(ask(&bad, &[ring_key(0)], &denied), Fault::Revoked);
        assert_eq!(ask(&bad, &[ring_key(0)], &[]), Fault::BadLifetime);
        let short = [RingKey { not_after: NOW - 1, ..ring_key(0) }];
        let old = with(|c| (c.iat, c.exp, c.aud) = (NOW - TOKEN_TTL_S, NOW, audience("other")));
        assert_eq!(ask(&old, &short, &[]), Fault::Expired);
        assert_eq!(ask(&with(|c| c.aud = audience("other")), &short, &[]), Fault::KeyExpired);
        assert_eq!(ask(&with(|c| (c.aud, c.iss) = (audience("other"), "other".into())), &[ring_key(0)], &[]), Fault::BadAud);
    }

    const FAULTS: [Fault; 13] = [
        Fault::Malformed,
        Fault::BadHeader,
        Fault::BadClaims,
        Fault::UnknownKid,
        Fault::BadSignature,
        Fault::Revoked,
        Fault::BadLifetime,
        Fault::BadClaim,
        Fault::NotYetValid,
        Fault::Expired,
        Fault::KeyExpired,
        Fault::BadAud,
        Fault::BadIss,
    ];

    /// The caller learns of an end and of a revocation, which only a real token can have, and of nothing else.
    #[test]
    fn a_fault_has_a_word_for_the_log_and_a_code_for_the_caller() {
        for (i, fault) in FAULTS.into_iter().enumerate() {
            assert!(FAULTS[..i].iter().all(|other| other.word() != fault.word()), "{fault}");
            let code = match fault {
                Fault::Expired => Code::TokenEnded,
                Fault::Revoked => Code::TokenRevoked,
                _ => Code::TokenRefused,
            };
            assert_eq!((code_of(fault), code_of(fault).status()), (code, 401), "{fault}");
            assert_eq!(is_attack(fault), fault == Fault::BadSignature, "{fault}");
        }
    }

    /// Whole, cut, broken by a terminal, and inside a JSON string; not its public parts, and no other JWT.
    #[test]
    fn a_pasted_token_is_seen() {
        let token = token_of(&claims());
        assert!(token.starts_with("eyJ"));
        let lines = |end: &str| token.as_bytes().chunks(40).map(|l| String::from_utf8_lossy(l).into_owned()).collect::<Vec<_>>().join(end);
        for text in [token.clone(), format!("use this: '{token}', please"), token[..200].to_string(), lines("\n"), lines("\r\n  "), lines("\\n"), lines("\\r\\n\\t")] {
            assert!(looks_like(&text), "{text}");
        }
        let kid = key(0).public_key().kid();
        for text in ["", "ai-env-msg+jwt", &kid, &header(&kid), &token[30..], &format!("{}.{}", URL_SAFE_NO_PAD.encode(r#"{"alg":"ML-DSA-65"}"#), &token[HEADER_CHARS + 1..])] {
            assert!(!looks_like(text), "{text}");
        }
    }
}
