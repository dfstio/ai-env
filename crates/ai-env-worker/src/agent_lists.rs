//! What verifies agent tokens (`agent_jwt`), as three compact JSON arrays: the relay's published key (`agent-key`) and its
//! revoked tokens and keys (`agent-revoked`), each one SSM String parameter beside `policy`'s lists, and a worker's ring
//! file, which holds the public halves of the owner's keys on the worker's own host.

use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::agent_jwt::RingKey;
use crate::globs::{valid_id, valid_kid, valid_rule, valid_uuid7};
use crate::mldsa::MlDsa65Public;
use crate::policy::{parse_capped, render_capped, unix_of, PolicyError, PARAMETER_MAX, RULES_MAX};

/// The relay's agent key.
pub const AGENT_KEY: &str = "/ai-env/relay/agent-key";
/// What the owner took back.
pub const AGENT_REVOKED: &str = "/ai-env/relay/agent-revoked";
/// The most entries of `agent-key`: one Mac mints a relay's agent tokens, and a second key does not fit a parameter.
pub const AGENT_KEY_MAX: usize = 1;
/// The most entries of `agent-revoked`: what a parameter holds.
pub const REVOKED_MAX: usize = 48;
/// The most keys of a ring file: two Macs, an active and a standby key each.
pub const AGENT_RING_MAX: usize = 4;
/// The largest ring file.
pub const AGENT_RING_FILE_MAX: usize = 16_384;
/// The key the owner signs with.
pub const ACTIVE: &str = "active";
/// The key that takes over from it.
pub const STANDBY: &str = "standby";

/// One public key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKeyEntry {
    /// The issuer its tokens name: the minting Mac's `[relay].worker_id`.
    pub iss: String,
    /// Its id, [`MlDsa65Public::kid`].
    pub kid: String,
    /// The padded base64 of its 1952 bytes.
    pub public_key: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`: no token of it may end later.
    pub not_after: String,
    /// [`ACTIVE`], or in a ring file [`STANDBY`]: both verify.
    pub standing: String,
    /// The relay's: the `<source-glob>/<op-glob>` rules its tokens are held to, 1 to 32, sorted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<String>>,
    /// The relay's: the rules of restricted sources, which need the chat's approval too, at most 32, sorted. The relay takes
    /// no key without the list, so a writer that forgets it opens nothing; an empty one says that no source needs approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restricted: Option<Vec<String>>,
}

impl AgentKeyEntry {
    /// `not_after` in unix seconds (0, never in force, if it does not parse).
    pub fn not_after_unix(&self) -> u64 {
        unix_of(&self.not_after).unwrap_or(0)
    }
}

/// One revoked token, or one revoked key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedEntry {
    /// A token's id, with its `exp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// When the token ends by itself, unix seconds: a writer drops the entry after that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
    /// A key's id, alone: every token of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// The revoked list as a verifier asks it. An entry whose `exp` passed still counts.
#[derive(Debug, Clone, Default)]
pub struct Revoked {
    jtis: HashSet<String>,
    kids: HashSet<String>,
}

impl Revoked {
    /// Of a checked list.
    pub fn new(list: &[RevokedEntry]) -> Revoked {
        Revoked { jtis: list.iter().filter_map(|e| e.jti.clone()).collect(), kids: list.iter().filter_map(|e| e.kid.clone()).collect() }
    }

    /// Whether the token `jti` or its key `kid` is revoked.
    pub fn holds(&self, jti: &str, kid: &str) -> bool {
        self.jtis.contains(jti) || self.kids.contains(kid)
    }
}

/// The two places a key entry stands in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// `agent-key`: active, with its rules.
    Relay,
    /// A worker's ring file: active or standby, without rules.
    Ring,
}

const KEY_LIST: &str = "agent-key";
const RING_LIST: &str = "agent-ring";
const REVOKED_LIST: &str = "agent-revoked";

/// The relay's agent key: no entry or one.
pub fn parse_agent_key(json: &str) -> Result<Vec<AgentKeyEntry>, PolicyError> {
    let list = parse_capped(KEY_LIST, json, PARAMETER_MAX, AGENT_KEY_MAX)?;
    check_keys(Place::Relay, &list)?;
    Ok(list)
}

/// Its rules sorted, compact.
pub fn render_agent_key(list: &[AgentKeyEntry]) -> Result<String, PolicyError> {
    if list.len() > AGENT_KEY_MAX {
        return Err(PolicyError::new(format!("{KEY_LIST}: {} entries, over {AGENT_KEY_MAX}", list.len())));
    }
    check_keys(Place::Relay, list)?;
    let mut sorted = list.to_vec();
    for rules in sorted.iter_mut().flat_map(|e| [&mut e.allow, &mut e.restricted]).flatten() {
        rules.sort();
    }
    render_capped(KEY_LIST, &sorted, PARAMETER_MAX)
}

/// A worker's ring file: 1 to 4 keys.
pub fn parse_agent_ring(json: &str) -> Result<Vec<AgentKeyEntry>, PolicyError> {
    let list = parse_capped(RING_LIST, json, AGENT_RING_FILE_MAX, AGENT_RING_MAX)?;
    check_ring(&list)?;
    Ok(list)
}

/// Sorted by `iss`, `standing` and `kid`, compact.
pub fn render_agent_ring(list: &[AgentKeyEntry]) -> Result<String, PolicyError> {
    check_ring(list)?;
    let mut sorted = list.to_vec();
    sorted.sort_by(|a, b| (&a.iss, &a.standing, &a.kid).cmp(&(&b.iss, &b.standing, &b.kid)));
    render_capped(RING_LIST, &sorted, AGENT_RING_FILE_MAX)
}

fn check_ring(list: &[AgentKeyEntry]) -> Result<(), PolicyError> {
    if list.is_empty() || list.len() > AGENT_RING_MAX {
        return Err(PolicyError::new(format!("{RING_LIST}: {} entries, not 1 to {AGENT_RING_MAX}", list.len())));
    }
    check_keys(Place::Ring, list)
}

/// The revoked tokens and keys.
pub fn parse_revoked(json: &str) -> Result<Vec<RevokedEntry>, PolicyError> {
    let list = parse_capped(REVOKED_LIST, json, PARAMETER_MAX, REVOKED_MAX)?;
    check_revoked(&list)?;
    Ok(list)
}

/// The tokens by `jti`, then the keys by `kid`, compact.
pub fn render_revoked(list: &[RevokedEntry]) -> Result<String, PolicyError> {
    check_revoked(list)?;
    let mut sorted = list.to_vec();
    sorted.sort_by(|a, b| (a.jti.is_none(), &a.jti, &a.kid).cmp(&(b.jti.is_none(), &b.jti, &b.kid)));
    render_capped(REVOKED_LIST, &sorted, PARAMETER_MAX)
}

/// The key of an entry, if `public_key` is one.
fn key_of(entry: &AgentKeyEntry) -> Option<MlDsa65Public> {
    STANDARD.decode(&entry.public_key).ok().and_then(|raw| MlDsa65Public::from_raw(&raw).ok())
}

/// Each entry in turn, then its `kid` against the ones before it. A text names the entry and the field, never a value.
fn check_keys(place: Place, list: &[AgentKeyEntry]) -> Result<(), PolicyError> {
    let name = if place == Place::Relay { KEY_LIST } else { RING_LIST };
    let mut kids = HashMap::new();
    for (i, e) in list.iter().enumerate() {
        let bad = |why: String| PolicyError::new(format!("{name}: entry {i}: {why}"));
        if !valid_id(&e.iss) {
            return Err(bad(format!("iss is not an id ({})", ai_env_source::names::NAME_RULE)));
        }
        let key = key_of(e).ok_or_else(|| bad("public_key is not the base64 of an ML-DSA-65 key's 1952 bytes".to_string()))?;
        if key.kid() != e.kid {
            return Err(bad("kid is not its key's".to_string()));
        }
        unix_of(&e.not_after).map_err(|err| bad(format!("not_after: {err}")))?;
        match place {
            Place::Relay => {
                if e.standing != ACTIVE {
                    return Err(bad(format!("standing is not {ACTIVE}")));
                }
                check_rules("allow", 1, e.allow.as_ref().ok_or_else(|| bad("no allow".to_string()))?).map_err(bad)?;
                check_rules("restricted", 0, e.restricted.as_ref().ok_or_else(|| bad("no restricted".to_string()))?).map_err(bad)?;
            }
            Place::Ring => {
                if e.standing != ACTIVE && e.standing != STANDBY {
                    return Err(bad(format!("standing is not {ACTIVE} or {STANDBY}")));
                }
                if e.allow.is_some() || e.restricted.is_some() {
                    return Err(bad("rules have no place in a worker's ring".to_string()));
                }
            }
        }
        if let Some(first) = kids.insert(e.kid.as_str(), i) {
            return Err(bad(format!("kid repeats entry {first}'s")));
        }
    }
    Ok(())
}

/// `least` to 32 rules, none twice.
fn check_rules(field: &str, least: usize, rules: &[String]) -> Result<(), String> {
    if rules.len() < least || rules.len() > RULES_MAX {
        return Err(format!("{field}: {} rules, not {least} to {RULES_MAX}", rules.len()));
    }
    for (j, rule) in rules.iter().enumerate() {
        if !valid_rule(rule) {
            return Err(format!("{field}[{j}] is not a rule (<source-glob>/<op-glob>)"));
        }
        if let Some(first) = rules[..j].iter().position(|r| r == rule) {
            return Err(format!("{field}[{j}] repeats {field}[{first}]"));
        }
    }
    Ok(())
}

fn check_revoked(list: &[RevokedEntry]) -> Result<(), PolicyError> {
    let mut seen = HashMap::new();
    for (i, e) in list.iter().enumerate() {
        let bad = |why: String| PolicyError::new(format!("{REVOKED_LIST}: entry {i}: {why}"));
        let (field, id) = match (&e.jti, e.exp, &e.kid) {
            (Some(jti), Some(_), None) if valid_uuid7(jti) => ("jti", jti),
            (Some(_), Some(_), None) => return Err(bad("jti is not a version 7 uuid".to_string())),
            (None, None, Some(kid)) if valid_kid(kid) => ("kid", kid),
            (None, None, Some(_)) => return Err(bad("kid is not a key id".to_string())),
            _ => return Err(bad("not a jti with its exp, nor a kid alone".to_string())),
        };
        if let Some(first) = seen.insert(id.as_str(), i) {
            return Err(bad(format!("{field} repeats entry {first}'s")));
        }
    }
    if list.len() > REVOKED_MAX {
        return Err(PolicyError::new(format!("{REVOKED_LIST}: {} entries, over {REVOKED_MAX}", list.len())));
    }
    Ok(())
}

/// The keys of a checked list, as `agent_jwt::verify` takes them.
pub fn ring_keys(list: &[AgentKeyEntry]) -> Result<Vec<RingKey>, PolicyError> {
    list.iter()
        .enumerate()
        .map(|(i, e)| {
            let key = key_of(e).ok_or_else(|| PolicyError::new(format!("entry {i}: public_key is not an ML-DSA-65 key")))?;
            Ok(RingKey { iss: e.iss.clone(), kid: e.kid.clone(), key, not_after: e.not_after_unix(), allow: e.allow.clone(), restricted: e.restricted.clone().unwrap_or_default() })
        })
        .collect()
}

/// The entry of a key.
pub fn key_entry(iss: &str, key: &MlDsa65Public, not_after: &str, standing: &str) -> AgentKeyEntry {
    AgentKeyEntry { iss: iss.to_string(), kid: key.kid(), public_key: STANDARD.encode(key.raw()), not_after: not_after.to_string(), standing: standing.to_string(), allow: None, restricted: None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_keys::test_mldsa_key;

    const UNTIL: &str = "2027-10-29T23:59:59Z";

    fn ring_entry(n: u8, standing: &str) -> AgentKeyEntry {
        key_entry("mac", test_mldsa_key(n).public_key(), UNTIL, standing)
    }

    fn relay_entry(rules: &[&str]) -> AgentKeyEntry {
        AgentKeyEntry { allow: Some(rules.iter().map(|r| r.to_string()).collect()), restricted: Some(vec![]), ..ring_entry(1, ACTIVE) }
    }

    fn token(n: u64) -> RevokedEntry {
        RevokedEntry { jti: Some(format!("0199a1b2-0000-7000-8000-{n:012x}")), exp: Some(1_800_000_000), kid: None }
    }

    fn key(n: u8) -> RevokedEntry {
        RevokedEntry { jti: None, exp: None, kid: Some(test_mldsa_key(n).public_key().kid()) }
    }

    /// One check on both sides: `render` and `parse` refuse a list with one text.
    fn refused<T: serde::Serialize>(list: &[T], render: fn(&[T]) -> Result<String, PolicyError>, parse: fn(&str) -> Result<Vec<T>, PolicyError>) -> String {
        let rendered = render(list).expect_err("render refuses").to_string();
        let parsed = parse(&serde_json::to_string(list).expect("json")).map(|_| ()).expect_err("parse refuses").to_string();
        assert_eq!(rendered, parsed);
        parsed
    }

    /// J-T312: the relay's key, what it needs, and its sizes.
    #[test]
    fn the_relays_key_carries_its_rules() {
        let entry = AgentKeyEntry { restricted: Some(vec!["shop-prod/*".into(), "a/b".into()]), ..relay_entry(&["shop-*/*", "prices/get"]) };
        let text = render_agent_key(std::slice::from_ref(&entry)).expect("renders");
        let back = parse_agent_key(&text).expect("parses");
        assert_eq!((back[0].allow.clone().expect("rules"), back[0].restricted.clone().expect("rules")), (vec!["prices/get".to_string(), "shop-*/*".into()], vec!["a/b".to_string(), "shop-prod/*".into()]));
        assert_eq!(render_agent_key(&back).expect("renders"), text);
        assert_eq!((parse_agent_key("[]"), render_agent_key(&[]).as_deref()), (Ok(vec![]), Ok("[]")));
        let ring = ring_keys(&back).expect("keys");
        assert_eq!((ring[0].kid.as_str(), ring[0].not_after, ring[0].restricted.len()), (entry.kid.as_str(), 1_824_854_399, 2));
        assert_eq!(&ring[0].key, test_mldsa_key(1).public_key());

        let no = |e: AgentKeyEntry| refused(&[e], render_agent_key, parse_agent_key);
        let base = || relay_entry(&["a/b"]);
        assert_eq!(no(AgentKeyEntry { iss: "Planted".into(), ..base() }), format!("agent-key: entry 0: iss is not an id ({})", ai_env_source::names::NAME_RULE));
        let not_a_key = "agent-key: entry 0: public_key is not the base64 of an ML-DSA-65 key's 1952 bytes";
        let short = STANDARD.encode(&test_mldsa_key(1).public_key().raw()[1..]);
        for bad in ["", "planted", short.as_str(), base().public_key.trim_end_matches('=').trim_end_matches(char::is_alphanumeric)] {
            assert_eq!(no(AgentKeyEntry { public_key: bad.into(), ..base() }), not_a_key);
        }
        assert_eq!(no(AgentKeyEntry { kid: ring_entry(2, ACTIVE).kid, ..base() }), "agent-key: entry 0: kid is not its key's");
        assert_eq!(no(AgentKeyEntry { not_after: "planted".into(), ..base() }), "agent-key: entry 0: not_after: not a UTC time (YYYY-MM-DDTHH:MM:SSZ)");
        assert_eq!(no(AgentKeyEntry { standing: STANDBY.into(), ..base() }), "agent-key: entry 0: standing is not active");
        assert_eq!(no(AgentKeyEntry { allow: None, ..base() }), "agent-key: entry 0: no allow");
        assert_eq!(no(relay_entry(&[])), "agent-key: entry 0: allow: 0 rules, not 1 to 32");
        assert_eq!(no(relay_entry(&["a/b", "planted"])), "agent-key: entry 0: allow[1] is not a rule (<source-glob>/<op-glob>)");
        assert_eq!(no(relay_entry(&["a/b", "a/b"])), "agent-key: entry 0: allow[1] repeats allow[0]");
        assert_eq!(no(AgentKeyEntry { restricted: None, ..base() }), "agent-key: entry 0: no restricted");
        assert_eq!(no(AgentKeyEntry { restricted: Some(vec!["planted".into()]), ..base() }), "agent-key: entry 0: restricted[0] is not a rule (<source-glob>/<op-glob>)");
        assert_eq!(no(AgentKeyEntry { restricted: Some((0..33).map(|i| format!("a/b{i}")).collect()), ..base() }), "agent-key: entry 0: restricted: 33 rules, not 0 to 32");
        let open = parse_agent_key(&render_agent_key(&[base()]).expect("renders")).expect("parses");
        assert_eq!(open[0].restricted, Some(vec![]), "an empty list is said, not left out");
        // Two keys are over the parameter's size already, which the reader meets first.
        let two = [base(), AgentKeyEntry { allow: Some(vec!["a/b".into()]), ..ring_entry(2, ACTIVE) }];
        assert_eq!(render_agent_key(&two).expect_err("two").to_string(), "agent-key: 2 entries, over 1");
        assert!(parse_agent_key(&serde_json::to_string(&two).expect("json")).expect_err("two").to_string().ends_with(" bytes, over 4096"));
        assert_eq!(parse_agent_key("[{},{}]").expect_err("two").to_string(), "agent-key: 2 entries, over 1");

        // Without rules an entry leaves room for 32 of 37 characters, or 9 of the longest.
        let rules = |n: usize, len: usize| (0..n).map(|i| format!("s{i:02}{}/x", "s".repeat(len - 5))).collect::<Vec<_>>();
        let sized = |n, len| render_agent_key(&[AgentKeyEntry { iss: "i".repeat(64), allow: Some(rules(n, len)), ..base() }]);
        assert!(sized(32, 36).is_ok() && sized(9, 66).is_ok());
        assert!(sized(32, 60).expect_err("too large").to_string().starts_with("agent-key: would be "));
    }

    /// J-T312: a worker's ring.
    #[test]
    fn a_ring_holds_active_and_standby_keys_without_rules() {
        let list = [ring_entry(2, STANDBY), ring_entry(1, ACTIVE), AgentKeyEntry { iss: "mac-2".into(), ..ring_entry(3, ACTIVE) }];
        let text = render_agent_ring(&list).expect("renders");
        let back = parse_agent_ring(&text).expect("parses");
        assert_eq!(back.iter().map(|e| (e.iss.as_str(), e.standing.as_str())).collect::<Vec<_>>(), [("mac", ACTIVE), ("mac", STANDBY), ("mac-2", ACTIVE)]);
        assert_eq!(render_agent_ring(&back).expect("renders"), text);
        assert!(ring_keys(&back).expect("keys").iter().all(|k| k.allow.is_none() && k.restricted.is_empty()));

        let no = |list: &[AgentKeyEntry]| refused(list, render_agent_ring, parse_agent_ring);
        assert_eq!(no(&[]), "agent-ring: 0 entries, not 1 to 4");
        assert_eq!(no(&[ring_entry(1, "planted")]), "agent-ring: entry 0: standing is not active or standby");
        assert_eq!(no(&[AgentKeyEntry { restricted: None, ..relay_entry(&["a/b"]) }]), "agent-ring: entry 0: rules have no place in a worker's ring");
        assert_eq!(no(&[AgentKeyEntry { restricted: Some(vec!["a/b".into()]), ..ring_entry(1, ACTIVE) }]), "agent-ring: entry 0: rules have no place in a worker's ring");
        assert_eq!(no(&[ring_entry(1, ACTIVE), ring_entry(1, STANDBY)]), "agent-ring: entry 1: kid repeats entry 0's");
        let five = (1..=5).map(|n| ring_entry(n, ACTIVE)).collect::<Vec<_>>();
        assert_eq!(render_agent_ring(&five).expect_err("five").to_string(), "agent-ring: 5 entries, not 1 to 4");
        assert_eq!(parse_agent_ring(&serde_json::to_string(&five).expect("json")).expect_err("five").to_string(), "agent-ring: 5 entries, over 4");
        let four = five[..4].iter().map(|e| AgentKeyEntry { iss: "i".repeat(64), ..e.clone() }).collect::<Vec<_>>();
        assert!(render_agent_ring(&four).expect("four").len() < AGENT_RING_FILE_MAX);
    }

    /// J-T312: revoked tokens and keys.
    #[test]
    fn revoked_tokens_and_keys_are_one_list() {
        let list = [key(1), token(2), token(1)];
        let text = render_revoked(&list).expect("renders");
        assert!(text.starts_with(r#"[{"jti":"0199a1b2-0000-7000-8000-000000000001","exp":1800000000},{"jti":"#), "{text}");
        let back = parse_revoked(&text).expect("parses");
        assert_eq!(back, [token(1), token(2), key(1)]);
        assert_eq!((parse_revoked("[]"), render_revoked(&[]).as_deref()), (Ok(vec![]), Ok("[]")));
        let revoked = Revoked::new(&back);
        let (jti, kid) = (token(1).jti.expect("a jti"), key(1).kid.expect("a kid"));
        assert!(revoked.holds(&jti, "x") && revoked.holds("x", &kid) && !revoked.holds("x", "x") && !revoked.holds(&kid, &jti));

        let no = |e: RevokedEntry| refused(&[token(9), e], render_revoked, parse_revoked);
        let neither = "agent-revoked: entry 1: not a jti with its exp, nor a kid alone";
        for bad in [RevokedEntry { exp: None, ..token(1) }, RevokedEntry { kid: key(1).kid, ..token(1) }, RevokedEntry { exp: Some(1), ..key(1) }, RevokedEntry { jti: None, exp: None, kid: None }] {
            assert_eq!(no(bad), neither);
        }
        assert_eq!(no(RevokedEntry { jti: Some("planted".into()), ..token(1) }), "agent-revoked: entry 1: jti is not a version 7 uuid");
        assert_eq!(no(RevokedEntry { kid: Some("planted".into()), ..key(1) }), "agent-revoked: entry 1: kid is not a key id");
        assert_eq!(no(token(9)), "agent-revoked: entry 1: jti repeats entry 0's");
        assert_eq!(refused(&[key(1), key(1)], render_revoked, parse_revoked), "agent-revoked: entry 1: kid repeats entry 0's");

        // 48 of either fit a parameter; a 49th is refused before its size is.
        let tokens = |n: u64| (0..n).map(token).collect::<Vec<_>>();
        assert_eq!(parse_revoked(&render_revoked(&tokens(48)).expect("48")).expect("parses").len(), 48);
        assert_eq!(render_revoked(&tokens(49)).expect_err("49").to_string(), "agent-revoked: 49 entries, over 48");
        assert_eq!(parse_revoked(r#"[{"jti":1}]"#).expect_err("a number").to_string(), "agent-revoked: entry 0: a field of another type");
        assert_eq!(parse_revoked(r#"[{"planted":1}]"#).expect_err("unknown").to_string(), "agent-revoked: entry 0: an unknown field");
    }
}
