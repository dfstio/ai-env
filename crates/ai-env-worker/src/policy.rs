//! The five relay lists (WM-R7, R-85, R-143): `workers`, `token-signers`, `grants`, `peers` and `access`, each a compact
//! JSON array in one SSM String parameter. What verifies agent tokens is `agent_lists`'.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::globs::{glob_match, rule_match, valid_glob, valid_id, valid_rule, valid_uuid};
use crate::keys::{Alg, KeyRef, PublicKey};

/// The lists' SSM prefix.
pub const PARAMETER_PREFIX: &str = "/ai-env/relay";
/// The workers' whitelist.
pub const WORKERS: &str = "/ai-env/relay/workers";
/// The grants.
pub const GRANTS: &str = "/ai-env/relay/grants";
/// The token signers.
pub const TOKEN_SIGNERS: &str = "/ai-env/relay/token-signers";
/// SSM's Standard limit.
pub const PARAMETER_MAX: usize = 4096;
/// The most entries of one list.
pub const ENTRIES_MAX: usize = 64;
/// The most source globs of one worker.
pub const SOURCES_MAX: usize = 16;
/// The most rules of one grant.
pub const RULES_MAX: usize = 32;
/// The most grant globs of one token signer (R-134).
pub const SIGNER_GRANTS_MAX: usize = 16;

/// One whitelisted worker.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerEntry {
    /// The worker's id.
    pub worker_id: String,
    /// `ed25519` or `ml-dsa-65`: `public_key` holds the key of the first, `key_fp` names the key of the second, and
    /// the other field of the two is absent.
    pub alg: String,
    /// The `b64` of its 32-byte Ed25519 key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// The SHA-256 of its ML-DSA-65 key's raw bytes, 64 lowercase hex: the key itself would fill over half of the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_fp: Option<String>,
    /// The source globs it may register: 1 to 16.
    pub sources: Vec<String>,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub not_after: String,
    /// The SHA-256 of its client certificate's DER, 64 lowercase hex (R-123; `certs::tls_fp`), unique across
    /// entries. Absent parses, and renders without the key, so a list without certificates is today's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fp: Option<String>,
}

/// One token signer (a Mac's session key).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerEntry {
    /// The signer's id (the token's `kid`).
    pub signer_id: String,
    /// `ed25519`.
    pub alg: String,
    /// The `b64` of its 32-byte key.
    pub public_key: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub not_after: String,
    /// The grant ids it may mint tokens for (R-134): 1 to 16 globs, sorted, no duplicate. Absent parses, and renders
    /// without the key, so a list without them is today's: such a signer reaches every grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<Vec<String>>,
}

/// One grant: source and op rules.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// The grant's id.
    pub grant_id: String,
    /// `<source-glob>/<op-glob>` rules: 1 to 32, sorted, no duplicate.
    pub allow: Vec<String>,
}

/// The workers list.
pub fn parse_workers(json: &str) -> Result<Vec<WorkerEntry>, PolicyError> {
    let list = parse_list("workers", json)?;
    check_workers(&list)?;
    Ok(list)
}

/// The token-signers list.
pub fn parse_signers(json: &str) -> Result<Vec<SignerEntry>, PolicyError> {
    let list = parse_list("token-signers", json)?;
    check_signers(&list)?;
    Ok(list)
}

/// The grants list.
pub fn parse_grants(json: &str) -> Result<Vec<Grant>, PolicyError> {
    let list = parse_list("grants", json)?;
    check_grants(&list)?;
    Ok(list)
}

/// Sorted by id, compact.
pub fn render_workers(list: &[WorkerEntry]) -> Result<String, PolicyError> {
    check_workers(list)?;
    let mut sorted = list.to_vec();
    sorted.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));
    render("workers", &sorted)
}

/// Sorted by id (each signer's grant globs sorted too), compact.
pub fn render_signers(list: &[SignerEntry]) -> Result<String, PolicyError> {
    check_signers(list)?;
    let mut sorted = list.to_vec();
    sorted.sort_by(|a, b| a.signer_id.cmp(&b.signer_id));
    for signer in &mut sorted {
        if let Some(grants) = &mut signer.grants {
            grants.sort();
        }
    }
    render("token-signers", &sorted)
}

/// Sorted by id (each grant's rules sorted too), compact.
pub fn render_grants(list: &[Grant]) -> Result<String, PolicyError> {
    check_grants(list)?;
    let mut sorted = list.to_vec();
    sorted.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));
    for grant in &mut sorted {
        grant.allow.sort();
    }
    render("grants", &sorted)
}

/// The peers list (R-85): the networks the relay's public face admits a connection from, a fourth list of WM-R7's
/// grammar. The relay refuses every other address before any TLS byte (R-89).
pub const PEERS: &str = "/ai-env/relay/peers";

/// One network the relay's public face admits (R-85, R-86).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerEntry {
    /// `a.b.c.d/n`, an IPv4 network (n 0 to 32), or `<IPv6>/n`, an IPv6 one (n 0 to 128), never a host name;
    /// `render_peers` writes it as its network.
    pub cidr: String,
    /// The entry's id: what the network is (`allow-ip --mine` labels this Mac's address `mac`).
    pub label: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub not_after: String,
}

impl PeerEntry {
    /// `not_after` in unix seconds (0, never in force, if it does not parse).
    pub fn not_after_unix(&self) -> u64 {
        unix_of(&self.not_after).unwrap_or(0)
    }

    /// Its network: `cidr` truncated to its prefix (host bits cleared: `198.51.100.7/24` is `198.51.100.0/24`), the
    /// entry's identity (R-86, LD-R40). An entry `parse_peers` would refuse has `0.0.0.0/32`, no peer's network.
    pub fn network(&self) -> (IpAddr, u8) {
        network_of(&self.cidr).unwrap_or((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32))
    }

    /// Whether its network holds `ip`, in force or not (`not_after_unix` is the caller's). No IPv6 network holds an IPv4
    /// address, nor the other way round: an IPv4-mapped address is the caller's to read as IPv4 (`to_canonical`).
    pub fn contains(&self, ip: IpAddr) -> bool {
        network_of(&self.cidr).is_some_and(|(addr, prefix)| truncated(ip, prefix) == addr)
    }
}

/// The peers list.
pub fn parse_peers(json: &str) -> Result<Vec<PeerEntry>, PolicyError> {
    let list = parse_list("peers", json)?;
    check_peers(&list)?;
    Ok(list)
}

/// Sorted by label, each `cidr` written as its network, compact: a rendered list parses back to itself.
pub fn render_peers(list: &[PeerEntry]) -> Result<String, PolicyError> {
    check_peers(list)?;
    let mut sorted: Vec<PeerEntry> = list
        .iter()
        .map(|p| {
            let (addr, prefix) = p.network();
            PeerEntry { cidr: format!("{addr}/{prefix}"), ..p.clone() }
        })
        .collect();
    sorted.sort_by(|a, b| a.label.cmp(&b.label));
    render("peers", &sorted)
}

/// R-86, each entry in turn: its `cidr` an IPv4 or IPv6 network whose network no earlier entry holds, its `label` an id
/// no earlier entry holds, its `not_after` a UTC time; then at most 64 entries. A text names the entry and the field,
/// never a value.
fn check_peers(list: &[PeerEntry]) -> Result<(), PolicyError> {
    let (mut networks, mut labels) = (HashMap::new(), HashMap::new());
    for (i, p) in list.iter().enumerate() {
        let bad = |why: String| PolicyError(format!("peers: entry {i}: {why}"));
        let Some(network) = network_of(&p.cidr) else {
            return Err(bad(format!("cidr is not {}", network_rule(&p.cidr))));
        };
        if let Some(first) = networks.insert(network, i) {
            return Err(bad(format!("cidr repeats entry {first}'s (one network, one label)")));
        }
        if !valid_id(&p.label) {
            return Err(bad(format!("label is not an id ({})", ai_env_source::names::NAME_RULE)));
        }
        if let Some(first) = labels.insert(p.label.as_str(), i) {
            return Err(bad(format!("label repeats entry {first}'s")));
        }
        unix_of(&p.not_after).map_err(|e| bad(format!("not_after: {e}")))?;
    }
    if list.len() > ENTRIES_MAX {
        return Err(PolicyError(format!("peers: {} entries, over {ENTRIES_MAX}", list.len())));
    }
    Ok(())
}

/// What a `cidr` that is refused should have been: an IPv6 network when it has a colon, else an IPv4 one.
pub fn network_rule(cidr: &str) -> &'static str {
    if cidr.contains(':') {
        "an IPv6 network (n 0 to 128, no zone, no IPv4-mapped network)"
    } else {
        "an IPv4 network (a.b.c.d/n, n 0 to 32)"
    }
}

/// R-86's grammar: an address as the standard library's parser takes it (IPv4: four decimal octets, no leading zero; IPv6:
/// no zone), `/`, then a prefix of 0 to 32 or 128 in decimal with no leading zero (`0` itself allowed). The network: the
/// address truncated to the prefix, and the prefix. No IPv4-mapped network (`::ffff:0:0/96` and all inside it): an IPv4
/// peer is read as its IPv4 address, so such an entry would admit nobody. The relay's own server reads the same texts in
/// Python (`infra/relay/reload.py`): `tests/data/peers-cidrs.json` holds both to one table.
fn network_of(cidr: &str) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = cidr.split_once('/')?;
    let decimal = !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()) && (prefix == "0" || !prefix.starts_with('0'));
    let (addr, prefix): (IpAddr, u8) = if decimal { (addr.parse().ok()?, prefix.parse().ok()?) } else { return None };
    let network = truncated(addr, prefix);
    let good = match network {
        IpAddr::V4(_) => prefix <= 32,
        IpAddr::V6(v6) => prefix <= 128 && (prefix < 96 || v6.to_ipv4_mapped().is_none()),
    };
    good.then_some((network, prefix))
}

/// `ip` with the bits after its first `prefix` cleared.
fn truncated(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(32u32.saturating_sub(u32::from(prefix))).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(128u32.saturating_sub(u32::from(prefix))).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// WM-T51 (R-85, R-86): the peers list's grammar, as WM-T8 holds the other three's.
#[cfg(test)]
mod peers_tests {
    use super::*;

    fn peer(cidr: &str, label: &str) -> PeerEntry {
        PeerEntry { cidr: cidr.into(), label: label.into(), not_after: "2027-10-29T23:59:59Z".into() }
    }

    /// WM-T51.
    #[test]
    fn peers_render_sorted_and_parse_back() {
        // Sorted by label, each cidr written as its network (host bits cleared), compact; the text parses back to
        // exactly the entries it holds, and renders again to itself.
        let list = vec![peer("203.0.113.77/24", "office"), peer("198.51.100.7/32", "mac"), peer("192.0.2.200/25", "lab")];
        let text = render_peers(&list).expect("renders");
        assert_eq!(
            text,
            r#"[{"cidr":"192.0.2.128/25","label":"lab","not_after":"2027-10-29T23:59:59Z"},{"cidr":"198.51.100.7/32","label":"mac","not_after":"2027-10-29T23:59:59Z"},{"cidr":"203.0.113.0/24","label":"office","not_after":"2027-10-29T23:59:59Z"}]"#
        );
        let back = parse_peers(&text).expect("parses");
        assert_eq!(back, [peer("192.0.2.128/25", "lab"), peer("198.51.100.7/32", "mac"), peer("203.0.113.0/24", "office")]);
        assert_eq!(render_peers(&back).expect("renders"), text, "a rendered list parses back to itself");
        assert_eq!(parse_peers("[]").expect("empty"), vec![]);
        assert_eq!(render_peers(&[]).expect("empty"), "[]");
        // A cidr with host bits parses (LD-R40); its identity is its network.
        assert_eq!(parse_peers(r#"[{"cidr":"198.51.100.7/24","label":"office","not_after":"2027-10-29T23:59:59Z"}]"#).expect("host bits").len(), 1);
        let lapsed = PeerEntry { not_after: "2026-01-01T00:00:00Z".into(), ..peer("198.51.100.0/24", "old") };
        assert_eq!(parse_peers(&render_peers(std::slice::from_ref(&lapsed)).expect("renders")).expect("a lapsed entry still parses"), std::slice::from_ref(&lapsed));
        assert_eq!(lapsed.not_after_unix(), 1_767_225_600);
        assert_eq!(PeerEntry { not_after: "never".into(), ..lapsed }.not_after_unix(), 0, "never in force");

        // One network, one label: two cidrs of one network repeat each other, whatever their host bits.
        let refused = |list: Vec<PeerEntry>| {
            let rendered = render_peers(&list).expect_err("render refuses").to_string();
            let parsed = parse_peers(&serde_json::to_string(&list).expect("json")).expect_err("parse refuses").to_string();
            assert_eq!(rendered, parsed, "one check on both sides");
            parsed
        };
        assert_eq!(refused(vec![peer("198.51.100.7/24", "office"), peer("198.51.100.9/24", "lab")]), "peers: entry 1: cidr repeats entry 0's (one network, one label)");
        assert_eq!(refused(vec![peer("198.51.100.0/24", "a"), peer("192.0.2.0/24", "b"), peer("198.51.100.255/24", "c")]), "peers: entry 2: cidr repeats entry 0's (one network, one label)");
        let mut nested = vec![peer("198.51.100.0/24", "office"), peer("198.51.100.7/32", "mac"), peer("198.51.100.0/25", "half")];
        assert_eq!(parse_peers(&render_peers(&nested).expect("a /32 and a /25 inside a /24 are other networks")).expect("parses").len(), 3);
        nested.push(peer("198.51.100.7/32", "again"));
        assert_eq!(refused(nested), "peers: entry 3: cidr repeats entry 1's (one network, one label)");
        assert_eq!(refused(vec![peer("198.51.100.0/24", "office"), peer("203.0.113.0/24", "office")]), "peers: entry 1: label repeats entry 0's");

        // R-86's grammar: each refusal names the entry and the field, never a value.
        let not_a_network = "peers: entry 0: cidr is not an IPv4 network (a.b.c.d/n, n 0 to 32)";
        for cidr in [
            "198.51.100.0/33",
            "198.51.100.0",
            "198.051.100.0/24",
            "198.51.100.0/08",
            "198.51.100.0/00",
            "198.51.100.0/",
            "198.51.100.0/+8",
            "198.51.100.0/24/8",
            " 198.51.100.0/24",
            "198.51.100/24",
            "example.invalid/24",
            "",
        ] {
            assert_eq!(refused(vec![peer(cidr, "office")]), not_a_network, "{cidr:?}");
        }
        for cidr in ["198.51.100.0/0", "0.0.0.0/0", "203.0.113.9/32", "192.0.2.1/9"] {
            assert!(render_peers(&[peer(cidr, "office")]).is_ok(), "{cidr}");
        }
        let planted = "zz-planted";
        let not_an_id = format!("peers: entry 0: label is not an id ({})", ai_env_source::names::NAME_RULE);
        assert_eq!(refused(vec![peer("198.51.100.0/24", &planted.to_uppercase())]), not_an_id);
        assert_eq!(refused(vec![peer("198.51.100.0/24", "")]), not_an_id);
        let bad_time = PeerEntry { not_after: planted.into(), ..peer("198.51.100.0/24", "office") };
        assert_eq!(refused(vec![bad_time]), "peers: entry 0: not_after: not a UTC time (YYYY-MM-DDTHH:MM:SSZ)");
        let good = serde_json::to_value(peer("198.51.100.0/24", "office")).expect("json");
        let with = |field: &str, value: serde_json::Value| {
            let mut entry = good.clone();
            entry[field] = value;
            serde_json::to_string(&[entry]).expect("json")
        };
        let mut no_label = good.clone();
        no_label.as_object_mut().expect("an object").remove("label");
        let texts = [
            (with("cidr", serde_json::json!(format!("{planted}/24"))), not_a_network.to_string()),
            (with("cidr", serde_json::json!(24)), "peers: entry 0: a field of another type".to_string()),
            (with(planted, serde_json::json!(1)), "peers: entry 0: an unknown field".to_string()),
            (format!("[{no_label}]"), "peers: entry 0: no label".to_string()),
            (format!("[{planted}]"), "peers: not a JSON array (line 1, column 2)".to_string()),
            ("[1]".to_string(), "peers: entry 0: not a JSON object".to_string()),
            (format!("[]{}", " ".repeat(4095)), "peers: 4097 bytes, over 4096".to_string()),
            (format!("[{}]", vec!["{}"; 65].join(",")), "peers: 65 entries, over 64".to_string()),
        ];
        for (list, want) in texts {
            let got = parse_peers(&list).expect_err("refused").to_string();
            assert_eq!(got, want, "{list}");
            assert!(!got.to_lowercase().contains(planted), "a value in {got}");
        }
        let many: Vec<PeerEntry> = (0..65).map(|i| peer(&format!("198.51.100.{i}/32"), &format!("p{i:02}"))).collect();
        assert_eq!(render_peers(&many).expect_err("65 entries").to_string(), "peers: 65 entries, over 64");
        let wide: Vec<PeerEntry> = (0..64).map(|i| peer(&format!("198.51.100.{i}/32"), &format!("label-{i:02}"))).collect();
        assert!(render_peers(&wide).expect_err("over 4096 bytes").to_string().starts_with("peers: would be "), "64 entries of about 75 bytes");

        // `network` and `contains` against a table worked by hand: a cidr, its network, and addresses it holds or not,
        // every one from the documentation ranges (§RS.0), so a network's edges are probed on the prefixes inside them.
        type Case<'a> = (&'a str, (Ipv4Addr, u8), &'a [(Ipv4Addr, bool)]);
        let table: [Case<'_>; 6] = [
            (
                "198.51.100.7/24",
                (Ipv4Addr::new(198, 51, 100, 0), 24),
                &[(Ipv4Addr::new(198, 51, 100, 0), true), (Ipv4Addr::new(198, 51, 100, 255), true), (Ipv4Addr::new(203, 0, 113, 0), false), (Ipv4Addr::new(192, 0, 2, 255), false)],
            ),
            (
                "203.0.113.7/32",
                (Ipv4Addr::new(203, 0, 113, 7), 32),
                &[(Ipv4Addr::new(203, 0, 113, 6), false), (Ipv4Addr::new(203, 0, 113, 7), true), (Ipv4Addr::new(203, 0, 113, 8), false)],
            ),
            (
                "192.0.2.200/25",
                (Ipv4Addr::new(192, 0, 2, 128), 25),
                &[(Ipv4Addr::new(192, 0, 2, 127), false), (Ipv4Addr::new(192, 0, 2, 128), true), (Ipv4Addr::new(192, 0, 2, 255), true)],
            ),
            (
                "198.51.100.6/30",
                (Ipv4Addr::new(198, 51, 100, 4), 30),
                &[(Ipv4Addr::new(198, 51, 100, 3), false), (Ipv4Addr::new(198, 51, 100, 4), true), (Ipv4Addr::new(198, 51, 100, 7), true), (Ipv4Addr::new(198, 51, 100, 8), false)],
            ),
            (
                "203.0.113.201/31",
                (Ipv4Addr::new(203, 0, 113, 200), 31),
                &[(Ipv4Addr::new(203, 0, 113, 199), false), (Ipv4Addr::new(203, 0, 113, 200), true), (Ipv4Addr::new(203, 0, 113, 201), true), (Ipv4Addr::new(203, 0, 113, 202), false)],
            ),
            (
                "0.0.0.0/0",
                (Ipv4Addr::UNSPECIFIED, 0),
                &[(Ipv4Addr::new(192, 0, 2, 0), true), (Ipv4Addr::new(198, 51, 100, 255), true), (Ipv4Addr::new(203, 0, 113, 9), true)],
            ),
        ];
        for (cidr, network, cases) in table {
            let p = peer(cidr, "office");
            assert_eq!(p.network(), (network.0.into(), network.1), "{cidr}");
            for (ip, inside) in cases {
                assert_eq!(p.contains((*ip).into()), *inside, "{cidr} holds {ip}");
            }
        }
        // Wider prefixes, written and probed with documentation addresses alone: a /9 and a /16 hold their own range and
        // neither other one, and each network is its address masked to the prefix (the mask computed another way here).
        let masked = |ip: Ipv4Addr, prefix: u8| Ipv4Addr::from(u32::from(ip) & !(u32::MAX >> u32::from(prefix)));
        let wider = [
            ("192.0.2.1/9", Ipv4Addr::new(192, 0, 2, 1), 9, Ipv4Addr::new(192, 0, 2, 255), [Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(203, 0, 113, 9)]),
            ("198.51.100.77/16", Ipv4Addr::new(198, 51, 100, 77), 16, Ipv4Addr::new(198, 51, 100, 0), [Ipv4Addr::new(192, 0, 2, 7), Ipv4Addr::new(203, 0, 113, 9)]),
        ];
        for (cidr, ip, prefix, inside, outside) in wider {
            let p = peer(cidr, "office");
            assert_eq!(p.network(), (masked(ip, prefix).into(), prefix), "{cidr}");
            assert!(p.contains(ip.into()) && p.contains(inside.into()), "{cidr}");
            assert!(outside.iter().all(|o| !p.contains((*o).into())), "{cidr}");
        }
        let unparsed = peer("198.51.100.0", "office");
        assert_eq!(unparsed.network(), (Ipv4Addr::UNSPECIFIED.into(), 32), "an entry that does not parse holds no peer's network");
        assert!(!unparsed.contains(Ipv4Addr::new(198, 51, 100, 0).into()) && !unparsed.contains(Ipv4Addr::UNSPECIFIED.into()));
        assert_eq!(PEERS, format!("{PARAMETER_PREFIX}/peers"));
    }

    /// The table that `infra/relay/reload.py` is held to as well: each text that is taken, as it is written, and each that is
    /// refused, with the text of the family it looks like.
    #[test]
    fn the_shared_table_of_networks_is_read_as_it_says() {
        #[derive(serde::Deserialize)]
        struct Table {
            accepted: Vec<(String, String)>,
            refused: Vec<String>,
        }
        let table: Table = serde_json::from_str(include_str!("../tests/data/peers-cidrs.json")).expect("the table");
        let families = |of: &mut dyn Iterator<Item = &String>| of.fold([0, 0], |[v4, v6], cidr| if cidr.contains(':') { [v4, v6 + 1] } else { [v4 + 1, v6] });
        assert!(families(&mut table.accepted.iter().map(|(given, _)| given)).iter().chain(&families(&mut table.refused.iter())).all(|n| *n > 5), "both families");
        for (given, written) in &table.accepted {
            let text = render_peers(&[peer(given, "office")]).unwrap_or_else(|e| panic!("{given}: {e}"));
            let back = parse_peers(&text).expect("a rendered list parses");
            assert_eq!(back, [peer(written, "office")], "{given}");
            assert_eq!(render_peers(&back).expect("renders"), text, "{written} is written as itself");
            assert_eq!(back[0].network(), peer(given, "office").network(), "{given}");
        }
        for given in &table.refused {
            let why = if given.contains(':') { "an IPv6 network (n 0 to 128, no zone, no IPv4-mapped network)" } else { "an IPv4 network (a.b.c.d/n, n 0 to 32)" };
            let want = format!("peers: entry 0: cidr is not {why}");
            assert_eq!(render_peers(&[peer(given, "office")]).expect_err(given).to_string(), want, "{given:?}");
            assert_eq!(parse_peers(&serde_json::to_string(&[peer(given, "office")]).expect("json")).expect_err(given).to_string(), want, "{given:?}");
        }
    }

    /// One list holds both families: the same network twice is one entry too many whatever its text, and an entry admits
    /// its own family alone, `::/0` and `0.0.0.0/0` too.
    #[test]
    fn a_list_holds_networks_of_both_families() {
        let list = vec![peer("2001:DB8:0:7::1/64", "server"), peer("198.51.100.7/32", "mac"), peer("2001:db8::9/128", "lab")];
        let text = render_peers(&list).expect("renders");
        assert_eq!(
            text,
            r#"[{"cidr":"2001:db8::9/128","label":"lab","not_after":"2027-10-29T23:59:59Z"},{"cidr":"198.51.100.7/32","label":"mac","not_after":"2027-10-29T23:59:59Z"},{"cidr":"2001:db8:0:7::/64","label":"server","not_after":"2027-10-29T23:59:59Z"}]"#
        );
        assert_eq!(render_peers(&parse_peers(&text).expect("parses")).expect("renders"), text);
        let twice = [peer("2001:db8::/64", "a"), peer("192.0.2.0/24", "b"), peer("2001:0db8:0:0:ffff::1/64", "c")];
        assert_eq!(render_peers(&twice).expect_err("one network").to_string(), "peers: entry 2: cidr repeats entry 0's (one network, one label)");
        assert!(render_peers(&[peer("0.0.0.0/0", "a"), peer("::/0", "b")]).is_ok(), "two networks");

        let ip = |text: &str| text.parse::<IpAddr>().expect("an address");
        // A network, addresses that it holds, and addresses that it does not.
        let table: [(&str, &[&str], &[&str]); 6] = [
            ("2001:db8:0:7::/64", &["2001:db8:0:7::", "2001:db8:0:7:ffff:ffff:ffff:ffff"], &["2001:db8:0:6:ffff:ffff:ffff:ffff", "2001:db8:0:8::", "198.51.100.7"]),
            ("2001:db8::9/128", &["2001:db8::9"], &["2001:db8::8", "2001:db8::a"]),
            ("2001:db8::6/126", &["2001:db8::4", "2001:db8::7"], &["2001:db8::3", "2001:db8::8"]),
            ("2001:db8:0:8000::/49", &["2001:db8:0:8000::", "2001:db8:0:ffff::1"], &["2001:db8:0:7fff::1", "2001:db8:1::"]),
            // An IPv4-mapped address is an IPv6 one until its caller reads it as IPv4.
            ("::/0", &["2001:db8::1", "::", "::ffff:198.51.100.7"], &["198.51.100.7", "0.0.0.0"]),
            ("0.0.0.0/0", &["198.51.100.7"], &["2001:db8::1", "::", "::ffff:198.51.100.7"]),
        ];
        for (cidr, inside, outside) in table {
            let p = peer(cidr, "office");
            assert!(inside.iter().all(|i| p.contains(ip(i))), "{cidr}");
            assert!(outside.iter().all(|o| !p.contains(ip(o))), "{cidr}");
        }
    }
}

/// The access list (R-143): the restricted grants a chat is approved for, a fifth list of WM-R7's grammar. The relay
/// reads it on each request (R-145), so approving a chat changes this parameter and nothing in the chat or its VM.
pub const ACCESS: &str = "/ai-env/relay/access";
/// The most grants of one access entry.
pub const ACCESS_GRANTS_MAX: usize = 16;

/// One chat's approved grants (R-143).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessEntry {
    /// The chat's access id, its tokens' `chat_id` (R-148): a `valid_uuid`, unique across entries.
    pub chat: String,
    /// The grants it adds: 1 to 16 ids (WM-R1), no repeat, sorted on render.
    pub grants: Vec<String>,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub not_after: String,
}

impl AccessEntry {
    /// `not_after` in unix seconds (0, never in force, if it does not parse).
    pub fn not_after_unix(&self) -> u64 {
        unix_of(&self.not_after).unwrap_or(0)
    }
}

/// The access list.
pub fn parse_access(json: &str) -> Result<Vec<AccessEntry>, PolicyError> {
    let list = parse_list("access", json)?;
    check_access(&list)?;
    Ok(list)
}

/// Sorted by chat (each entry's grants sorted too), compact: a rendered list parses back to itself.
pub fn render_access(list: &[AccessEntry]) -> Result<String, PolicyError> {
    check_access(list)?;
    let mut sorted = list.to_vec();
    sorted.sort_by(|a, b| a.chat.cmp(&b.chat));
    for entry in &mut sorted {
        entry.grants.sort();
    }
    render("access", &sorted)
}

/// R-143, each entry in turn: its `chat` a uuid, its `grants` 1 to 16 ids with no repeat, its `not_after` a UTC time;
/// then no `chat` twice and at most 64 entries. A text names the entry and the field, never a value.
fn check_access(list: &[AccessEntry]) -> Result<(), PolicyError> {
    for (i, a) in list.iter().enumerate() {
        let bad = |why: String| PolicyError(format!("access: entry {i}: {why}"));
        if !valid_uuid(&a.chat) {
            return Err(bad("chat is not a uuid (lowercase 8-4-4-4-12 hex)".to_string()));
        }
        if a.grants.is_empty() || a.grants.len() > ACCESS_GRANTS_MAX {
            return Err(bad(format!("{} grants, not 1 to {ACCESS_GRANTS_MAX}", a.grants.len())));
        }
        let mut seen = HashMap::new();
        for (j, grant) in a.grants.iter().enumerate() {
            if !valid_id(grant) {
                return Err(bad(format!("grants[{j}] is not an id ({})", ai_env_source::names::NAME_RULE)));
            }
            if let Some(first) = seen.insert(grant.as_str(), j) {
                return Err(bad(format!("grants[{j}] repeats grants[{first}]")));
            }
        }
        unix_of(&a.not_after).map_err(|e| bad(format!("not_after: {e}")))?;
    }
    unique("access", "chat", list.iter().map(|a| (a.chat.as_str(), None)))
}

/// WM-T65 (R-143): the access list's grammar, as WM-T51 holds the peers list's.
#[cfg(test)]
mod access_tests {
    use super::*;

    const CHAT_A: &str = "0199a1b2-0000-7000-8000-0000000012a1";
    const CHAT_B: &str = "0199a1b2-0000-7000-8000-0000000012a2";
    const CHAT_C: &str = "0199a1b2-0000-7000-8000-0000000012a3";

    fn entry(chat: &str, grants: &[&str]) -> AccessEntry {
        AccessEntry { chat: chat.into(), grants: grants.iter().map(|g| g.to_string()).collect(), not_after: "2027-10-29T23:59:59Z".into() }
    }

    /// WM-T65.
    #[test]
    fn access_entries_render_sorted_and_parse_back() {
        assert_eq!(ACCESS, "/ai-env/relay/access");
        // Sorted by chat, each entry's grants sorted, compact, fields in the struct's order; the text parses back to
        // exactly the entries it holds, and renders again to itself. One grant may sit in many chats.
        let list = vec![entry(CHAT_C, &["g-b", "g-a"]), entry(CHAT_A, &["g-c"]), entry(CHAT_B, &["g-c", "g-a", "g-b"])];
        let text = render_access(&list).expect("renders");
        assert_eq!(
            text,
            r#"[{"chat":"0199a1b2-0000-7000-8000-0000000012a1","grants":["g-c"],"not_after":"2027-10-29T23:59:59Z"},{"chat":"0199a1b2-0000-7000-8000-0000000012a2","grants":["g-a","g-b","g-c"],"not_after":"2027-10-29T23:59:59Z"},{"chat":"0199a1b2-0000-7000-8000-0000000012a3","grants":["g-a","g-b"],"not_after":"2027-10-29T23:59:59Z"}]"#
        );
        let back = parse_access(&text).expect("parses");
        assert_eq!(back, [entry(CHAT_A, &["g-c"]), entry(CHAT_B, &["g-a", "g-b", "g-c"]), entry(CHAT_C, &["g-a", "g-b"])]);
        assert_eq!(render_access(&back).expect("renders"), text, "a rendered list parses back to itself");
        assert_eq!(parse_access("[]").expect("empty"), vec![]);
        assert_eq!(render_access(&[]).expect("empty"), "[]");
        // Any uuid version, and WM-R1's whole alphabet.
        assert!(render_access(&[entry("0199a1b2-0000-4000-8000-0000000012a1", &["g.a_b-c"])]).is_ok());
        // A lapsed entry still parses: whether it is in force is the reader's (`now <= not_after_unix()`).
        let lapsed = AccessEntry { not_after: "2026-01-01T00:00:00Z".into(), ..entry(CHAT_A, &["g-a"]) };
        assert_eq!(parse_access(&render_access(std::slice::from_ref(&lapsed)).expect("renders")).expect("a lapsed entry still parses"), std::slice::from_ref(&lapsed));
        assert_eq!(lapsed.not_after_unix(), 1_767_225_600);
        assert_eq!(AccessEntry { not_after: "never".into(), ..lapsed }.not_after_unix(), 0, "never in force");

        let refused = |list: Vec<AccessEntry>| {
            let rendered = render_access(&list).expect_err("render refuses").to_string();
            let parsed = parse_access(&serde_json::to_string(&list).expect("json")).expect_err("parse refuses").to_string();
            assert_eq!(rendered, parsed, "one check on both sides");
            parsed
        };
        // One chat, one entry (M-WM86).
        assert_eq!(refused(vec![entry(CHAT_A, &["g-a"]), entry(CHAT_A, &["g-b"])]), "access: entry 1: chat repeats entry 0's");
        assert_eq!(refused(vec![entry(CHAT_B, &["g-a"]), entry(CHAT_C, &["g-a"]), entry(CHAT_B, &["g-a"])]), "access: entry 2: chat repeats entry 0's");

        // R-143's grammar: each refusal names the entry and the field, never a value.
        let not_a_uuid = "access: entry 0: chat is not a uuid (lowercase 8-4-4-4-12 hex)";
        for chat in ["", "0199A1B2-0000-7000-8000-0000000012A1", &CHAT_A[..35], &format!("{CHAT_A}0"), "0199a1b2x0000-7000-8000-0000000012a1", "g-a"] {
            assert_eq!(refused(vec![entry(chat, &["g-a"])]), not_a_uuid, "{chat:?}");
        }
        let sized = |n: usize| AccessEntry { grants: (0..n).map(|i| format!("g-{i:02}")).collect(), ..entry(CHAT_A, &[]) };
        assert_eq!(parse_access(&render_access(&[sized(16)]).expect("16 grants")).expect("parses"), [sized(16)]);
        assert_eq!(refused(vec![sized(17)]), "access: entry 0: 17 grants, not 1 to 16");
        assert_eq!(refused(vec![sized(0)]), "access: entry 0: 0 grants, not 1 to 16");
        let planted = "zz-planted";
        let not_an_id = format!("access: entry 1: grants[1] is not an id ({})", ai_env_source::names::NAME_RULE);
        assert_eq!(refused(vec![entry(CHAT_A, &["g-a"]), entry(CHAT_B, &["g-a", &planted.to_uppercase()])]), not_an_id);
        assert_eq!(refused(vec![entry(CHAT_A, &["g-a"]), entry(CHAT_B, &["g-a", ""])]), not_an_id);
        assert_eq!(refused(vec![entry(CHAT_A, &["g-a", "g-b", "g-a"])]), "access: entry 0: grants[2] repeats grants[0]");
        let bad_time = AccessEntry { not_after: planted.into(), ..entry(CHAT_A, &["g-a"]) };
        assert_eq!(refused(vec![bad_time]), "access: entry 0: not_after: not a UTC time (YYYY-MM-DDTHH:MM:SSZ)");

        // The shared texts of `parse_list`, each exact, so none holds the planted value.
        let good = serde_json::to_value(entry(CHAT_A, &["g-a"])).expect("json");
        let with = |field: &str, value: serde_json::Value| {
            let mut entry = good.clone();
            entry[field] = value;
            serde_json::to_string(&[entry]).expect("json")
        };
        let without = |field: &str| {
            let mut entry = good.clone();
            entry.as_object_mut().expect("an object").remove(field);
            serde_json::to_string(&[entry]).expect("json")
        };
        let other_type = "access: entry 0: a field of another type";
        let texts = [
            (with("chat", serde_json::json!(planted)), not_a_uuid),
            (with("chat", serde_json::json!(1)), other_type),
            (with("grants", serde_json::json!(planted)), other_type),
            (with("grants", serde_json::json!([1])), other_type),
            (with(planted, serde_json::json!(1)), "access: entry 0: an unknown field"),
            (without("chat"), "access: entry 0: no chat"),
            (without("grants"), "access: entry 0: no grants"),
            (without("not_after"), "access: entry 0: no not_after"),
            (format!("[{planted}]"), "access: not a JSON array (line 1, column 2)"),
            ("[1]".to_string(), "access: entry 0: not a JSON object"),
            (format!("[]{}", " ".repeat(4095)), "access: 4097 bytes, over 4096"),
            (format!("[{}]", vec!["{}"; 65].join(",")), "access: 65 entries, over 64"),
        ];
        for (list, want) in texts {
            assert_eq!(parse_access(&list).expect_err("refused").to_string(), want, "{list}");
        }
        assert_eq!(parse_access(&format!("[]{}", " ".repeat(4094))).expect("4096 bytes"), vec![]);

        // Bytes bind before entries: an entry with one 14-character grant is 110 bytes, so 36 fit and 37 do not.
        let many = |n: usize, grant: &str| (0..n).map(|i| entry(&format!("0199a1b2-0000-7000-8000-{i:012x}"), &[grant])).collect::<Vec<_>>();
        assert_eq!(parse_access(&render_access(&many(36, "g-fourteen-abc")).expect("36 entries")).expect("parses").len(), 36);
        assert_eq!(render_access(&many(37, "g-fourteen-abc")).expect_err("37 entries").to_string(), "access: would be 4108 bytes, over 4096");
        assert_eq!(render_access(&many(65, "g")).expect_err("65 entries").to_string(), "access: 65 entries, over 64");
    }
}

impl WorkerEntry {
    /// The key it names; none only for an entry that `parse_workers` did not check.
    pub fn key_ref(&self) -> Option<KeyRef> {
        worker_key(self).ok()
    }

    /// `not_after` in unix seconds (0, never in force, if it does not parse).
    pub fn not_after_unix(&self) -> u64 {
        unix_of(&self.not_after).unwrap_or(0)
    }

    /// Whether one of its globs matches `source`.
    pub fn allows_source(&self, source: &str) -> bool {
        self.sources.iter().any(|glob| glob_match(glob, source))
    }
}

/// A worker entry's `alg`, `public_key` and `key_fp` for this key.
pub fn key_fields(key: &KeyRef) -> (String, Option<String>, Option<String>) {
    (key.alg().as_str().to_string(), key.b64(), key.key_fp())
}

impl SignerEntry {
    /// Its key.
    pub fn key(&self) -> crate::keys::PublicKey {
        PublicKey::parse_b64(&self.public_key).expect("a signer entry from parse_signers holds a valid key")
    }

    /// `not_after` in unix seconds (0, never in force, if it does not parse).
    pub fn not_after_unix(&self) -> u64 {
        unix_of(&self.not_after).unwrap_or(0)
    }
}

impl Grant {
    /// Whether one of its rules matches `source` and `op`.
    pub fn allows(&self, source: &str, op: &str) -> bool {
        self.allow.iter().any(|rule| rule_match(rule, source, op))
    }
}

/// `YYYY-MM-DD` to `YYYY-MM-DDT23:59:59Z`. The error does not repeat the text: the caller names it.
pub fn not_after_of_day(day: &str) -> Result<String, PolicyError> {
    let b = day.as_bytes();
    let ok = b.len() == 10 && b[4] == b'-' && b[7] == b'-' && date_of(&b[..10]).is_some();
    if ok {
        Ok(format!("{day}T23:59:59Z"))
    } else {
        Err(PolicyError("not a day (YYYY-MM-DD)".to_string()))
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` to unix seconds. The error does not repeat the text: the caller names it.
pub fn unix_of(rfc3339: &str) -> Result<u64, PolicyError> {
    let bad = || PolicyError("not a UTC time (YYYY-MM-DDTHH:MM:SSZ)".to_string());
    let b = rfc3339.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return Err(bad());
    }
    let (y, m, d) = date_of(&b[..10]).ok_or_else(bad)?;
    let (hh, mm, ss) = (number(&b[11..13]).ok_or_else(bad)?, number(&b[14..16]).ok_or_else(bad)?, number(&b[17..19]).ok_or_else(bad)?);
    if hh > 23 || mm > 59 || ss > 59 {
        return Err(bad());
    }
    let days = days_from_civil(i64::from(y), m, d);
    u64::try_from(days * 86_400 + i64::from(hh * 3600 + mm * 60 + ss)).map_err(|_| bad())
}

/// `YYYY-MM-DD`'s year, month and day, when it is a real date from 1970.
fn date_of(b: &[u8]) -> Option<(u32, u32, u32)> {
    let (y, m, d) = (number(&b[0..4])?, number(&b[5..7])?, number(&b[8..10])?);
    (y >= 1970 && (1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m)).then_some((y, m, d))
}

/// ASCII digits only.
fn number(b: &[u8]) -> Option<u32> {
    b.iter().try_fold(0u32, |acc, &c| c.is_ascii_digit().then(|| acc * 10 + u32::from(c - b'0')))
}

fn days_in_month(y: u32, m: u32) -> u32 {
    match m {
        2 if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's `days_from_civil`).
pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of a day count since 1970-01-01 (H. Hinnant's `civil_from_days`).
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// A list's text: at most 4096 bytes, a JSON array of at most 64 entries, unknown fields refused.
fn parse_list<T: DeserializeOwned>(name: &str, json: &str) -> Result<Vec<T>, PolicyError> {
    parse_capped(name, json, PARAMETER_MAX, ENTRIES_MAX)
}

/// [`parse_list`] with caps of its own (`agent_lists`).
pub(crate) fn parse_capped<T: DeserializeOwned>(name: &str, json: &str, bytes_max: usize, entries_max: usize) -> Result<Vec<T>, PolicyError> {
    if json.len() > bytes_max {
        return Err(PolicyError(format!("{name}: {} bytes, over {bytes_max}", json.len())));
    }
    // serde's own texts quote the values they met: only its position is kept.
    let items: Vec<serde_json::Value> =
        serde_json::from_str(json).map_err(|e| PolicyError(format!("{name}: not a JSON array (line {}, column {})", e.line(), e.column())))?;
    if items.len() > entries_max {
        return Err(PolicyError(format!("{name}: {} entries, over {entries_max}", items.len())));
    }
    items
        .into_iter()
        .enumerate()
        .map(|(i, item)| {
            if !item.is_object() {
                return Err(PolicyError(format!("{name}: entry {i}: not a JSON object")));
            }
            serde_json::from_value(item).map_err(|e| PolicyError(format!("{name}: entry {i}: {}", entry_failure(&e))))
        })
        .collect()
}

/// Why an entry did not type, in words of its own: serde's text quotes the values it met (and an unknown
/// field's name, which a list may hold anything in). A missing field is named: the name is the struct's.
fn entry_failure(e: &serde_json::Error) -> String {
    let text = e.to_string();
    if text.starts_with("unknown field") {
        "an unknown field".to_string()
    } else if let Some(field) = text.strip_prefix("missing field `").and_then(|rest| rest.split('`').next()) {
        format!("no {field}")
    } else {
        "a field of another type".to_string()
    }
}

/// The compact JSON of an already checked and sorted list, at most 4096 bytes.
fn render<T: Serialize>(name: &str, list: &[T]) -> Result<String, PolicyError> {
    render_capped(name, list, PARAMETER_MAX)
}

/// [`render`] with a cap of its own (`agent_lists`).
pub(crate) fn render_capped<T: Serialize>(name: &str, list: &[T], bytes_max: usize) -> Result<String, PolicyError> {
    let text = serde_json::to_string(list).map_err(|_| PolicyError(format!("{name}: does not render as JSON")))?;
    if text.len() > bytes_max {
        return Err(PolicyError(format!("{name}: would be {} bytes, over {bytes_max}", text.len())));
    }
    Ok(text)
}

/// The checks a key entry shares (its id, then its `alg` and key, which are `key`'s to check, then its `not_after`)
/// for entry `i` of the list `name`; its key back.
fn check_key_entry(name: &str, i: usize, id_field: &str, id: &str, key: impl FnOnce() -> Result<KeyRef, String>, not_after: &str) -> Result<KeyRef, PolicyError> {
    let bad = |why: String| PolicyError(format!("{name}: entry {i}: {why}"));
    if !valid_id(id) {
        return Err(bad(format!("{id_field} is not an id ({})", ai_env_source::names::NAME_RULE)));
    }
    let key = key().map_err(bad)?;
    unix_of(not_after).map_err(|e| bad(format!("not_after: {e}")))?;
    Ok(key)
}

/// An Ed25519 key's field, `public_key`.
fn ed25519_key(b64: &str) -> Result<KeyRef, String> {
    PublicKey::parse_b64(b64).map(|key| key.key_ref()).map_err(|e| format!("public_key: {e}"))
}

/// The key a worker entry names: its `alg`'s own field, and never the other's beside it.
fn worker_key(w: &WorkerEntry) -> Result<KeyRef, String> {
    match (Alg::parse(&w.alg), &w.public_key, &w.key_fp) {
        (None, ..) => Err("alg is not ed25519 or ml-dsa-65".to_string()),
        (Some(Alg::Ed25519), None, _) => Err("no public_key".to_string()),
        (Some(Alg::MlDsa65), _, None) => Err("no key_fp".to_string()),
        (Some(Alg::Ed25519), _, Some(_)) => Err("key_fp with alg ed25519".to_string()),
        (Some(Alg::MlDsa65), Some(_), _) => Err("public_key with alg ml-dsa-65".to_string()),
        (Some(Alg::Ed25519), Some(b64), None) => ed25519_key(b64),
        (Some(Alg::MlDsa65), None, Some(fp)) => KeyRef::of_key_fp(fp).map_err(|_| "key_fp is not 64 lowercase hex characters".to_string()),
    }
}

/// No list holds more than 64 entries, an id twice or a key twice; a repeat names both entries.
fn unique<'a>(name: &str, id_field: &str, entries: impl Iterator<Item = (&'a str, Option<KeyRef>)>) -> Result<(), PolicyError> {
    let (mut ids, mut keys, mut n) = (HashMap::new(), HashMap::new(), 0usize);
    for (i, (id, key)) in entries.enumerate() {
        n += 1;
        if let Some(first) = ids.insert(id, i) {
            return Err(PolicyError(format!("{name}: entry {i}: {id_field} repeats entry {first}'s")));
        }
        if let Some((key, first)) = key.and_then(|key| keys.insert(key, i).map(|first| (key, first))) {
            let field = match key.alg() {
                Alg::Ed25519 => "public_key",
                Alg::MlDsa65 => "key_fp",
            };
            return Err(PolicyError(format!("{name}: entry {i}: {field} repeats entry {first}'s (one key, one id)")));
        }
    }
    if n > ENTRIES_MAX {
        return Err(PolicyError(format!("{name}: {n} entries, over {ENTRIES_MAX}")));
    }
    Ok(())
}

fn check_workers(list: &[WorkerEntry]) -> Result<(), PolicyError> {
    let mut checked = Vec::with_capacity(list.len());
    let mut certificates = HashMap::new();
    for (i, w) in list.iter().enumerate() {
        let key = check_key_entry("workers", i, "worker_id", &w.worker_id, || worker_key(w), &w.not_after)?;
        if w.sources.is_empty() || w.sources.len() > SOURCES_MAX {
            return Err(PolicyError(format!("workers: entry {i}: {} source globs, not 1 to {SOURCES_MAX}", w.sources.len())));
        }
        if let Some(j) = w.sources.iter().position(|g| !valid_glob(g)) {
            return Err(PolicyError(format!("workers: entry {i}: sources[{j}] is not a source glob")));
        }
        if let Some(fp) = &w.tls_fp {
            if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err(PolicyError(format!("workers: entry {i}: tls_fp is not 64 lowercase hex characters")));
            }
            if let Some(first) = certificates.insert(fp.as_str(), i) {
                return Err(PolicyError(format!("workers: entry {i}: tls_fp repeats entry {first}'s (one certificate, one worker)")));
            }
        }
        checked.push((w.worker_id.as_str(), Some(key)));
    }
    unique("workers", "worker_id", checked.into_iter())
}

fn check_signers(list: &[SignerEntry]) -> Result<(), PolicyError> {
    let mut checked = Vec::with_capacity(list.len());
    for (i, s) in list.iter().enumerate() {
        let own = || if s.alg == Alg::Ed25519.as_str() { ed25519_key(&s.public_key) } else { Err("alg is not ed25519".to_string()) };
        let key = check_key_entry("token-signers", i, "signer_id", &s.signer_id, own, &s.not_after)?;
        if let Some(grants) = &s.grants {
            check_signer_grants(i, grants)?;
        }
        checked.push((s.signer_id.as_str(), Some(key)));
    }
    unique("token-signers", "signer_id", checked.into_iter())
}

/// R-134: a signer's grant globs, 1 to 16, each a glob, none twice; a text names the entry and the index, never a value.
fn check_signer_grants(i: usize, grants: &[String]) -> Result<(), PolicyError> {
    if grants.is_empty() || grants.len() > SIGNER_GRANTS_MAX {
        return Err(PolicyError(format!("token-signers: entry {i}: {} grant globs, not 1 to {SIGNER_GRANTS_MAX}", grants.len())));
    }
    if let Some(j) = grants.iter().position(|g| !valid_glob(g)) {
        return Err(PolicyError(format!("token-signers: entry {i}: grants[{j}] is not a glob")));
    }
    let mut seen = HashMap::new();
    for (j, glob) in grants.iter().enumerate() {
        if let Some(k) = seen.insert(glob.as_str(), j) {
            return Err(PolicyError(format!("token-signers: entry {i}: grants[{j}] repeats grants[{k}]")));
        }
    }
    Ok(())
}

fn check_grants(list: &[Grant]) -> Result<(), PolicyError> {
    for (i, g) in list.iter().enumerate() {
        if !valid_id(&g.grant_id) {
            return Err(PolicyError(format!("grants: entry {i}: grant_id is not an id ({})", ai_env_source::names::NAME_RULE)));
        }
        if g.allow.is_empty() || g.allow.len() > RULES_MAX {
            return Err(PolicyError(format!("grants: entry {i}: {} rules, not 1 to {RULES_MAX}", g.allow.len())));
        }
        if let Some(j) = g.allow.iter().position(|r| !valid_rule(r)) {
            return Err(PolicyError(format!("grants: entry {i}: allow[{j}] is not a rule (<source-glob>/<op-glob>)")));
        }
        let mut seen = HashMap::new();
        for (j, rule) in g.allow.iter().enumerate() {
            if let Some(first) = seen.insert(rule.as_str(), j) {
                return Err(PolicyError(format!("grants: entry {i}: allow[{j}] repeats allow[{first}]")));
            }
        }
    }
    unique("grants", "grant_id", list.iter().map(|g| (g.grant_id.as_str(), None)))
}

/// A list that does not parse or render (WM-R7): the relay and `ai-env relay` print its text. Phase 0 freezes
/// the name; W chooses its variants. The text names the list, an entry's index, a field and the reason, never
/// a value: the relay logs it (§R-relay.3.5), and the lists name private sources.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PolicyError(String);

impl PolicyError {
    pub(crate) fn new(text: String) -> PolicyError {
        PolicyError(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_keys::{test_key, test_mldsa_key};

    fn key_b64(seed: u8) -> String {
        test_key(seed).public_key().b64()
    }

    fn worker(id: &str, seed: u8) -> WorkerEntry {
        WorkerEntry {
            worker_id: id.into(),
            alg: "ed25519".into(),
            public_key: Some(key_b64(seed)),
            key_fp: None,
            sources: vec!["example-*".into()],
            not_after: "2027-10-29T23:59:59Z".into(),
            tls_fp: None,
        }
    }

    /// WM-T8.
    #[test]
    fn lists_render_sorted_compact_and_parse_back() {
        let list = vec![worker("worker-c", 3), worker("worker-a", 1), worker("worker-b", 2)];
        let text = render_workers(&list).expect("renders");
        let back = parse_workers(&text).expect("parses");
        let ids: Vec<&str> = back.iter().map(|w| w.worker_id.as_str()).collect();
        assert_eq!(ids, ["worker-a", "worker-b", "worker-c"]);
        assert!(!text.contains(' ') && !text.contains('\n'), "compact: {text}");
        assert!(text.starts_with(r#"[{"worker_id":"worker-a","alg":"ed25519","public_key":""#), "{text}");
        assert!(text.contains(r#"","sources":["example-*"],"not_after":"2027-10-29T23:59:59Z"}"#), "{text}");
        let mut sorted = list.clone();
        sorted.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));
        assert_eq!(back, sorted);
        assert_eq!(parse_workers("[]").expect("empty"), vec![]);
        assert_eq!(render_workers(&[]).expect("empty"), "[]");

        let refused = |list: Vec<WorkerEntry>| render_workers(&list).is_err() && parse_workers(&serde_json::to_string(&list).expect("json")).is_err();
        assert!(refused(vec![worker("worker-a", 1), worker("worker-a", 2)]), "a duplicate id");
        assert!(refused(vec![worker("worker-a", 1), worker("worker-b", 1)]), "a key twice");
        let with = |f: &dyn Fn(&mut WorkerEntry)| {
            let mut w = worker("worker-a", 1);
            f(&mut w);
            vec![w]
        };
        assert!(refused(with(&|w| w.alg = "rsa".into())), "alg rsa");
        assert!(refused(with(&|w| w.public_key = Some(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1u8; 31])))), "a 31-byte key");
        assert!(refused(with(&|w| w.not_after = "2027-13-01T00:00:00Z".into())), "month 13");
        assert!(refused(with(&|w| w.sources = (0..17).map(|i| format!("s{i}-*")).collect())), "17 source globs");
        assert!(refused(with(&|w| w.sources = vec![])), "no source glob");
        assert!(refused(with(&|w| w.sources = vec!["A*".into()])), "a bad glob");
        assert!(refused(with(&|w| w.worker_id = "A".into())), "a bad id");
        let unknown = text.replacen(r#""alg""#, r#""extra":1,"alg""#, 1);
        assert_eq!(parse_workers(&unknown).expect_err("an unknown field").to_string(), "workers: entry 0: an unknown field");

        // A text names the list, the entry, the field and the reason, never a value: the relay logs it.
        let planted = "zz-planted";
        let good = serde_json::to_value(worker("worker-a", 1)).expect("json");
        let with = |field: &str, value: serde_json::Value| {
            let mut entry = good.clone();
            entry[field] = value;
            serde_json::to_string(&[entry]).expect("json")
        };
        let mut twice = good.clone();
        twice["worker_id"] = serde_json::json!(planted);
        let mut no_alg = good.clone();
        no_alg.as_object_mut().expect("an object").remove("alg");
        let not_an_id = format!("workers: entry 0: worker_id is not an id ({})", ai_env_source::names::NAME_RULE);
        let workers = [
            (with("worker_id", serde_json::json!(planted.to_uppercase())), not_an_id.as_str()),
            (with("alg", serde_json::json!(planted)), "workers: entry 0: alg is not ed25519 or ml-dsa-65"),
            (with("public_key", serde_json::json!(planted)), "workers: entry 0: public_key: a public key is the standard base64 (with padding) of 32 bytes"),
            (with("sources", serde_json::json!([format!("{planted}/x")])), "workers: entry 0: sources[0] is not a source glob"),
            (with("sources", serde_json::json!(planted)), "workers: entry 0: a field of another type"),
            (with("not_after", serde_json::json!(planted)), "workers: entry 0: not_after: not a UTC time (YYYY-MM-DDTHH:MM:SSZ)"),
            (with(planted, serde_json::json!(1)), "workers: entry 0: an unknown field"),
            (format!("[{no_alg}]"), "workers: entry 0: no alg"),
            (format!("[{}]", [twice.to_string(), twice.to_string()].join(",")), "workers: entry 1: worker_id repeats entry 0's"),
            (format!("[{planted}]"), "workers: not a JSON array (line 1, column 2)"),
            (format!("{:?}", planted), "workers: not a JSON array (line 1, column 12)"),
            (r#"[1]"#.to_string(), "workers: entry 0: not a JSON object"),
        ];
        for (list, want) in workers {
            assert_eq!(parse_workers(&list).expect_err("refused").to_string(), want, "{list}");
        }
        let rules = |allow: serde_json::Value| serde_json::json!([{ "grant_id": planted, "allow": allow }]).to_string();
        let texts = [
            parse_grants(&rules(serde_json::json!([planted]))).expect_err("not a rule").to_string(),
            parse_grants(&rules(serde_json::json!([format!("{planted}/get"), format!("{planted}/get")]))).expect_err("twice").to_string(),
            unix_of(planted).expect_err("not a time").to_string(),
            not_after_of_day(planted).expect_err("not a day").to_string(),
        ];
        assert_eq!(texts[..2], ["grants: entry 0: allow[0] is not a rule (<source-glob>/<op-glob>)", "grants: entry 0: allow[1] repeats allow[0]"]);
        assert!(texts.iter().all(|t| !t.to_lowercase().contains(planted)), "{texts:?}");

        let grant = |id: &str, n: usize| Grant { grant_id: id.into(), allow: (0..n).map(|i| format!("example-{i:02}/get")).collect() };
        assert!(render_grants(&[grant("default", 33)]).is_err(), "33 rules");
        assert!(parse_grants(&serde_json::to_string(&[grant("default", 33)]).expect("json")).is_err());
        let one = Grant { grant_id: "default".into(), allow: vec!["a".into()] };
        assert!(render_grants(std::slice::from_ref(&one)).is_err(), "a rule `a`");
        assert!(parse_grants(r#"[{"grant_id":"default","allow":["a"]}]"#).is_err());
        assert!(parse_grants(r#"[{"grant_id":"default","allow":["a/b","a/b"]}]"#).is_err(), "a rule twice");
        let g = Grant { grant_id: "default".into(), allow: vec!["example-*/list".into(), "example-*/get".into()] };
        let rendered = render_grants(std::slice::from_ref(&g)).expect("renders");
        assert_eq!(rendered, r#"[{"grant_id":"default","allow":["example-*/get","example-*/list"]}]"#);
        assert_eq!(parse_grants(&rendered).expect("parses")[0].allow, ["example-*/get", "example-*/list"]);

        let many: Vec<WorkerEntry> = (0..65).map(|i| worker(&format!("w{i:02}"), i)).collect();
        assert_eq!(render_workers(&many).expect_err("65 entries").to_string(), "workers: 65 entries, over 64");
        let wide: Vec<WorkerEntry> = (0..40).map(|i| worker(&format!("worker-{i:02}"), i)).collect();
        assert!(render_workers(&wide).expect_err("over 4096 bytes").to_string().contains("over 4096"));
        let e = parse_workers(&format!("{}{}", "[]", " ".repeat(4095))).expect_err("4097 bytes");
        assert_eq!(e.to_string(), "workers: 4097 bytes, over 4096");
        let entries = format!("[{}]", vec!["{}"; 65].join(","));
        assert_eq!(parse_workers(&entries).expect_err("65 entries").to_string(), "workers: 65 entries, over 64");
        let small = serde_json::to_string(&(0..65).map(|i| Grant { grant_id: format!("g{i}"), allow: vec!["*/*".into()] }).collect::<Vec<_>>()).expect("json");
        assert!(small.len() <= 4096, "{}", small.len());
        assert_eq!(parse_grants(&small).expect_err("65 entries").to_string(), "grants: 65 entries, over 64");

        assert_eq!(not_after_of_day("2027-10-29").expect("a day"), "2027-10-29T23:59:59Z");
        assert_eq!(unix_of("2027-10-29T23:59:59Z"), Ok(1_824_854_399));
        assert_eq!(unix_of("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(unix_of("2028-02-29T00:00:00Z"), Ok(1_835_395_200));
        for bad in ["2027-02-29T00:00:00Z", "2027-10-29 23:59:59Z", "2027-10-29T24:00:00Z", "2027-10-29T23:59:59", "1969-12-31T23:59:59Z"] {
            assert!(unix_of(bad).is_err(), "{bad}");
        }
        for bad in ["2027-13-01", "2027-1-01", "27-10-29", "2027-10-32"] {
            assert!(not_after_of_day(bad).is_err(), "{bad}");
        }
        assert_eq!(worker("worker-a", 1).not_after_unix(), 1_824_854_399);
        assert_eq!(worker("worker-a", 1).key_ref(), Some(test_key(1).public_key().key_ref()));

        let rules = ["example-*/get", "*/list"];
        let g = Grant { grant_id: "default".into(), allow: rules.iter().map(|r| r.to_string()).collect() };
        for (source, op) in [("example-a", "get"), ("example-a", "put"), ("other", "list"), ("other", "get")] {
            assert_eq!(g.allows(source, op), rules.iter().any(|r| rule_match(r, source, op)), "{source}/{op}");
        }
        let w = WorkerEntry { sources: vec!["example-*".into(), "logs".into()], ..worker("worker-a", 1) };
        for source in ["example-a", "logs", "logs-b", "other"] {
            assert_eq!(w.allows_source(source), w.sources.iter().any(|g| glob_match(g, source)), "{source}");
        }
        for (days, date) in [(0, (1970, 1, 1)), (19_843, (2024, 4, 30)), (-1, (1969, 12, 31)), (11_016, (2000, 2, 29))] {
            assert_eq!(civil_from_days(days), date);
            assert_eq!(days_from_civil(date.0, date.1, date.2), days);
        }
    }

    /// An ML-DSA-65 key goes by its SHA-256 in a worker entry, an Ed25519 key is there itself, and an entry that says
    /// both, neither or the other algorithm's is refused.
    #[test]
    fn a_worker_entry_names_its_key_by_its_algorithm() {
        let mldsa_ref = |seed: u8| KeyRef::MlDsa65(*test_mldsa_key(seed).public_key().digest());
        let mldsa = |id: &str, seed: u8| {
            let (alg, public_key, key_fp) = key_fields(&mldsa_ref(seed));
            WorkerEntry { alg, public_key, key_fp, ..worker(id, seed) }
        };
        let fp = |seed: u8| test_mldsa_key(seed).public_key().key_fp();
        let ed25519 = test_key(1).public_key().key_ref();
        assert_eq!(key_fields(&ed25519), ("ed25519".to_string(), Some(key_b64(1)), None));
        assert_eq!(key_fields(&mldsa_ref(1)), ("ml-dsa-65".to_string(), None, Some(fp(1))));

        // The bytes of an Ed25519 entry are those of a list that knows no other algorithm.
        let plain = format!(
            r#"{{"worker_id":"worker-a","alg":"ed25519","public_key":"{}","sources":["example-*"],"not_after":"2027-10-29T23:59:59Z"}}"#,
            key_b64(1)
        );
        assert_eq!(render_workers(&[worker("worker-a", 1)]).expect("renders"), format!("[{plain}]"));
        let named = format!(
            r#"{{"worker_id":"worker-b","alg":"ml-dsa-65","key_fp":"{}","sources":["example-*"],"not_after":"2027-10-29T23:59:59Z"}}"#,
            fp(1)
        );
        assert_eq!(named.len(), plain.len() + 18);
        let text = render_workers(&[mldsa("worker-b", 1), worker("worker-a", 1)]).expect("renders");
        assert_eq!(text, format!("[{plain},{named}]"));
        let back = parse_workers(&text).expect("parses");
        assert_eq!(back, [worker("worker-a", 1), mldsa("worker-b", 1)]);
        assert_eq!(back.iter().map(WorkerEntry::key_ref).collect::<Vec<_>>(), [Some(ed25519), Some(mldsa_ref(1))]);

        // `null` is the absent field, for the algorithm that has none there and for the one that needs it.
        let with = |entry: &WorkerEntry, field: &str, value: serde_json::Value| {
            let mut entry = serde_json::to_value(entry).expect("json");
            entry[field] = value;
            serde_json::to_string(&[entry]).expect("json")
        };
        let null = serde_json::Value::Null;
        assert_eq!(parse_workers(&with(&worker("worker-a", 1), "key_fp", null.clone())).expect("parses"), [worker("worker-a", 1)]);
        assert_eq!(parse_workers(&with(&mldsa("worker-b", 1), "public_key", null.clone())).expect("parses"), [mldsa("worker-b", 1)]);
        let text_of = |list: &str| parse_workers(list).expect_err("refused").to_string();
        assert_eq!(text_of(&with(&worker("worker-a", 1), "public_key", null.clone())), "workers: entry 0: no public_key");
        assert_eq!(text_of(&with(&mldsa("worker-b", 1), "key_fp", null)), "workers: entry 0: no key_fp");

        let refused = |list: &[WorkerEntry]| {
            let rendered = render_workers(list).expect_err("render refuses").to_string();
            let parsed = parse_workers(&serde_json::to_string(list).expect("json")).expect_err("parse refuses").to_string();
            assert_eq!(rendered, parsed, "one check on both sides");
            rendered
        };
        let other = WorkerEntry { alg: "ml-dsa-87".into(), ..mldsa("worker-b", 1) };
        assert_eq!((other.key_ref(), refused(std::slice::from_ref(&other))), (None, "workers: entry 0: alg is not ed25519 or ml-dsa-65".to_string()));
        // Each algorithm's own field first: an entry that has the other's alone lacks its own.
        for (entry, want) in [
            (WorkerEntry { public_key: None, ..worker("worker-a", 1) }, "no public_key"),
            (WorkerEntry { key_fp: None, ..mldsa("worker-b", 1) }, "no key_fp"),
            (WorkerEntry { alg: "ed25519".into(), ..mldsa("worker-b", 1) }, "no public_key"),
            (WorkerEntry { alg: "ml-dsa-65".into(), ..worker("worker-a", 1) }, "no key_fp"),
            (WorkerEntry { key_fp: Some(fp(1)), ..worker("worker-a", 1) }, "key_fp with alg ed25519"),
            (WorkerEntry { public_key: Some(key_b64(1)), ..mldsa("worker-b", 1) }, "public_key with alg ml-dsa-65"),
        ] {
            assert_eq!((entry.key_ref(), refused(std::slice::from_ref(&entry))), (None, format!("workers: entry 0: {want}")));
        }
        let upper = fp(1).to_uppercase();
        assert_ne!(upper, fp(1), "a digest with letters");
        for bad in [fp(1)[..63].to_string(), format!("{}0", fp(1)), upper, format!("{}g", &fp(1)[..63]), key_b64(1), String::new()] {
            let text = refused(&[WorkerEntry { key_fp: Some(bad.clone()), ..mldsa("worker-b", 1) }]);
            assert_eq!(text, "workers: entry 0: key_fp is not 64 lowercase hex characters", "{bad:?}");
        }

        // One key, one id, whichever algorithm; one seed's two keys are two keys.
        assert_eq!(refused(&[mldsa("worker-a", 1), worker("worker-b", 1), mldsa("worker-c", 1)]), "workers: entry 2: key_fp repeats entry 0's (one key, one id)");
        assert_eq!(refused(&[worker("worker-a", 1), mldsa("worker-b", 1), worker("worker-c", 1)]), "workers: entry 2: public_key repeats entry 0's (one key, one id)");

        // An entry with every fault names them in the fields' order, one after the other as each is put right.
        let good = mldsa("worker-b", 1);
        let mut entry = WorkerEntry {
            worker_id: "A".into(),
            alg: "rsa".into(),
            public_key: None,
            key_fp: Some("x".into()),
            sources: vec![],
            not_after: "never".into(),
            tls_fp: Some("x".into()),
        };
        let mut seen = Vec::new();
        let steps: [&dyn Fn(&mut WorkerEntry); 6] = [
            &|w| w.worker_id = good.worker_id.clone(),
            &|w| w.alg = good.alg.clone(),
            &|w| w.key_fp = good.key_fp.clone(),
            &|w| w.not_after = good.not_after.clone(),
            &|w| w.sources = good.sources.clone(),
            &|w| w.tls_fp = None,
        ];
        for step in steps {
            let text = refused(std::slice::from_ref(&entry));
            seen.push(text["workers: entry 0: ".len()..].split([' ', ':', '[']).next().expect("a word").to_string());
            step(&mut entry);
        }
        assert_eq!(seen, ["worker_id", "alg", "key_fp", "not_after", "0", "tls_fp"]);
        assert_eq!(entry, good);
        assert!(render_workers(&[entry]).is_ok());

        // A token signer's key stays Ed25519.
        let signer = SignerEntry {
            signer_id: "mac".into(),
            alg: "ml-dsa-65".into(),
            public_key: key_b64(7),
            not_after: "2027-10-29T23:59:59Z".into(),
            grants: None,
        };
        assert_eq!(render_signers(std::slice::from_ref(&signer)).expect_err("refused").to_string(), "token-signers: entry 0: alg is not ed25519");
        assert!(render_signers(&[SignerEntry { alg: "ed25519".into(), ..signer }]).is_ok());
    }

    /// WM-T52. The relay parses the workers list with this module's `parse_workers` (LD-R5).
    #[test]
    fn a_worker_entry_carries_an_optional_tls_fp() {
        // Fingerprints of one-byte stand-ins for certificates, made at run time.
        let fp = |seed: u8| crate::certs::tls_fp(&[seed]);
        let plain = worker("worker-a", 1);
        let text = render_workers(std::slice::from_ref(&plain)).expect("renders");
        assert!(!text.contains("tls_fp"), "absent renders without the key: {text}");
        assert_eq!(parse_workers(&text).expect("parses"), vec![plain]);

        let with = WorkerEntry { tls_fp: Some(fp(1)), ..worker("worker-a", 1) };
        let text = render_workers(std::slice::from_ref(&with)).expect("renders");
        assert!(text.ends_with(&format!(r#","not_after":"2027-10-29T23:59:59Z","tls_fp":"{}"}}]"#, fp(1))), "after not_after: {text}");
        assert_eq!(parse_workers(&text).expect("parses"), vec![with.clone()]);
        let mixed = vec![WorkerEntry { tls_fp: Some(fp(2)), ..worker("worker-b", 2) }, worker("worker-c", 3), with.clone()];
        let text = render_workers(&mixed).expect("renders");
        assert_eq!(parse_workers(&text).expect("parses").iter().map(|w| w.tls_fp.clone()).collect::<Vec<_>>(), [Some(fp(1)), Some(fp(2)), None]);

        let upper = fp(1).to_uppercase();
        assert_ne!(upper, fp(1), "a fingerprint with letters");
        let refused = |list: &[WorkerEntry]| {
            let rendered = render_workers(list).expect_err("render refuses").to_string();
            let parsed = parse_workers(&serde_json::to_string(list).expect("json")).expect_err("parse refuses").to_string();
            assert_eq!(rendered, parsed);
            rendered
        };
        for bad in [fp(1)[..63].to_string(), format!("{}0", fp(1)), upper, format!("{}g", &fp(1)[..63]), String::new()] {
            let text = refused(&[WorkerEntry { tls_fp: Some(bad.clone()), ..worker("worker-a", 1) }]);
            assert_eq!(text, "workers: entry 0: tls_fp is not 64 lowercase hex characters", "{bad:?}");
            assert!(bad.is_empty() || !text.to_lowercase().contains(&bad[..16].to_lowercase()), "no value in {text}");
        }
        let twice = [WorkerEntry { tls_fp: Some(fp(1)), ..worker("worker-a", 1) }, WorkerEntry { tls_fp: Some(fp(1)), ..worker("worker-b", 2) }];
        assert_eq!(refused(&twice), "workers: entry 1: tls_fp repeats entry 0's (one certificate, one worker)");
        let unknown = render_workers(std::slice::from_ref(&with)).expect("renders").replacen(r#""tls_fp""#, r#""tls_fp2""#, 1);
        assert_eq!(parse_workers(&unknown).expect_err("an unknown field").to_string(), "workers: entry 0: an unknown field");
        let typed = render_workers(std::slice::from_ref(&with)).expect("renders").replacen(&format!(r#""{}""#, fp(1)), "1", 1);
        assert_eq!(parse_workers(&typed).expect_err("a number").to_string(), "workers: entry 0: a field of another type");
    }

    /// WM-T62 (R-134). The relay parses the token signers with this module's `parse_signers` (LD-R5).
    #[test]
    fn a_signer_entry_carries_optional_grant_globs() {
        let signer = |id: &str, seed: u8, grants: Option<&[&str]>| SignerEntry {
            signer_id: id.into(),
            alg: "ed25519".into(),
            public_key: key_b64(seed),
            not_after: "2027-10-29T23:59:59Z".into(),
            grants: grants.map(|g| g.iter().map(|s| (*s).to_string()).collect()),
        };
        // Absent: parses to None, and renders without the key, today's text byte for byte.
        let plain = signer("mac", 7, None);
        let text = render_signers(std::slice::from_ref(&plain)).expect("renders");
        assert_eq!(text, format!(r#"[{{"signer_id":"mac","alg":"ed25519","public_key":"{}","not_after":"2027-10-29T23:59:59Z"}}]"#, key_b64(7)));
        assert_eq!(parse_signers(&text).expect("parses"), vec![plain.clone()]);

        // Present: after not_after, sorted by the render, and it parses back to itself.
        let bound = signer("mac-b", 8, Some(&["g-z", "g-a", "default"]));
        let text = render_signers(std::slice::from_ref(&bound)).expect("renders");
        assert!(text.ends_with(r#","not_after":"2027-10-29T23:59:59Z","grants":["default","g-a","g-z"]}]"#), "{text}");
        let back = parse_signers(&text).expect("parses");
        assert_eq!(back, vec![signer("mac-b", 8, Some(&["default", "g-a", "g-z"]))]);
        assert_eq!(render_signers(&back).expect("renders"), text, "a rendered list parses back to itself");
        // One entry's globs and another's absence side by side; the 16 and the `*` are allowed.
        let sixteen: Vec<String> = (0..SIGNER_GRANTS_MAX).map(|i| format!("g{i:02}")).collect();
        let many: Vec<&str> = sixteen.iter().map(String::as_str).collect();
        let mixed = vec![signer("mac-c", 9, Some(&many)), plain.clone(), signer("mac-b", 8, Some(&["*"]))];
        let text = render_signers(&mixed).expect("renders");
        let back = parse_signers(&text).expect("parses");
        assert_eq!(back.iter().map(|s| s.grants.as_ref().map(Vec::len)).collect::<Vec<_>>(), [None, Some(1), Some(16)], "by id: {text}");

        // Refused on both sides, with one text: the count, a glob out of WM-R1's grammar, a repeat.
        let refused = |entries: &[SignerEntry]| {
            let rendered = render_signers(entries).expect_err("render refuses").to_string();
            let parsed = parse_signers(&serde_json::to_string(entries).expect("json")).expect_err("parse refuses").to_string();
            assert_eq!(rendered, parsed, "one check on both sides");
            rendered
        };
        assert_eq!(refused(&[signer("mac", 7, Some(&[]))]), "token-signers: entry 0: 0 grant globs, not 1 to 16");
        let seventeen: Vec<String> = (0..17).map(|i| format!("g{i:02}")).collect();
        let over: Vec<&str> = seventeen.iter().map(String::as_str).collect();
        assert_eq!(refused(&[plain.clone(), signer("mac-b", 8, Some(&over))]), "token-signers: entry 1: 17 grant globs, not 1 to 16");
        let planted = "zz-planted";
        for bad in ["ZZ-PLANTED", "zz-planted/x", "", "-zz-planted", "zz-planted*****"] {
            let text = refused(&[signer("mac", 7, Some(&["g-a", bad]))]);
            assert_eq!(text, "token-signers: entry 0: grants[1] is not a glob", "{bad:?}");
            assert!(!text.to_lowercase().contains(planted), "no value in {text}");
        }
        assert_eq!(refused(&[signer("mac", 7, Some(&["g-a", "g-b", "g-a"]))]), "token-signers: entry 0: grants[2] repeats grants[0]");
        assert_eq!(refused(&[signer("mac", 7, Some(&["g-a", "g-b", "g-b"]))]), "token-signers: entry 0: grants[2] repeats grants[1]");
        // The field's own type; an unknown field beside it stays refused; `null` is the absent field.
        let good = serde_json::to_value(&plain).expect("json");
        let with = |value: serde_json::Value| {
            let mut entry = good.clone();
            entry["grants"] = value;
            serde_json::to_string(&[entry]).expect("json")
        };
        assert_eq!(parse_signers(&with(serde_json::json!(planted))).expect_err("a string").to_string(), "token-signers: entry 0: a field of another type");
        assert_eq!(parse_signers(&with(serde_json::json!([1]))).expect_err("a number").to_string(), "token-signers: entry 0: a field of another type");
        assert_eq!(parse_signers(&with(serde_json::Value::Null)).expect("null").first().map(|s| s.grants.clone()), Some(None));
        let unknown = with(serde_json::json!(["g-a"])).replacen(r#""grants""#, r#""grants2""#, 1);
        assert_eq!(parse_signers(&unknown).expect_err("an unknown field").to_string(), "token-signers: entry 0: an unknown field");
        // Each glob matches a grant id as the relay asks it (R-135).
        assert!(glob_match("g-*", "g-a") && glob_match("default", "default") && glob_match("*", "any") && !glob_match("g-*", "default"));
    }
}
