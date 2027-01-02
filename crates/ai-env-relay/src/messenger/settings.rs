//! The messenger's settings: seven names of the relay's environment, all or none.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::config::{PRIVATE_ADDR, PUBLIC_ADDR};
use crate::net::Callers;

/// The names, in the order of [`Settings`]'s fields.
pub const NAMES: [&str; 7] = [
    "AI_ENV_RELAY_MESSENGER_ADDR",
    "AI_ENV_RELAY_MESSENGER_REGION",
    "AI_ENV_RELAY_MESSENGER_TABLE",
    "AI_ENV_RELAY_MESSENGER_BUCKET",
    "AI_ENV_RELAY_MESSENGER_AWS_FILE",
    "AI_ENV_RELAY_MESSENGER_STATE_DIR",
    "AI_ENV_RELAY_MESSENGER_LOG",
];

/// Where the messenger listens, keeps its records and writes its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Its port, on every address: at `[::]` for the callers of both families.
    pub addr: SocketAddr,
    /// Who may knock there: the two sides of the relay's own settings.
    pub callers: Callers,
    /// The AWS region of the table and the bucket.
    pub region: String,
    /// The DynamoDB table.
    pub table: String,
    /// The S3 bucket.
    pub bucket: String,
    /// The file with the short-lived keys and the addresses of both services, which a root unit writes.
    pub aws_file: PathBuf,
    /// A folder in memory that outlives a restart of this program.
    pub state_dir: PathBuf,
    /// The log that the server's own log program sends to CloudWatch.
    pub log: PathBuf,
}

/// What the environment says about the messenger.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Wanted {
    /// None of the names: there is no messenger.
    #[default]
    No,
    /// All of them, and good.
    Yes(Settings),
    /// Some, or a bad value: the relay runs as always, and the messenger stays off for this reason.
    Broken(String),
}

impl Wanted {
    /// Reads `get`, the environment. It never fails: a fault here must not stop the relay. Its texts name a setting and
    /// never show a value.
    pub fn from(get: impl Fn(&str) -> Option<String>) -> Wanted {
        let missing: Vec<&str> = NAMES.into_iter().filter(|name| get(name).is_none()).collect();
        if missing.len() == NAMES.len() {
            return Wanted::No;
        }
        if !missing.is_empty() {
            return Wanted::Broken(format!("not set: {} (the messenger needs all seven names, or none)", missing.join(", ")));
        }
        read(&get).map_or_else(Wanted::Broken, Wanted::Yes)
    }
}

/// All seven values, each checked.
fn read(get: &impl Fn(&str) -> Option<String>) -> Result<Settings, String> {
    let [addr, region, table, bucket, aws_file, state_dir, log] = NAMES;
    // The value of `name` if it is `good`, which `what` describes.
    let value = |name: &str, what: &str, good: fn(&str) -> bool| get(name).filter(|v| good(v)).ok_or_else(|| format!("{name}: it must be {what}"));
    let path = |name| value(name, "an absolute path", |v| Path::new(v).is_absolute()).map(PathBuf::from);
    let port = |name| get(name)?.parse::<SocketAddr>().ok().map(|a| a.port());
    let addr = match get(addr).and_then(|v| v.parse::<SocketAddr>().ok()) {
        Some(a) if ![0, 443, 7443].contains(&a.port()) && ![port(PUBLIC_ADDR), port(PRIVATE_ADDR)].contains(&Some(a.port())) => a,
        _ => return Err(format!("{addr}: it must be an IP address and a port of its own, neither 0 nor one of the relay's two others")),
    };
    Ok(Settings {
        addr,
        // The relay reads them itself too, and does not start without them. Their texts show values.
        callers: Callers::read(get).map_err(|_| "the relay's settings do not say who its callers are".to_string())?,
        region: value(region, "an AWS region", |v| v.len() <= 32 && v.starts_with(|c: char| c.is_ascii_lowercase()) && v.bytes().all(lower))?,
        table: value(table, "a table's name", |v| (3..=255).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)))?,
        // S3 allows dots too. The bucket's name is a part of a host name here, and Amazon's certificate covers no dots in it.
        bucket: value(bucket, "a bucket's name without dots", |v| {
            (3..=63).contains(&v.len()) && v.bytes().all(lower) && !v.starts_with('-') && !v.ends_with('-')
        })?,
        aws_file: path(aws_file)?,
        state_dir: path(state_dir)?,
        log: path(log)?,
    })
}

/// What a region and a bucket are made of.
fn lower(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PRIVATE_PEERS;
    use std::collections::BTreeMap;

    const GOOD: [&str; 7] = ["[::]:8443", "eu-central-1", "ai-env-messages", "ai-env-messages-1", "/run/aws/aws.json", "/run/state", "/run/state/messenger.log"];

    /// The environment with these values, `others` first.
    fn from(others: &[(&str, &str)], values: &[(&str, &str)]) -> Wanted {
        let env: BTreeMap<String, String> = [(PRIVATE_PEERS, "10.42.1.0/24")].iter().chain(others).chain(values).map(|(n, v)| (n.to_string(), v.to_string())).collect();
        Wanted::from(|name| env.get(name).cloned())
    }

    fn good() -> Vec<(&'static str, &'static str)> {
        NAMES.into_iter().zip(GOOD).collect()
    }

    /// All good but the one at `n`.
    fn with(n: usize, value: &str) -> Wanted {
        let mut values = good();
        values[n].1 = value;
        from(&[], &values)
    }

    #[test]
    fn all_seven_names_or_none() {
        assert_eq!(from(&[], &[]), Wanted::No);
        assert_eq!(from(&[(PUBLIC_ADDR, "10.42.0.20:443"), ("AI_ENV_RELAY_MESSENGER_OTHER", "x")], &[]), Wanted::No);
        let Wanted::Yes(settings) = from(&[], &good()) else { panic!("refused") };
        assert_eq!(settings.addr, "[::]:8443".parse().expect("an address"));
        let texts = [&settings.region, &settings.table, &settings.bucket];
        assert_eq!(texts, [GOOD[1], GOOD[2], GOOD[3]]);
        let paths = [&settings.aws_file, &settings.state_dir, &settings.log];
        assert_eq!(paths, [Path::new(GOOD[4]), Path::new(GOOD[5]), Path::new(GOOD[6])]);
        for n in 0..NAMES.len() {
            let mut values = good();
            let (name, _) = values.remove(n);
            let Wanted::Broken(why) = from(&[], &values) else { panic!("{name} is missing") };
            assert!(why.contains(name) && NAMES.iter().filter(|other| why.contains(**other)).count() == 1, "{why}");
            assert!(matches!(from(&[], &good()[n..=n]), Wanted::Broken(_)), "{name} alone");
        }
    }

    /// A bad value names its setting, and is not shown.
    #[test]
    fn a_bad_value_is_refused_by_its_name() {
        let long = |n: usize| "a".repeat(n);
        let bad: [(usize, &[&str]); 7] = [
            (0, &["", "8443", ":8443", "0.0.0.0", "relay:8443", "0.0.0.0:0", "0.0.0.0:443", "[::]:443", "[::]:7443", "[::]", "::", "[::]:0", "0.0.0.0:65536", " 0.0.0.0:8443"]),
            (1, &["", "EU-CENTRAL-1", "eu central", "1-eu", "-eu", "eu.central", "eu/central", &long(33)]),
            (2, &["", "ab", "my table", "table/1", "t\u{e4}ble", &long(256)]),
            (3, &["", "ab", "Bucket", "my.bucket", "-bucket", "bucket-", "my_bucket", "bucket/x", &long(64)]),
            (4, &["", "aws.json", "./aws.json", "~/aws.json"]),
            (5, &["", "run"]),
            (6, &["", "messenger.log"]),
        ];
        for (n, values) in bad {
            for value in values {
                let Wanted::Broken(why) = with(n, value) else { panic!("{}: {value:?} passes", NAMES[n]) };
                assert!(why.starts_with(&format!("{}: ", NAMES[n])), "{why}");
                assert!(value.len() < 5 || !why.contains(value.trim()), "{why}");
            }
        }
        for (n, value) in [(0, "[::]:8443"), (1, "us-east-1"), (2, "A_b.c-9"), (3, "abc"), (2, &long(255)), (3, &long(63))] {
            assert!(matches!(with(n, value), Wanted::Yes(_)), "{value}");
        }
    }

    /// Without them nobody could be let in.
    #[test]
    fn the_callers_are_the_relays_own() {
        let Wanted::Yes(settings) = from(&[], &good()) else { panic!("refused") };
        assert_eq!(settings.callers.of([10, 42, 1, 7].into()), Some(crate::net::Caller::Inside));
        assert_eq!(settings.callers.of([10, 42, 2, 7].into()), None);
        let Wanted::Broken(why) = from(&[(PRIVATE_PEERS, "10.42.1.0/33")], &good()) else { panic!("no network") };
        assert!(why.contains("callers") && !why.contains("/33"), "{why}");
    }

    #[test]
    fn the_port_is_none_of_the_two_other_faces() {
        for name in [PUBLIC_ADDR, PRIVATE_ADDR] {
            assert!(matches!(from(&[(name, "10.42.0.20:8443")], &good()), Wanted::Broken(why) if why.starts_with(NAMES[0])), "{name}");
            assert!(matches!(from(&[(name, "10.42.0.20:8444")], &good()), Wanted::Yes(_)), "{name}");
        }
    }
}
