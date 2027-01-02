//! What this Mac records of each worker's pushes, `state/workers/<ID>.toml` (microvm61b), and the two commands
//! that read it with no AWS call and no Touch ID:
//! - `ai-env worker status [<ID>]`: the last push (version, fingerprint, when), whether the container changed
//!   since, and each JWT's days left (`[warn]` under 7 days, `[NO ]` once expired: exit 1);
//! - `ai-env worker server-config <ID>`: the server's non-secret settings from `state/infra.toml`, as `KEY=VALUE`
//!   lines: the relay's address and name, the region, the Roles Anywhere ARNs and the parameter.
//!
//! The record holds ids, numbers, names and hashes, never a value: the container file's SHA-256 (what `push
//! --if-changed` compares; after a `--prev` push also the SHA-256 of the container it rolled back from), the version
//! SSM answered, the fingerprint, the names, when, and each JWT's `exp`.
use super::{checked_id, container_name, container_path, containers_dir, parameter_name, valid_worker_id, WORKER_PARAMETER_PREFIX};
use crate::bridge::config::{Paths, REGION};
use crate::bridge::creds::ensure_private_dir;
use crate::bridge::infra::{read_infra_state, worker_role_arn, write_atomic_mode, InfraState};
use crate::bridge::registry::read_regular_file;
use crate::bridge::relay::cli::{say, HINT};
use crate::errors::{CliError, Result};
use crate::wire::time::{parse_rfc3339_utc, unix_now};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

const DAY_S: u64 = 86_400;
/// `worker status` warns of a JWT with fewer days left than this.
pub const STATUS_WARN_DAYS: u64 = 7;

/// `state/workers/<id>.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkerState {
    pub worker_id: String,
    pub parameter: String,
    pub version: u64,
    pub fp16: String,
    /// The SHA-256 of the sealed file pushed: what `push --if-changed` compares.
    pub container_sha256: String,
    pub names: Vec<String>,
    /// RFC 3339 UTC.
    pub pushed_at: String,
    /// `prev` when `--prev` pushed `<id>.env.prev`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// With `from = prev`: the SHA-256 of the container that push rolled back from (none without a container).
    /// `push --if-changed` and `import --push` never send that container again, only once it changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolled_back_sha256: Option<String>,
    /// Each JWT-shaped variable's `exp`, RFC 3339 UTC.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub jwt_exp: BTreeMap<String, String>,
}

/// `state/workers`.
#[must_use]
pub fn states_dir(paths: &Paths) -> PathBuf {
    paths.root.join("state").join("workers")
}

/// `state/workers/<id>.toml` as messages name it.
#[must_use]
pub fn state_name(id: &str) -> String {
    format!("state/workers/{id}.toml")
}

/// The record of `id`'s last push, `None` before the first. `Err` names the file when it cannot be read or parsed.
pub fn read(paths: &Paths, id: &str) -> std::result::Result<Option<WorkerState>, String> {
    let path = states_dir(paths).join(format!("{id}.toml"));
    let Some(text) = read_regular_file(&path).map_err(|e| format!("{}: {e}", state_name(id)))? else { return Ok(None) };
    toml::from_str(&text).map(Some).map_err(|e| format!("{} does not parse: {}", state_name(id), e.message()))
}

/// Write `state` atomically (0600, its directory 0700).
pub fn write(paths: &Paths, state: &WorkerState) -> Result<()> {
    let dir = states_dir(paths);
    ensure_private_dir(&dir)?;
    let body = toml::to_string_pretty(state).map_err(|e| CliError::Msg(format!("{}: {e}", state_name(&state.worker_id))))?;
    let text = format!("# Written by `ai-env worker push`: what was pushed, never a value.\n{body}");
    write_atomic_mode(&dir.join(format!("{}.toml", state.worker_id)), text.as_bytes(), 0o600)?;
    Ok(())
}

/// What a row says (`relay status`'s marks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Ok,
    /// A finding: exit 1.
    No,
    Warn,
    Note,
}

impl Mark {
    fn bracket(self) -> &'static str {
        match self {
            Mark::Ok => "[ok ]",
            Mark::No => "[NO ]",
            Mark::Warn => "[warn]",
            Mark::Note => "[-  ]",
        }
    }
}

/// The ids of every worker this Mac holds a container or a record of, sorted.
fn worker_ids(paths: &Paths) -> Vec<String> {
    let mut ids = std::collections::BTreeSet::new();
    for (dir, suffix) in [(containers_dir(paths), ".env"), (states_dir(paths), ".toml")] {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(suffix)) else { continue };
            if valid_worker_id(id) && entry.file_type().is_ok_and(|t| t.is_file()) {
                ids.insert(id.to_string());
            }
        }
    }
    ids.into_iter().collect()
}

/// `id`'s rows at `now`.
fn rows(paths: &Paths, id: &str, now: u64) -> Vec<(Mark, String)> {
    let mut out = Vec::new();
    let container = read_regular_file(&container_path(paths, id)).ok().flatten();
    let record = match read(paths, id) {
        Ok(r) => r,
        Err(e) => {
            out.push((Mark::No, format!("{id}: {e}")));
            return out;
        }
    };
    let Some(record) = record else {
        match container {
            Some(_) => out.push((Mark::Note, format!("{id}: sealed in {}, never pushed from this Mac: ai-env worker push {id}", container_name(id)))),
            None => out.push((Mark::No, format!("{id}: no config sealed ({}) and none pushed: ai-env worker import {id} --map FILE", container_name(id)))),
        }
        return out;
    };
    let from = if record.from.as_deref() == Some("prev") { format!(" from {}.prev", container_name(id)) } else { String::new() };
    out.push((Mark::Ok, format!("{id}: {} v{} fp {} pushed {}{from} ({} names)", record.parameter, record.version, record.fp16, record.pushed_at, record.names.len())));
    match container.map(|text| super::canon::sha256_hex(text.as_bytes())) {
        None => out.push((Mark::Warn, format!("{id}: {} does not exist: a token's renewal needs it (ai-env worker import {id} --map FILE)", container_name(id)))),
        Some(sha) if record.rolled_back_sha256.as_deref() == Some(sha.as_str()) => out.push((
            Mark::Warn,
            format!("{id}: {} is the config v{} rolled back from: fix it (ai-env worker edit {id}, or ai-env worker import {id} --map FILE --update), then ai-env worker push {id}", container_name(id), record.version),
        )),
        Some(sha) if sha != record.container_sha256 => {
            out.push((Mark::Warn, format!("{id}: {} changed since v{}: ai-env worker push {id}", container_name(id), record.version)));
        }
        Some(_) => {}
    }
    for (name, exp) in &record.jwt_exp {
        let Some(at) = parse_rfc3339_utc(exp) else {
            out.push((Mark::No, format!("{id}: {name}: its recorded exp {exp:?} does not parse: ai-env worker push {id}")));
            continue;
        };
        let renew = format!("renew it, then ai-env worker import {id} --map FILE --only {name} --update --push");
        if at <= now {
            out.push((Mark::No, format!("{id}: {name} expired {exp} ({} d ago): {renew}", (now - at) / DAY_S)));
        } else if at - now < STATUS_WARN_DAYS * DAY_S {
            out.push((Mark::Warn, format!("{id}: {name} expires {exp} ({} d left): {renew}", (at - now) / DAY_S)));
        } else {
            out.push((Mark::Ok, format!("{id}: {name} expires {exp} ({} d left)", (at - now) / DAY_S)));
        }
    }
    out
}

/// `ai-env worker status [<ID>]`: no AWS call, no Touch ID; exit 1 when a row is `[NO ]`.
pub fn cmd_status(id: Option<&str>) -> Result<()> {
    let paths = Paths::resolve()?;
    let ids = match id {
        Some(id) => vec![checked_id(id)?.to_string()],
        None => worker_ids(&paths),
    };
    if ids.is_empty() {
        say(&format!("{} no worker config on this Mac: ai-env worker import ID --map FILE", Mark::Note.bracket()));
        return Ok(());
    }
    let now = unix_now();
    let mut findings = 0usize;
    for id in &ids {
        for (mark, line) in rows(&paths, id, now) {
            findings += usize::from(mark == Mark::No);
            say(&format!("{} {line}", mark.bracket()));
        }
    }
    if findings > 0 {
        return Err(CliError::Msg("worker status: see the [NO ] rows".into()));
    }
    Ok(())
}

/// `id`'s server settings from `state`: `Err` names every output missing (or of another shape) and the command
/// that records them. They are the old relay's: a relay behind the bastion has no address that a server could dial.
pub fn server_config(state: &InfraState, id: &str) -> std::result::Result<Vec<(&'static str, String)>, String> {
    let account = state.account_id.clone().or_else(|| crate::bridge::awscli::arn_account(&state.image_arn).map(str::to_string)).unwrap_or_default();
    let mut missing = Vec::new();
    let relay = state.relay_public_ip.as_deref().filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok());
    if relay.is_none() {
        missing.push("relay_public_ip".to_string());
    }
    let anchor = state.worker_trust_anchor_arn.as_deref().filter(|a| crate::bridge::infra::is_rolesanywhere_arn(a, "trust-anchor", &account));
    if anchor.is_none() {
        missing.push("worker_trust_anchor_arn".to_string());
    }
    let profile = state.worker_profile_arn.as_deref().filter(|a| crate::bridge::infra::is_rolesanywhere_arn(a, "profile", &account));
    if profile.is_none() {
        missing.push("worker_profile_arn".to_string());
    }
    let role_want = worker_role_arn(&account, id);
    let role = state.worker_role_arns.as_ref().and_then(|m| m.get(id)).filter(|r| **r == role_want);
    if role.is_none() {
        missing.push(format!("worker_role_arns.{id}"));
    }
    if state.worker_parameter_prefix.as_deref().is_some_and(|p| p != WORKER_PARAMETER_PREFIX) {
        missing.push(format!("worker_parameter_prefix {WORKER_PARAMETER_PREFIX}"));
    }
    match (relay, anchor, profile, role) {
        (Some(relay), Some(anchor), Some(profile), Some(role)) if missing.is_empty() => Ok(vec![
            ("AI_ENV_RELAY", format!("{relay}:443")),
            ("AI_ENV_RELAY_SERVER_NAME", ai_env_worker::certs::RELAY_DNS.to_string()),
            ("REGION", REGION.to_string()),
            ("TRUST_ANCHOR_ARN", anchor.to_string()),
            ("PROFILE_ARN", profile.to_string()),
            ("ROLE_ARN", role.clone()),
            ("PARAMETER", parameter_name(id)),
        ]),
        _ => Err(missing.join(", ")),
    }
}

/// `ai-env worker server-config <ID>`: [`server_config`]'s lines on stdout; no AWS call, no Touch ID.
pub fn cmd_server_config(id: &str) -> Result<()> {
    let id = checked_id(id)?;
    let paths = Paths::resolve()?;
    let state = read_infra_state(&paths)?.ok_or_else(|| CliError::Msg(format!("worker server-config: {} not found: {HINT}", paths.infra_state().display())))?;
    if state.entrances().map_err(|e| CliError::Msg(format!("worker server-config: {e}")))?.closed() {
        return Err(CliError::Msg("worker server-config: this worker needs the tunnel of section Servers in README".to_string()));
    }
    let lines = server_config(&state, id).map_err(|missing| {
        CliError::Msg(format!("worker server-config: state/infra.toml lacks {id}'s {missing}: add {id} to the stack's WORKERS, deploy it (make deploy), then {HINT}"))
    })?;
    for (key, value) in lines {
        say(&format!("{key}={value}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_round_trips_and_an_old_one_reads() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::from_root_and_env(d.path().join("bridge"), None);
        assert_eq!(read(&paths, "worker-a").unwrap(), None);
        let st = WorkerState {
            worker_id: "worker-a".into(),
            parameter: parameter_name("worker-a"),
            version: 3,
            fp16: "0123456789abcdef".into(),
            container_sha256: "0".repeat(64),
            names: vec!["A".into(), "JWT_READER_DEVNET".into()],
            pushed_at: "2026-11-13T10:00:00Z".into(),
            from: None,
            rolled_back_sha256: None,
            jwt_exp: [("JWT_READER_DEVNET".to_string(), "2026-11-23T17:33:00Z".to_string())].into(),
        };
        write(&paths, &st).unwrap();
        assert_eq!(read(&paths, "worker-a").unwrap(), Some(st.clone()));
        use std::os::unix::fs::PermissionsExt as _;
        let f = states_dir(&paths).join("worker-a.toml");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(states_dir(&paths)).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::write(&f, "worker_id = \"worker-a\"\nversion = 1\nunknown_key = true\n").unwrap();
        assert_eq!(read(&paths, "worker-a").unwrap().map(|s| s.version), Some(1), "unknown keys are ignored, missing ones default");
        std::fs::write(&f, "version = [").unwrap();
        assert!(read(&paths, "worker-a").unwrap_err().starts_with("state/workers/worker-a.toml does not parse: "));
    }

    #[test]
    fn status_marks_a_jwt_by_its_days_left() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::from_root_and_env(d.path().join("bridge"), None);
        let now = 1_800_000_000;
        let exp = |days: i64| crate::wire::time::rfc3339_utc((now as i64 + days * DAY_S as i64 + 60) as u64);
        let st = WorkerState {
            worker_id: "worker-a".into(),
            parameter: parameter_name("worker-a"),
            version: 2,
            fp16: "0123456789abcdef".into(),
            container_sha256: "0".repeat(64),
            names: vec!["FAR".into(), "NEAR".into(), "OLD".into()],
            pushed_at: "2026-11-13T10:00:00Z".into(),
            from: Some("prev".into()),
            rolled_back_sha256: Some("1".repeat(64)),
            jwt_exp: [("FAR".to_string(), exp(30)), ("NEAR".to_string(), exp(5)), ("OLD".to_string(), exp(-2))].into(),
        };
        write(&paths, &st).unwrap();
        let rows = rows(&paths, "worker-a", now);
        let marks: Vec<Mark> = rows.iter().map(|(m, _)| *m).collect();
        assert_eq!(marks, [Mark::Ok, Mark::Warn, Mark::Ok, Mark::Warn, Mark::No], "{rows:?}");
        assert!(rows[0].1.ends_with(&format!("pushed 2026-11-13T10:00:00Z from {}.prev (3 names)", container_name("worker-a"))), "{rows:?}");
        assert!(rows[1].1.contains("does not exist"), "{rows:?}");
        assert!(rows[2].1.ends_with("(30 d left)") && rows[3].1.contains("(5 d left)") && rows[4].1.contains("(1 d ago)"), "{rows:?}");
        assert!(rows[4].1.ends_with("ai-env worker import worker-a --map FILE --only OLD --update --push"), "{rows:?}");
        assert_eq!(worker_ids(&paths), ["worker-a"]);
    }
}
