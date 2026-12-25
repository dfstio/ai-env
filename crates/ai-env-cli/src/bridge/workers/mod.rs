//! Workers on your own servers (microvm61b, plans/go-live-plan.md W2): a worker's config is sealed on this Mac and
//! reaches its server only through one SecureString, never as a file there.
//!
//! - `ai-env worker import <ID> --map FILE` ([`import`]) takes the variables a map names from plaintext dotenv
//!   files, ai-env containers (one Touch ID each) or standard input (a `FILE` of `-`: a dotenv text piped in, read
//!   before anything else) and seals their canonical text ([`canon`]) under the bridge
//!   key into `credentials/workers/<ID>.env`; `--update` replaces the names it imports and keeps the old
//!   container as `<ID>.env.prev`, still sealed. `ai-env worker edit <ID>` is `ai-env edit` on it, its saves
//!   checked against the same rules.
//! - `ai-env worker push <ID>` ([`push`]), as ai-env-ops, unseals it once and sends its canonical text to
//!   [`WORKER_PARAMETER_PREFIX`]`/<ID>/env` on the aws child's stdin (`relay::params::put_secure`), and records
//!   the push in `state/workers/<ID>.toml` ([`state`]): the container's SHA-256, the version, the fingerprint, the
//!   names and each JWT's `exp`, never a value.
//! - `ai-env worker status` and `server-config` ([`state`]) read those records and `state/infra.toml`: no AWS
//!   call, no Touch ID.
//!
//! On the server, the worker's role (`ai-env-worker-<ID>`, through IAM Roles Anywhere with the worker's relay
//! client certificate) may read that one parameter, from the server's address alone; ops may write it and never
//! read it. `templates/worker/secrets/` is the server's half.
pub mod canon;
pub mod import;
pub mod map;
pub mod push;
pub mod state;

use crate::bridge::config::{BridgeConfig, Paths};
use crate::bridge::creds::{aws_env_state, AwsEnvState};
use crate::bridge::registry::read_regular_file;
use crate::bridge::unseal::UnsealJob;
use crate::bridge::voice;
use crate::cli::WorkerCmd;
use crate::errors::{CliError, Result};
use crate::store::{validate_key_name, Keystore};
use ai_env_worker::globs::valid_id;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// The workers' SecureStrings are `<prefix>/<id>/env`; the stack exports it as `workerParameterPrefix`, which
/// `ai-env infra status` checks against this.
pub const WORKER_PARAMETER_PREFIX: &str = "/ai-env/workers";
/// A worker id's longest length: its role, `ai-env-worker-<id>`, must fit IAM's 64 characters.
pub const WORKER_ID_MAX: usize = 50;
/// A worker's role is this and its id.
pub const WORKER_ROLE_PREFIX: &str = "ai-env-worker-";
/// The id rule, as refusals state it.
pub const ID_RULE: &str = "1 to 50 of a-z, 0-9, ., _ and -, starting with a letter or a digit";

/// `ai-env worker …`.
pub fn main(store: &Keystore, cmd: WorkerCmd) -> Result<()> {
    match cmd {
        WorkerCmd::Import { id, map, only, update, push } => import::cmd_import(store, &import::ImportArgs { id: &id, map: &map, only: &only, update, push }),
        WorkerCmd::Edit { id, insecure_terminal } => push::cmd_edit(store, &id, insecure_terminal),
        WorkerCmd::Push { id, check, if_changed, prev } => push::cmd_push(store, &push::PushArgs { id: &id, check, if_changed, prev }),
        WorkerCmd::Status { id } => state::cmd_status(id.as_deref()),
        WorkerCmd::ServerConfig { id } => state::cmd_server_config(&id),
    }
}

/// Whether `id` is a worker id: the relay's id rule, and at most [`WORKER_ID_MAX`] characters.
#[must_use]
pub fn valid_worker_id(id: &str) -> bool {
    valid_id(id) && id.len() <= WORKER_ID_MAX
}

/// `id` when it is a worker id, else exit 2 naming the rule.
pub(crate) fn checked_id(id: &str) -> Result<&str> {
    if valid_worker_id(id) {
        Ok(id)
    } else {
        Err(CliError::Usage(format!("worker id {id:?}: {ID_RULE} (its role {WORKER_ROLE_PREFIX}<id> must fit IAM's 64 characters)")))
    }
}

/// `/ai-env/workers/<id>/env`.
#[must_use]
pub fn parameter_name(id: &str) -> String {
    format!("{WORKER_PARAMETER_PREFIX}/{id}/env")
}

/// `credentials/workers` (0700, as `credentials/accounts`).
#[must_use]
pub fn containers_dir(paths: &Paths) -> PathBuf {
    paths.credentials().join("workers")
}

/// `credentials/workers/<id>.env`: the worker's sealed config.
#[must_use]
pub fn container_path(paths: &Paths, id: &str) -> PathBuf {
    containers_dir(paths).join(format!("{id}.env"))
}

/// `credentials/workers/<id>.env.prev`: the config before the last import with `--update` or edit, still sealed.
#[must_use]
pub fn prev_path(paths: &Paths, id: &str) -> PathBuf {
    containers_dir(paths).join(format!("{id}.env.prev"))
}

/// `credentials/workers/<id>.env` as messages name it.
#[must_use]
pub fn container_name(id: &str) -> String {
    format!("credentials/workers/{id}.env")
}

/// A sealed config read from disk: its file's bytes (what `push --if-changed` hashes) and the container in them.
pub(crate) struct SealedFile {
    pub(crate) text: String,
}

/// The sealed file at `path` (`shown` in messages): exit 5 when it is absent (`absent` says what makes it) or not
/// an ai-env container.
pub(crate) fn read_sealed(path: &Path, shown: &str, absent: &str) -> Result<SealedFile> {
    match aws_env_state(path) {
        AwsEnvState::Sealed => {}
        AwsEnvState::Absent => return Err(CliError::AuthUnavailable(format!("{shown} does not exist: {absent}"))),
        AwsEnvState::NotSealed(why) => return Err(CliError::AuthUnavailable(format!("{shown} {why}: move it away, then {absent}"))),
    }
    let text = read_regular_file(path)?.ok_or_else(|| CliError::AuthUnavailable(format!("{shown} vanished while it was read: {absent}")))?;
    Ok(SealedFile { text })
}

/// One unseal (one Touch ID) of a sealed config's text with the bridge key, `[creds].key` (as every bridge
/// container: `credentials/relay-ca.env`, `credentials/relay-worker.env`), its countdown naming `what`.
pub(crate) fn unseal_bridge(store: &Keystore, paths: &Paths, sealed: &SealedFile, what: &str) -> Result<Zeroizing<String>> {
    let cfg = BridgeConfig::load(paths)?.unwrap_or_default();
    validate_key_name(&cfg.creds.key).map_err(|e| CliError::Msg(format!("[creds].key: {e}")))?;
    let cont = crate::container::read(&sealed.text)?;
    let name = crate::select::resolve_for_decrypt(store, Some(cfg.creds.key.as_str()), &cont)?;
    unseal_with(store, &cfg, &name, cont, what)
}

/// One unseal (one Touch ID) of `cont` with the keystore key `key`, as `UnsealJob` runs it: the plaintext, which
/// must be UTF-8.
pub(crate) fn unseal_with(store: &Keystore, cfg: &BridgeConfig, key: &str, cont: crate::container::Container, what: &str) -> Result<Zeroizing<String>> {
    let age = Arc::new(crate::age_cmd::AgeTool::probe()?);
    let plain = UnsealJob::start(age, store.identity_path(key), cont.data, cfg.creds.unseal_budget(), what).with_prefix(voice::prefix()).wait(crate::bridge::signals::say)?;
    let text = std::str::from_utf8(&plain).map_err(|_| CliError::Msg(format!("{what} is not UTF-8 text once unsealed")))?;
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    out.push_str(text);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_worker_id_fits_its_role_and_names_its_files_and_parameter() {
        for good in ["worker-a", "a", "w.1_b-2", &"a".repeat(WORKER_ID_MAX)] {
            assert!(valid_worker_id(good), "{good}");
        }
        for bad in ["", "Worker", "-a", ".a", "a/b", "a b", "a:b", &"a".repeat(WORKER_ID_MAX + 1)] {
            assert!(!valid_worker_id(bad), "{bad:?}");
            assert_eq!(checked_id(bad).unwrap_err().exit_code(), 2, "{bad:?}");
        }
        assert_eq!(format!("{WORKER_ROLE_PREFIX}{}", "a".repeat(WORKER_ID_MAX)).len(), 64, "the longest role is IAM's longest");
        assert_eq!(parameter_name("worker-a"), "/ai-env/workers/worker-a/env");
        let paths = Paths::from_root_and_env(PathBuf::from("/b"), None);
        assert_eq!(container_path(&paths, "worker-a"), PathBuf::from("/b/credentials/workers/worker-a.env"));
        assert_eq!(prev_path(&paths, "worker-a"), PathBuf::from("/b/credentials/workers/worker-a.env.prev"));
    }
}
