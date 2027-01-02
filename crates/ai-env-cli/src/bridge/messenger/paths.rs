//! The messenger's folder on this Mac, `~/.config/ai-env/messenger/`, beside the keys (`--key-dir` and `AI_ENV_DIR` move
//! both):
//!
//! | File | What |
//! |---|---|
//! | `agents.toml` | the owner's: who may write to whom |
//! | `tokens/NAME.jwt` | the newest token of each name, 0600 |
//! | `state.json` | what was signed last for each name, without the tokens |
//! | `signed.json` | tokens between their signature and their place in `tokens/`: there only after a crash, 0600 |
//! | `chats/NAME.json` | which chat in a VM has the name ([`super::chat::names`]) |
//! | `chats/NAME.anew` | the name moved to another chat, which the relay does not know yet: the id of that one start ([`super::chat`]) |
//! | `chats/lock` | held for the moment in which a chat takes a name or gives it back |
//! | `unsent/ID.json` | a message of which `ai-env msg send` does not know whether it was stored, for `--again ID`, 0600 |
//! | `relay.json` | where the relay is and how it is known, so that an agent's program needs neither AWS nor a Touch ID |
//! | `lock` | held by one `ai-env messenger` command at a time |
//!
//! The folders are 0700. Every file that ai-env writes here is written whole and renamed.
use super::client::{Client, Failure, Relay, TokenFile};
use crate::bridge::infra::write_atomic_mode;
use crate::bridge::registry::{ensure_private_dir, read_regular_file};
use crate::bridge::vm::lock::{try_lock_exclusive, FlockGuard};
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The messenger's folder.
#[derive(Debug, Clone)]
pub struct Folder(PathBuf);

impl Folder {
    pub fn of(store: &Keystore) -> Folder {
        Folder::at(&store.root().join("messenger"))
    }

    pub(crate) fn at(root: &Path) -> Folder {
        Folder(root.to_path_buf())
    }

    pub fn agents(&self) -> PathBuf {
        self.0.join("agents.toml")
    }

    pub(super) fn tokens(&self) -> PathBuf {
        self.0.join("tokens")
    }

    pub fn token(&self, name: &str) -> PathBuf {
        self.tokens().join(format!("{name}.jwt"))
    }

    pub(super) fn chats(&self) -> PathBuf {
        self.0.join("chats")
    }

    pub(super) fn chat(&self, name: &str) -> PathBuf {
        self.chats().join(format!("{name}.json"))
    }

    pub(super) fn anew(&self, name: &str) -> PathBuf {
        self.chats().join(format!("{name}.anew"))
    }

    pub fn state(&self) -> PathBuf {
        self.0.join("state.json")
    }

    pub(super) fn signed(&self) -> PathBuf {
        self.0.join("signed.json")
    }

    pub(super) fn unsent(&self) -> PathBuf {
        self.0.join("unsent")
    }

    pub fn relay(&self) -> PathBuf {
        self.0.join("relay.json")
    }

    /// The folders made, and held against another command until the guard is dropped: exit 1 when one runs.
    pub(super) fn hold(&self) -> Result<FlockGuard> {
        ensure_private_dir(&self.0)?;
        ensure_private_dir(&self.tokens())?;
        try_lock_exclusive(&self.0.join("lock"))?.ok_or_else(|| CliError::Msg("another ai-env messenger command runs now, perhaps a `tokens` that waits for its answer in another window: end that one first, then run this again".to_string()))
    }

    /// `path`, a file of this folder, written whole, 0600.
    pub(super) fn write(&self, path: &Path, text: &str) -> Result<()> {
        Ok(write_atomic_mode(path, text.as_bytes(), 0o600)?)
    }

    /// `relay.json`.
    pub fn known_relay(&self) -> std::result::Result<Relay, Failure> {
        let path = self.relay();
        let bad = |why: String| Failure::here(format!("{}: {why}: the owner writes it with ai-env messenger tokens", path.display()));
        let text = read_regular_file(&path).map_err(|e| Failure::here(e.to_string()))?.ok_or_else(|| bad("not found".to_string()))?;
        serde_json::from_str(&text).map_err(|e| bad(e.to_string()))
    }

    /// The messenger's client for the agent `name`, from `relay.json` and `tokens/NAME.jwt`. With another agent's token in that
    /// file it would read that one's messages and write in its name.
    pub fn client(&self, name: &str) -> std::result::Result<Client, Failure> {
        let client = Client::new(self.known_relay()?, Arc::new(TokenFile(self.token(name))))?;
        // A file that is missing or holds none is told at the first request: a token can come later.
        match client.claims() {
            Ok(claims) if claims.sub != name => Err(Failure::here(format!("{} holds the token of {:?} and not that of {name:?}: the owner writes it anew with ai-env messenger tokens", self.token(name).display(), claims.sub))),
            _ => Ok(client),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_agents_program_hears_what_the_owner_has_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let folder = Folder::at(dir.path());
        let ca = ai_env_worker::certs::relay_ca(crate::wire::time::unix_now()).unwrap();
        let good = Relay { address: [127, 0, 0, 1].into(), port: 8443, relay_id: "ai-env-relay".to_string(), authority: ai_env_worker::certs::pem("CERTIFICATE", &ca.cert_der) };
        let text = |relay: &Relay| serde_json::to_string(relay).unwrap();
        for (written, says) in [
            (None, "relay.json: not found: the owner writes it with ai-env messenger tokens"),
            (Some("{".to_string()), "the owner writes it with ai-env messenger tokens"),
            (Some(text(&Relay { authority: "none".to_string(), ..good.clone() })), "ai-env messenger tokens writes it anew"),
            (Some(text(&good)), ""),
        ] {
            if let Some(written) = &written {
                std::fs::write(folder.relay(), written).unwrap();
            }
            let failure = folder.client("lead").err().map(|f| f.text).unwrap_or_default();
            assert!(failure.contains(says) && failure.is_empty() == says.is_empty(), "{says}: {failure}");
        }
        std::fs::create_dir(folder.tokens()).unwrap();
        for (sub, says) in [("vm-1", "lead.jwt holds the token of \"vm-1\" and not that of \"lead\": the owner writes it anew with ai-env messenger tokens"), ("lead", "")] {
            std::fs::write(folder.token("lead"), crate::bridge::messenger::stand_in::server::token(sub, &["web"], crate::wire::time::unix_now() + 60)).unwrap();
            let failure = folder.client("lead").err().map(|f| f.text).unwrap_or_default();
            assert!(failure.contains(says) && failure.is_empty() == says.is_empty(), "{sub}: {failure}");
        }
    }
}
