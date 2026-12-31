//! Agent tokens: `ai-env relay token mint|list|revoke`.
//!
//! A token opens the info sources that one `[agent_scope.NAME]` of bridge.toml names, for 1, 8 or 24 hours or 7 days, to
//! whoever holds it. The owner mints them, at this Mac, with a touch ([`Helper::sign`]); nothing else does, and nothing
//! renews one. `mint` puts them on stdout as `.env` lines, or with `--out-dir` into a file for each agent, and keeps no
//! copy: [`Record`], what `list` shows and `revoke --agent` reads, holds their ids, scopes and ends.
//!
//! `revoke` writes `/ai-env/relay/agent-revoked` as ops. The relay reads it once a minute; a worker never does, but a call
//! reaches it through the relay alone.
use super::agent::live_vm;
use super::cli::{note, say, RelayCtx};
use super::params::{locked, locked_at, read, rendered, rule_within, rules_meet, unparsed, write};
use super::signer::{Helper, BATCH_MAX, REASON_MAX};
use super::token_key::{restricted_ids, usable, AgentKeys, Published};
use super::vm_env::{self, Place, Put, SetRequest};
use crate::bridge::audit::event::{AGENT_REVOKE, AGENT_TOKEN};
use crate::bridge::audit::{self, AuditRow};
use crate::bridge::config::{BridgeConfig, Paths};
use crate::bridge::infra::write_atomic_mode;
use crate::bridge::registry::{self, ensure_private_dir};
use crate::bridge::vm::cmd::{backend, runtime, with_backend, Backend, Ctx};
use crate::bridge::vm::registry as vm_registry;
use crate::bridge::workers::canon::fp16;
use crate::cli::{RelayTokenCmd, TokenTtl};
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use crate::wire::redact::Secret;
use crate::wire::time::{rfc3339_utc, unix_now};
use ai_env_worker::agent_env;
use ai_env_worker::agent_jwt::{self, AgentClaims, AgentFault, RingKey, Trust, CLAIMS_MAX, TTLS_S};
use ai_env_worker::agent_lists::{self, RevokedEntry, ACTIVE, AGENT_REVOKED, REVOKED_MAX};
use ai_env_worker::ai_env_source::names::NAME_RULE;
use ai_env_worker::ai_env_source::scope::Scope;
use ai_env_worker::globs::{valid_id, valid_kid, valid_uuid7};
use std::collections::BTreeSet;
use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// How long a row stays in the record after its token's end.
const KEEP_S: u64 = 7 * 86_400;
/// How long an entry stays in the revoked list after its token's end: the relay's clock is not this Mac's.
const PRUNE_S: u64 = 300;
/// The longest a token lasts: when the end of one this Mac did not mint is not known.
const LONGEST_S: u64 = TTLS_S[TTLS_S.len() - 1];

impl TokenTtl {
    pub(crate) fn seconds(self) -> u64 {
        match self {
            TokenTtl::H1 => TTLS_S[0],
            TokenTtl::H8 => TTLS_S[1],
            TokenTtl::H24 => TTLS_S[2],
            TokenTtl::D7 => TTLS_S[3],
        }
    }
}

/// `ai-env relay token …`.
pub fn main(store: &Keystore, cmd: RelayTokenCmd) -> Result<()> {
    match cmd {
        RelayTokenCmd::Mint { scopes, agent, ttl, chat, out_dir } => cmd_mint(store, &scopes, &agent, ttl.seconds(), chat.as_deref(), out_dir.as_deref()),
        RelayTokenCmd::List { json } => cmd_list(store, json),
        RelayTokenCmd::Revoke { jtis, agent, kid } => cmd_revoke(&jtis, agent.as_deref(), kid.as_deref()),
    }
}

// ---- the record ---------------------------------------------------------------------------------

/// A minted token, without its text.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Minted {
    pub(crate) jti: String,
    pub(crate) agent: String,
    /// The `[agent_scope]` table's name when it was minted.
    pub(crate) scope: String,
    /// What it opened then, `source/op`.
    pub(crate) rules: Vec<String>,
    pub(crate) kid: String,
    pub(crate) iat: u64,
    pub(crate) exp: u64,
}

/// `/ai-env/relay/agent-revoked` as a command of this Mac last read or wrote it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Seen {
    version: u64,
    /// Unix seconds.
    at: u64,
    entries: Vec<RevokedEntry>,
}

/// `state/relay-tokens.json`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    v: u32,
    pub(crate) tokens: Vec<Minted>,
    #[serde(default)]
    revoked: Seen,
}

impl Default for Record {
    fn default() -> Record {
        Record { v: 1, tokens: Vec::new(), revoked: Seen::default() }
    }
}

impl Record {
    /// The record; empty when there is none. One that does not parse is exit 1: a token could otherwise go unlisted.
    pub(crate) fn load(paths: &Paths) -> Result<Record> {
        let path = paths.relay_tokens();
        let Some(text) = registry::read_regular_file(&path)? else { return Ok(Record::default()) };
        let bad = |why: String| CliError::Msg(format!("{}: {why}: move it away to start a new record (revoke what it listed by key: ai-env relay token revoke --kid=KID)", path.display()));
        let record: Record = serde_json::from_str(&text).map_err(|e| bad(e.to_string()))?;
        if record.v != 1 {
            return Err(bad(format!("v is {}, which this ai-env does not know", record.v)));
        }
        Ok(record)
    }

    /// Written whole, 0600, without the rows whose tokens ended [`KEEP_S`] ago.
    fn save(&mut self, paths: &Paths, now: u64) -> Result<()> {
        self.tokens.retain(|t| t.exp + KEEP_S > now);
        let path = paths.relay_tokens();
        if let Some(dir) = path.parent() {
            ensure_private_dir(dir)?;
        }
        let text = serde_json::to_string(self).map_err(|e| CliError::Msg(format!("{}: {e}", path.display())))?;
        Ok(write_atomic_mode(&path, text.as_bytes(), 0o600)?)
    }

    pub(crate) fn kid_revoked(&self, kid: &str) -> bool {
        self.revoked.entries.iter().any(|e| e.kid.as_deref() == Some(kid))
    }

    fn jti_revoked(&self, jti: &str) -> bool {
        self.revoked.entries.iter().any(|e| e.jti.as_deref() == Some(jti))
    }

    /// `ended` past its end, `revoked` when the relay's list names it or its key or the relay has another key now, else
    /// `live`, all as this Mac knows it.
    fn state(&self, token: &Minted, published: Option<&str>, now: u64) -> &'static str {
        if self.jti_revoked(&token.jti) || self.kid_revoked(&token.kid) {
            "revoked"
        } else if now >= token.exp {
            "ended"
        } else if published != Some(token.kid.as_str()) {
            "revoked"
        } else {
            "live"
        }
    }

    /// Whether the token with `claims` is `live`; one that this Mac did not mint is until its end, or until the list names it.
    fn live(&self, claims: &AgentClaims, published: &str, now: u64) -> bool {
        match self.tokens.iter().find(|t| t.jti == claims.jti) {
            Some(token) => self.state(token, Some(published), now) == "live",
            None => now < claims.exp && !self.jti_revoked(&claims.jti),
        }
    }
}

/// Keeps `entries` as what `/ai-env/relay/agent-revoked` holds at `version`, read at `at` (unix seconds). An older reading
/// never replaces a newer one.
pub(crate) fn saw_revoked(paths: &Paths, version: u64, entries: &[RevokedEntry], at: u64) -> Result<()> {
    locked_at(paths, || {
        let mut record = Record::load(paths)?;
        if keep_seen(&mut record, version, entries, at) { record.save(paths, unix_now()) } else { Ok(()) }
    })
}

/// Whether the record changed. A lower version read later is a parameter that was deleted and made anew: it counts.
fn keep_seen(record: &mut Record, version: u64, entries: &[RevokedEntry], at: u64) -> bool {
    let older = version < record.revoked.version && at <= record.revoked.at;
    if older || (version == record.revoked.version && record.revoked.entries == entries) {
        return false;
    }
    record.revoked = Seen { version, at: unix_now(), entries: entries.to_vec() };
    true
}

// ---- mint ---------------------------------------------------------------------------------------

/// One token to be: its scope's name, its line's name, its claims.
#[derive(Debug)]
struct Planned {
    scope: String,
    name: String,
    claims: AgentClaims,
    /// Its rules that ask for the chat's approval too.
    guarded: Vec<String>,
    input: String,
}

/// The chat whose `.env` gets the lines: its session and its VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChatTarget {
    pub(super) session: String,
    vm: String,
}

/// `sid` as a chat that runs on a VM of this Mac now, or with `parked` one that is quiet there: no session is exit 1, a chat
/// on this Mac exit 9, one whose VM does not run exit 1. The refusals name the command, `what`, and say what to do for a chat
/// on this Mac and for one with no VM.
pub(super) fn chat_target(paths: &Paths, sid: &str, now: u64, parked: bool, what: &str, on_mac: &str, no_vm: &str) -> Result<ChatTarget> {
    if !registry::is_uuid(sid) {
        return Err(CliError::Usage(format!("{what}: not a session id: {sid}")));
    }
    let row = registry::read(paths, sid)?.ok_or_else(|| CliError::Msg(format!("{what}: no session {sid}")))?;
    if row.mode != "remote" {
        return Err(CliError::Policy(format!("{what}: session {sid} runs on this Mac: {on_mac}")));
    }
    let gone = |why: &str| CliError::Msg(format!("{what}: session {sid} {why}: {no_vm}"));
    if !(matches!(row.status.as_str(), "active" | "detached") || parked && row.status == "parked") {
        return Err(gone(&format!("is {}", row.status)));
    }
    let vm = row.microvm_id.ok_or_else(|| gone("has no VM"))?;
    match vm_registry::read_row(paths, &vm)? {
        Some(vm_row) if live_vm(&vm_row, now) => Ok(ChatTarget { session: sid.to_string(), vm }),
        _ => Err(gone("has no VM that runs")),
    }
}

/// The way to the `.env` of a chat's project in its VM.
pub(super) struct ChatVm {
    ctx: Ctx,
    backend: Backend,
    rt: tokio::runtime::Runtime,
    session: String,
}

impl ChatVm {
    /// The runtime key unsealed: a Touch ID of its own, once the chat's project is found.
    pub(super) fn open(store: &Keystore, target: &ChatTarget) -> Result<ChatVm> {
        let (ctx, rt) = (Ctx::load()?, runtime()?);
        vm_env::place_of(&ctx, &target.session)?;
        let backend = rt.block_on(backend(store, &ctx))?;
        Ok(ChatVm { ctx, backend, rt, session: target.session.clone() })
    }

    /// What `req` holds set, all or none, the VM resumed when it sleeps; the lines' names.
    pub(super) fn set(&self, req: &SetRequest<'_>) -> Result<Vec<String>> {
        with_backend!(&self.backend, |api, ep| self.rt.block_on(vm_env::set_in_chat(&self.ctx, api, ep, &self.session, req)))
    }
}

fn counted(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// `names`, each once and each of another line's name: exit 2 otherwise.
fn line_names(names: &[String]) -> Result<Vec<String>> {
    let usage = |why: String| CliError::Usage(format!("relay token mint: {why}"));
    if names.is_empty() || names.len() > BATCH_MAX {
        return Err(usage(format!("{} scopes: 1 to {BATCH_MAX} at once", names.len())));
    }
    let mut lines: Vec<String> = Vec::new();
    for name in names {
        let line = agent_env::name_of(name);
        if let Some(at) = lines.iter().position(|l| *l == line) {
            return Err(usage(if names[at] == *name { format!("{name} is named twice") } else { format!("{} and {name} would both be the line {}{line}: mint them apart, or rename one", names[at], agent_env::PREFIX) }));
        }
        lines.push(line);
    }
    Ok(lines)
}

/// `agents`, each an id and named once, with a place for the lines of each: exit 2 otherwise.
fn check_agents(agents: &[String], scopes: usize, to_chat: bool, to_files: bool) -> Result<()> {
    let usage = |why: String| Err(CliError::Usage(format!("relay token mint: {why}")));
    if let Some(agent) = agents.iter().find(|agent| !valid_id(agent)) {
        return usage(format!("--agent {agent:?} is not an id ({NAME_RULE})"));
    }
    if let Some((_, twice)) = agents.iter().enumerate().find(|(at, agent)| agents[..*at].contains(agent)) {
        return usage(format!("--agent {twice} is named twice"));
    }
    if agents.len() < 2 {
        return Ok(());
    }
    if to_chat {
        return usage(format!("--chat takes the tokens of one --agent, not of {}", agents.len()));
    }
    if !to_files {
        return usage(format!("{} agents need --out-dir DIR, which gets a file for each: DIR/LABEL.env", agents.len()));
    }
    if agents.len() * scopes > BATCH_MAX {
        return usage(format!("{} agents with {} each are {} tokens: at most {BATCH_MAX} at once", agents.len(), counted(scopes, "scope"), agents.len() * scopes));
    }
    Ok(())
}

/// What a mode does not say of a folder or a file.
#[cfg(target_os = "macos")]
mod unseen {
    use std::ffi::{c_char, c_int, c_uint, c_void, CString};
    use std::io::{Error, ErrorKind, Result};
    use std::os::macos::fs::MetadataExt as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    // sys/acl.h, which the libc crate leaves out.
    const ACL_TYPE_EXTENDED: c_uint = 0x100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    const ACL_EXTENDED_ALLOW: c_uint = 1;
    extern "C" {
        fn acl_get_link_np(path: *const c_char, kind: c_uint) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, which: c_int, entry: *mut *mut c_void) -> c_int;
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_uint) -> c_int;
        fn acl_free(acl: *mut c_void) -> c_int;
    }

    /// Whether the access list of `path` lets anybody do anything. An entry that forbids something, as the folders of a
    /// home have it, is none of these.
    pub(super) fn allowed_by_list(path: &Path) -> Result<bool> {
        let name = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: `name` is a C string that outlives the call.
        let acl = unsafe { acl_get_link_np(name.as_ptr(), ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            let e = Error::last_os_error();
            // No list, or a volume that knows none.
            return if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTSUP) { Ok(false) } else { Err(e) };
        }
        let (mut entry, mut which, mut allows) = (std::ptr::null_mut(), ACL_FIRST_ENTRY, false);
        // SAFETY: `acl` is the list from above, not freed yet; `entry` points into it, and is read only after a call set it.
        while !allows && unsafe { acl_get_entry(acl, which, &raw mut entry) } == 0 {
            let mut tag = 0;
            // SAFETY: as above. A tag that cannot be read counts as one that allows.
            allows = unsafe { acl_get_tag_type(entry, &raw mut tag) } != 0 || tag == ACL_EXTENDED_ALLOW;
            which = ACL_NEXT_ENTRY;
        }
        // SAFETY: the list is freed once, and nothing points into it any more.
        unsafe { acl_free(acl) };
        Ok(allows)
    }

    /// Whether a file is locked (`chflags uchg`, Locked in the Finder): then nothing replaces it.
    pub(super) fn locked(meta: &std::fs::Metadata) -> bool {
        meta.st_flags() & (libc::UF_IMMUTABLE | libc::UF_APPEND | libc::SF_IMMUTABLE | libc::SF_APPEND) != 0
    }
}

/// `mint` runs on a Mac; elsewhere only the tests ask.
#[cfg(not(target_os = "macos"))]
mod unseen {
    pub(super) fn allowed_by_list(_: &std::path::Path) -> std::io::Result<bool> {
        Ok(false)
    }

    pub(super) fn locked(_: &std::fs::Metadata) -> bool {
        false
    }
}

/// An agent's file, and the ids of the tokens in the one that is there now, which stay valid when it is replaced.
#[derive(Debug, PartialEq, Eq)]
struct OutFile {
    path: PathBuf,
    held: Vec<String>,
}

/// The files for the lines of `agents` in `dir`, which is made when it is missing. A `dir` that is not a folder of the user
/// `me` alone or takes no file is refused, and so is a file's place that holds anything but a regular file that can be read
/// and replaced. `live` says of a token whether a verifier may still take it.
fn out_files(dir: &Path, agents: &[String], me: u32, live: impl Fn(&AgentClaims) -> bool) -> Result<Vec<OutFile>> {
    let refuse = |why: String| CliError::Msg(format!("relay token mint --out-dir: {why}"));
    // Without a slash at its end, behind which the system follows a symlink.
    let dir: PathBuf = dir.components().collect();
    let shown = dir.display();
    if let Err(e) = std::fs::symlink_metadata(&dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(refuse(format!("{shown}: {e}")));
        }
        ensure_private_dir(&dir)?;
    }
    let meta = std::fs::symlink_metadata(&dir).map_err(|e| refuse(format!("{shown}: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(refuse(format!("{shown} is a symlink: name the folder itself")));
    }
    if !meta.is_dir() {
        return Err(refuse(format!("{shown} is not a folder: name another one")));
    }
    if meta.uid() != me {
        return Err(refuse(format!("{shown} is another user's: name a folder of your own, or one that is not there yet")));
    }
    if meta.mode() & 0o777 != 0o700 {
        return Err(refuse(format!("{shown} has the mode {:o}, and must be open to you alone: chmod 700 it, once you know who opened it", meta.mode() & 0o777)));
    }
    if unseen::allowed_by_list(&dir).map_err(|e| refuse(format!("{shown}: its access list cannot be read: {e}")))? {
        return Err(refuse(format!("{shown} has an access list (ls -led shows it) that opens it, and must be open to you alone: chmod -N it, once you know who opened it")));
    }
    let files = agents
        .iter()
        .map(|agent| {
            let path = dir.join(format!("{agent}.env"));
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() => return Err(refuse(format!("{} is a symlink: remove it", path.display()))),
                Ok(meta) if !meta.is_file() => return Err(refuse(format!("{} is no regular file: move it away", path.display()))),
                Ok(meta) if unseen::locked(&meta) => return Err(refuse(format!("{} is locked: unlock it (chflags nouchg) or move it away", path.display()))),
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(refuse(format!("{}: {e}", path.display()))),
                _ => {}
            }
            let text = Secret::new(registry::read_regular_file(&path).map_err(|e| refuse(format!("{e}: move it away")))?.unwrap_or_default());
            let held = agent_env::read(text.expose()).into_iter().filter(|l| valid_uuid7(&l.claims.jti) && live(&l.claims)).map(|l| l.claims.jti).collect();
            Ok(OutFile { path, held })
        })
        .collect::<Result<Vec<_>>>()?;
    // Only a file made there shows that one can be: the volume may be read-only, the folder locked.
    tempfile::NamedTempFile::new_in(&dir).and_then(tempfile::NamedTempFile::close).map_err(|e| refuse(format!("{shown} takes no file: {e}: name a folder that can be written")))?;
    Ok(files)
}

/// What puts the active key's public half and its rules at the relay.
const PUBLISH: &str = "ai-env as deployer -- ai-env relay token-key publish";

/// What signs tokens now, for the command `what`: this Mac's active key, and what the relay last got of it. No key is exit 4;
/// a key the relay does not have, or has revoked, exit 1.
pub(crate) fn signing_key<'a>(what: &str, keys: &'a AgentKeys, record: &Record) -> Result<(&'a super::token_key::AgentKey, &'a Published)> {
    let key = keys.active.as_ref().ok_or_else(|| CliError::NoKey(format!("{what}: this Mac has no signing key: ai-env relay token-key init, then {PUBLISH}")))?;
    let refuse = |why: String| Err(CliError::Msg(format!("{what}: {why}")));
    let Some(published) = keys.published.as_ref().filter(|p| p.kid == key.kid) else {
        return refuse(format!("the relay does not have the active key {}: {PUBLISH}", key.kid));
    };
    if record.kid_revoked(&key.kid) {
        return refuse(format!("the active key {} is revoked: ai-env as deployer -- ai-env relay token-key promote", key.kid));
    }
    Ok((key, published))
}

/// The claims of each scope, checked against the published key: rules it does not allow are exit 1 naming them.
fn plan(cfg: &BridgeConfig, published: &Published, iss: &str, scopes: &[(String, String, Scope)], agent: &str, ttl: u64, now: u64) -> Result<Vec<Planned>> {
    let refuse = |why: String| CliError::Msg(format!("relay token mint: {why}"));
    let end = published.not_after_unix();
    if now + ttl > end {
        return Err(refuse(format!("the published key ends {}, before the tokens would ({}): ai-env as deployer -- ai-env relay token-key publish", published.not_after, rfc3339_utc(now + ttl))));
    }
    scopes
        .iter()
        .map(|(name, line, scope)| {
            let rules = scope.rules();
            let missing: Vec<&str> = rules.iter().filter(|r| !published.allow.iter().any(|a| rule_within(r, a))).map(String::as_str).collect();
            if !missing.is_empty() {
                return Err(refuse(format!("[agent_scope.{name}] opens what the published key may not ({}): ai-env as deployer -- ai-env relay token-key publish adds it", missing.join(" "))));
            }
            let guarded = rules.iter().filter(|r| published.restricted.iter().any(|g| rules_meet(r, g))).cloned().collect();
            let claims = AgentClaims { iss: iss.to_string(), sub: agent.to_string(), aud: cfg.relay.relay_id.clone(), iat: now, exp: now + ttl, ttl, jti: uuid::Uuid::now_v7().to_string(), scope: scope.clone() };
            let input = agent_jwt::signing_input(&published.kid, &claims).map_err(|fault| match fault {
                AgentFault::BadClaims => refuse(format!("[agent_scope.{name}] makes a token of over {CLAIMS_MAX} bytes of claims: fewer entries, or two scopes")),
                other => refuse(format!("[agent_scope.{name}] makes no valid token ({})", other.word())),
            })?;
            Ok(Planned { scope: name.clone(), name: line.clone(), claims, guarded, input })
        })
        .collect()
}

/// A lifetime in words: `24 h`, `7 days`.
fn lasting(ttl: u64) -> String {
    match ttl / 86_400 {
        0 | 1 => format!("{} h", ttl / 3_600),
        days => format!("{days} days"),
    }
}

/// The dialog's text, at most [`REASON_MAX`] characters: as many agents and scopes as fit, at least one of each.
fn reason(agents: &[&str], ttl: u64, scopes: &[&str]) -> String {
    let some = |names: &[&str], shown: usize| match names.len() - shown {
        0 => names.join(", "),
        more => format!("{} and {more} more", names[..shown].join(", ")),
    };
    let (what, long) = (counted(agents.len() * scopes.len(), "agent token"), lasting(ttl));
    (1..=agents.len())
        .flat_map(|a| (1..=scopes.len()).map(move |s| (a, s)))
        .map(|(a, s)| ((a + s, s), format!("sign {what} for {}, {long}: {}", some(agents, a), some(scopes, s))))
        .filter(|(_, text)| text.len() <= REASON_MAX)
        .max_by_key(|(shown, _)| *shown)
        .map_or_else(|| format!("sign {what}, {long}"), |(_, text)| text)
}

/// One row a token.
fn token_rows(paths: &Paths, planned: &[Planned], kid: &str, outcome: &str, chat: Option<&ChatTarget>) -> Result<()> {
    for p in planned {
        let scope = serde_json::to_string(&p.claims.scope).map_err(|e| CliError::Msg(format!("relay token mint: {e}")))?;
        let mut pairs = vec![
            ("outcome", outcome.to_string()),
            ("jti", p.claims.jti.clone()),
            ("agent", p.claims.sub.clone()),
            ("kid", kid.to_string()),
            ("ttl", p.claims.ttl.to_string()),
            ("scope", p.scope.clone()),
            ("scope_fp", fp16(&scope)),
            ("batch", planned.len().to_string()),
            ("exp", rfc3339_utc(p.claims.exp)),
        ];
        pairs.extend(chat.map(|c| ("session", c.session.clone())));
        audit::append(&paths.audit(), &AuditRow::new(AGENT_TOKEN, None, audit::detail(&pairs)))?;
    }
    Ok(())
}

/// `ai-env relay token mint SCOPE... --agent LABEL... --ttl 1h|8h|24h|7d [--chat UUID | --out-dir DIR]`: a token for each
/// agent and scope, all with one touch. Everything that can be refused is refused before the dialog. After it each token is
/// verified as a worker would, recorded and audited, and only then do the lines go to stdout, which holds nothing else, or
/// into each agent's file; what they are goes to stderr.
fn cmd_mint(store: &Keystore, names: &[String], agents: &[String], ttl: u64, chat: Option<&str>, out_dir: Option<&Path>) -> Result<()> {
    const WHAT: &str = "relay token mint";
    check_agents(agents, names.len(), chat.is_some(), out_dir.is_some())?;
    let lines = line_names(names)?;
    let paths = Paths::resolve()?;
    let cfg = BridgeConfig::load(&paths)?.unwrap_or_default();
    cfg.validate_relay()?;
    let scopes = names.iter().zip(lines).map(|(name, line)| Ok((name.clone(), line, cfg.agent_scope(name)?))).collect::<Result<Vec<_>>>()?;
    let now = unix_now();
    let chat = chat.map(|sid| chat_target(&paths, sid, now, false, "relay token mint --chat", "mint without --chat", "open the chat first, or mint without --chat")).transpose()?;
    let keys = AgentKeys::load(store.root())?;
    let record = Record::load(&paths)?;
    let (key, published) = signing_key(WHAT, &keys, &record)?;
    if published.restricted_grants != restricted_ids(&cfg) {
        return Err(CliError::Msg(format!("{WHAT}: [relay].restricted changed since the key was published, so the relay asks for other approvals than bridge.toml says: {PUBLISH}")));
    }
    // Agent by agent, so each one's tokens stand together, in the scopes' order.
    let planned: Vec<Planned> = agents.iter().map(|agent| plan(&cfg, published, &key.iss, &scopes, agent, ttl, now)).collect::<Result<Vec<_>>>()?.into_iter().flatten().collect();
    let helper = Helper::find().map_err(|e| e.into_cli(WHAT))?;
    usable(&helper, key, ACTIVE, WHAT)?;
    let into: Vec<String> = planned.iter().map(|p| p.name.clone()).collect();
    let vm = chat.as_ref().map(|target| ChatVm::open(store, target)).transpose()?;
    if let Some(vm) = &vm {
        // Whether its `.env` takes these lines: what can be refused there is refused before anything is signed.
        vm.set(&SetRequest { names: &into, ..SetRequest::default() })?;
    }
    let files = out_dir.map(|dir| out_files(dir, agents, super::agent::euid(), |claims| record.live(claims, &key.kid, now))).transpose()?;

    note(&format!("{} for {}, until {}:", counted(planned.len(), "agent token"), agents.join(", "), rfc3339_utc(now + ttl)));
    for (name, _, scope) in &scopes {
        note(&format!("  {name}: {}", scope.rules().join(" ")));
    }
    let who: Vec<&str> = agents.iter().map(String::as_str).collect();
    let shown: Vec<&str> = names.iter().map(String::as_str).collect();
    let inputs: Vec<String> = planned.iter().map(|p| p.input.clone()).collect();
    let signatures = match helper.sign(&key.blob, &reason(&who, ttl, &shown), &inputs) {
        Ok(signatures) => signatures,
        Err(e) => {
            token_rows(&paths, &planned, &key.kid, e.fault.outcome(), chat.as_ref())?;
            return Err(e.into_cli(WHAT));
        }
    };
    let ring = [RingKey { iss: key.iss.clone(), kid: key.kid.clone(), key: key.public.clone(), not_after: published.not_after_unix(), allow: Some(published.allow.clone()), restricted: published.restricted.clone() }];
    let mut puts = Vec::new();
    for (p, signature) in planned.iter().zip(&signatures) {
        let token = agent_jwt::assemble(&p.input, signature);
        let good = agent_jwt::verify(&token, Trust::Worker { ring: &ring }, &cfg.relay.relay_id, unix_now()).is_ok_and(|v| v.claims == p.claims && v.kid == key.kid);
        if !good {
            token_rows(&paths, &planned, &key.kid, "failed", chat.as_ref())?;
            return Err(CliError::Msg(format!("{WHAT}: {} signed something that is no token of the key {}: nothing was printed", helper.path().display(), key.kid)));
        }
        puts.push(Put { name: p.name.clone(), token: Secret::new(token), place: Place::Named });
    }
    locked_at(&paths, || {
        let mut record = Record::load(&paths)?;
        record.tokens.extend(planned.iter().map(|p| Minted { jti: p.claims.jti.clone(), agent: p.claims.sub.clone(), scope: p.scope.clone(), rules: p.claims.scope.rules(), kid: key.kid.clone(), iat: p.claims.iat, exp: p.claims.exp }));
        record.save(&paths, unix_now())
    })?;
    token_rows(&paths, &planned, &key.kid, "minted", chat.as_ref())?;

    let ids = planned.iter().map(|p| p.claims.jti.as_str()).collect::<Vec<_>>().join(" ");
    let sent = match (&vm, &files) {
        (Some(vm), _) => vm.set(&SetRequest { tokens: &puts, ..SetRequest::default() }).map(|_| ()),
        (None, Some(files)) => write_files(files, &puts),
        (None, None) => print_lines(&puts),
    };
    sent.inspect_err(|_| {
        note(&format!("the tokens are signed and recorded; if they are of no use: ai-env relay token revoke {ids}"));
    })?;
    for (at, p) in planned.iter().enumerate() {
        if let Some(file) = files.as_ref().filter(|_| at % names.len() == 0).and_then(|files| files.get(at / names.len())) {
            note(&format!("{}:", file.path.display()));
        }
        note(&format!("{}{}  {}  until {}  jti {}", agent_env::PREFIX, p.name, p.scope, rfc3339_utc(p.claims.exp), p.claims.jti));
        if !p.guarded.is_empty() {
            note(&format!("  the chat needs its approval too for {}: ai-env relay access SESSION --allow GRANT", p.guarded.join(" ")));
        }
    }
    Ok(())
}

/// The lines on stdout, all or an error: a token that went nowhere must not look delivered.
fn print_lines(puts: &[Put]) -> Result<()> {
    let mut out = std::io::stdout().lock();
    puts.iter().try_for_each(|p| writeln!(out, "{}", agent_env::line(&p.name, p.token.expose()))).and_then(|()| out.flush()).map_err(|e| CliError::Msg(format!("relay token mint: cannot write to stdout: {e}")))
}

/// The lines of each agent into its file of `files`, whole and 0600. It stops at the first that cannot be written, and says
/// which were and which were not. Either way it names the tokens of the files it replaced: those are still good.
fn write_files(files: &[OutFile], puts: &[Put]) -> Result<()> {
    let list = |files: &[OutFile]| if files.is_empty() { "none".to_string() } else { files.iter().map(|f| f.path.display().to_string()).collect::<Vec<_>>().join(" ") };
    let write = |(file, puts): (&OutFile, &[Put])| {
        let text = Secret::new(puts.iter().map(|p| agent_env::line(&p.name, p.token.expose()) + "\n").collect::<String>());
        write_atomic_mode(&file.path, text.expose().as_bytes(), 0o600)
    };
    let failed = files.iter().zip(puts.chunks(puts.len() / files.len())).map(write).enumerate().find_map(|(at, wrote)| Some((at, wrote.err()?)));
    let (written, not) = files.split_at(failed.as_ref().map_or(files.len(), |(at, _)| *at));
    let earlier: Vec<&str> = written.iter().flat_map(|f| &f.held).map(String::as_str).collect();
    if !earlier.is_empty() {
        note(&format!("a token stays valid when its file is replaced; to end the earlier ones now: ai-env relay token revoke {}", earlier.join(" ")));
    }
    failed.map_or(Ok(()), |(_, e)| Err(CliError::Msg(format!("relay token mint --out-dir: {e}; written: {}; not written: {}", list(written), list(not)))))
}

// ---- list ---------------------------------------------------------------------------------------

/// `ai-env relay token list [--json]`: the record, the newest first.
fn cmd_list(store: &Keystore, json: bool) -> Result<()> {
    let paths = Paths::resolve()?;
    let record = Record::load(&paths)?;
    let keys = AgentKeys::load(store.root())?;
    let (now, published) = (unix_now(), keys.published.as_ref().map(|p| p.kid.as_str()));
    let mut rows: Vec<(&Minted, &str)> = record.tokens.iter().filter(|t| t.exp + KEEP_S > now).map(|t| (t, record.state(t, published, now))).collect();
    rows.sort_by(|(a, _), (b, _)| (b.iat, &a.scope, &a.jti).cmp(&(a.iat, &b.scope, &b.jti)));
    if json {
        let tokens: Vec<serde_json::Value> = rows
            .iter()
            .map(|(t, state)| serde_json::json!({"jti": t.jti, "agent": t.agent, "scope": t.scope, "rules": t.rules, "kid": t.kid, "iat": t.iat, "exp": t.exp, "state": state}))
            .collect();
        say(&serde_json::json!({"v": 1, "tokens": tokens}).to_string());
        return Ok(());
    }
    if rows.is_empty() {
        say("no agent token minted on this Mac in the last days");
        return Ok(());
    }
    for (t, state) in rows {
        say(&format!("{}  {state:<7}  until {}  {}  {}  {}", t.jti, rfc3339_utc(t.exp), t.agent, t.scope, t.rules.join(" ")));
    }
    Ok(())
}

// ---- revoke -------------------------------------------------------------------------------------

/// What `revoke` does to the list: the entries it adds, those it holds already, and how many ended ones went.
#[derive(Debug, PartialEq, Eq)]
struct Revoking {
    list: Vec<RevokedEntry>,
    added: Vec<RevokedEntry>,
    already: Vec<RevokedEntry>,
    pruned: usize,
}

/// `held` with `wanted`, without the tokens that ended [`PRUNE_S`] ago. A key's entry has no end and stays.
fn revoking(held: &[RevokedEntry], wanted: &[RevokedEntry], now: u64) -> Revoking {
    let same = |a: &RevokedEntry, b: &RevokedEntry| a.jti == b.jti && a.kid == b.kid;
    let mut list: Vec<RevokedEntry> = held.iter().filter(|e| e.exp.is_none_or(|exp| exp + PRUNE_S > now)).cloned().collect();
    let pruned = held.len() - list.len();
    let (mut added, mut already) = (Vec::new(), Vec::new());
    for entry in wanted {
        if list.iter().any(|e| same(e, entry)) {
            already.push(entry.clone());
        } else {
            list.push(entry.clone());
            added.push(entry.clone());
        }
    }
    Revoking { list, added, already, pruned }
}

/// The grammar of what `revoke` is given (exit 2).
fn check_named(jtis: &[String], agent: Option<&str>, kid: Option<&str>) -> Result<()> {
    let usage = |why: String| Err(CliError::Usage(format!("relay token revoke: {why}")));
    if let Some(kid) = kid.filter(|kid| !valid_kid(kid)) {
        return usage(format!("--kid {kid:?} is no key's id (43 characters, as ai-env relay token-key show names it)"));
    }
    if let Some(agent) = agent.filter(|agent| !valid_id(agent)) {
        return usage(format!("--agent {agent:?} is not an id ({NAME_RULE})"));
    }
    if let Some(jti) = jtis.iter().find(|jti| !valid_uuid7(jti)) {
        return usage(format!("{jti:?} is no token's id (a jti, as ai-env relay token list shows it)"));
    }
    Ok(())
}

/// The entries that the arguments name: the ids given, `agent`'s tokens that have not ended, or a key. An id that the
/// record lacks is taken all the same, as if the token had just been minted for the longest time.
fn named(record: &Record, jtis: &[String], agent: Option<&str>, kid: Option<&str>, now: u64) -> Result<Vec<RevokedEntry>> {
    let token = |jti: &str, exp: u64| RevokedEntry { jti: Some(jti.to_string()), exp: Some(exp), kid: None };
    if let Some(kid) = kid {
        return Ok(vec![RevokedEntry { jti: None, exp: None, kid: Some(kid.to_string()) }]);
    }
    if let Some(agent) = agent {
        let found: Vec<RevokedEntry> = record.tokens.iter().filter(|t| t.agent == agent && now < t.exp).map(|t| token(&t.jti, t.exp)).collect();
        if found.is_empty() {
            return Err(CliError::Msg(format!("relay token revoke: this Mac minted no token of {agent} that has not ended (ai-env relay token list)")));
        }
        return Ok(found);
    }
    let mut entries = Vec::new();
    for jti in jtis.iter().collect::<BTreeSet<_>>() {
        match record.tokens.iter().find(|t| t.jti == *jti) {
            Some(t) if now >= t.exp => note(&format!("{jti} ended {}: nothing to revoke", rfc3339_utc(t.exp))),
            Some(t) => entries.push(token(jti, t.exp)),
            None => {
                note(&format!("this Mac did not mint {jti}: revoked for the longest a token lasts"));
                entries.push(token(jti, now + LONGEST_S));
            }
        }
    }
    Ok(entries)
}

/// One row an entry.
fn revoke_rows(paths: &Paths, entries: &[RevokedEntry], agent: Option<&str>, outcome: &str, more: &[(&str, String)]) {
    for e in entries {
        let (kind, id) = match (&e.jti, &e.kid) {
            (Some(jti), _) => ("jti", jti),
            (None, Some(kid)) => ("kid", kid),
            (None, None) => continue,
        };
        let mut pairs = vec![("kind", kind.to_string()), ("id", id.clone()), ("outcome", outcome.to_string())];
        pairs.extend(agent.map(|a| ("agent", a.to_string())));
        pairs.extend(more.iter().cloned());
        super::cli::audit(paths, AGENT_REVOKE, &pairs);
    }
}

/// `ai-env relay token revoke JTI... | --agent LABEL | --kid KID`, as ops: no gate, IAM decides. The list is written once,
/// with its version checked; this Mac's record then holds what it says.
fn cmd_revoke(jtis: &[String], agent: Option<&str>, kid: Option<&str>) -> Result<()> {
    const WHAT: &str = "relay token revoke";
    const SHORT: &str = "token revoke";
    let now = unix_now();
    check_named(jtis, agent, kid)?;
    let ctx = RelayCtx::load()?;
    locked(&ctx, || {
        let mut record = Record::load(&ctx.paths)?;
        let wanted = named(&record, jtis, agent, kid, now)?;
        if wanted.is_empty() {
            return Ok(());
        }
        let op = ctx.operator(WHAT)?;
        let held = read(SHORT, &[AGENT_REVOKED])?.remove(0);
        let list = agent_lists::parse_revoked(&held.value).map_err(|e| unparsed(SHORT, held.name, &e))?;
        let edit = revoking(&list, &wanted, now);
        if edit.added.is_empty() {
            revoke_rows(&ctx.paths, &edit.already, agent, "unchanged", &[]);
            say(&format!("revoked already ({AGENT_REVOKED} v{}); nothing written", held.version));
            if keep_seen(&mut record, held.version, &list, u64::MAX) {
                record.save(&ctx.paths, now)?;
            }
            return Ok(());
        }
        if edit.list.len() > REVOKED_MAX {
            return Err(CliError::Msg(format!("{WHAT}: {AGENT_REVOKED} would hold {} entries, over its limit of {REVOKED_MAX}; nothing was written: revoke the key instead (--kid=KID, as ai-env relay token-key show names it), then promote the standby", edit.list.len())));
        }
        let text = rendered(SHORT, AGENT_REVOKED, &edit.list, agent_lists::render_revoked)?;
        let version = write(&ctx, &op, SHORT, &held, &text).inspect_err(|_| {
            revoke_rows(&ctx.paths, &edit.added, agent, "unknown", &[]);
        })?;
        let more = [("version", version.to_string()), ("pruned", edit.pruned.to_string())];
        revoke_rows(&ctx.paths, &edit.added, agent, "revoked", &more);
        let written = agent_lists::parse_revoked(&text).map_err(|e| unparsed(SHORT, AGENT_REVOKED, &e))?;
        if keep_seen(&mut record, version, &written, u64::MAX) {
            record.save(&ctx.paths, now)?;
        }
        for e in &edit.added {
            match (&e.jti, &e.kid) {
                (Some(jti), _) => say(&format!("revoked {jti} ({AGENT_REVOKED} v{version})")),
                (None, Some(kid)) => say(&format!("revoked every token of the key {kid} ({AGENT_REVOKED} v{version})")),
                (None, None) => {}
            }
        }
        say("the relay refuses it within about 70 s");
        if kid.is_some() {
            say("next: ai-env as deployer -- ai-env relay token-key promote   (the standby key; new tokens need it)");
            say("a worker itself takes the key until its ring file is replaced: ai-env relay token-key show --ring > agent-ring.json");
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_env_worker::ai_env_source::scope::LogsEntry;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    const NOW: u64 = 1_800_000_000;

    fn paths(root: &std::path::Path) -> Paths {
        Paths::from_root_and_env(root.to_path_buf(), None)
    }

    fn minted(n: u32, agent: &str, kid: &str, exp: u64) -> Minted {
        Minted { jti: format!("0199a1b2-0000-7000-8000-{n:012x}"), agent: agent.into(), scope: "app-logs".into(), rules: vec!["app-logs/tail".into()], kid: kid.into(), iat: exp - 3_600, exp }
    }

    fn by_jti(n: u32, exp: u64) -> RevokedEntry {
        RevokedEntry { jti: Some(minted(n, "a", "k", NOW).jti), exp: Some(exp), kid: None }
    }

    fn by_kid(kid: &str) -> RevokedEntry {
        RevokedEntry { jti: None, exp: None, kid: Some(kid.into()) }
    }

    /// Each `--ttl` is a lifetime that the verifiers take, and the last one the longest.
    #[test]
    fn each_ttl_is_a_lifetime_of_a_token() {
        use clap::ValueEnum as _;
        assert_eq!(TokenTtl::value_variants().iter().map(|ttl| ttl.seconds()).collect::<Vec<_>>(), TTLS_S);
        assert_eq!((TTLS_S.iter().max(), LONGEST_S), (Some(&LONGEST_S), 7 * 86_400));
        assert_eq!(TTLS_S.map(lasting), ["1 h", "8 h", "24 h", "7 days"]);
    }

    /// The dialog names what it signs, within the helper's 200 characters of printable ASCII, whatever the names' lengths.
    #[test]
    fn the_dialogs_text_names_the_scopes_within_its_limit() {
        assert_eq!(reason(&["ci-bot"], 3_600, &["app-logs"]), "sign 1 agent token for ci-bot, 1 h: app-logs");
        let names: Vec<String> = (0..BATCH_MAX).map(|n| format!("scope-{n:02}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let text = reason(&["ci-bot"], 86_400, &names);
        assert!(text.starts_with("sign 32 agent tokens for ci-bot, 24 h: scope-00, scope-01, ") && text.ends_with(" more") && text.len() <= REASON_MAX, "{text}");
        let long = "n".repeat(64);
        for (agent, names) in [(long.as_str(), vec![long.as_str(); 3]), ("a", vec![long.as_str(); 32]), (long.as_str(), vec!["a"])] {
            let text = reason(&[agent], 28_800, &names);
            assert!(!text.is_empty() && text.len() <= REASON_MAX && text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
        }
    }

    /// Of several agents too: how many tokens, who gets them, how long they last; as many names as fit, one of each at least.
    #[test]
    fn the_dialogs_text_names_the_agents_within_its_limit() {
        let agents = |n: usize, name: &str| (1..=n).map(|at| format!("{name}-{at:02}")).collect::<Vec<_>>();
        let of = |agents: &[String], scopes: &[&str]| reason(&agents.iter().map(String::as_str).collect::<Vec<_>>(), 604_800, scopes);
        assert_eq!(of(&agents(3, "agent"), &["docker"]), "sign 3 agent tokens for agent-01, agent-02, agent-03, 7 days: docker");
        assert_eq!(of(&agents(2, "agent"), &["docker", "app-logs"]), "sign 4 agent tokens for agent-01, agent-02, 7 days: docker, app-logs");
        let long = "n".repeat(61);
        assert_eq!(of(&agents(10, &long), &["docker"]), format!("sign 10 agent tokens for {long}-01, {long}-02 and 8 more, 7 days: docker"));
        for (count, name, scopes) in [(32, "agent", vec!["docker"]), (16, long.as_str(), vec![long.as_str(); 2]), (2, long.as_str(), vec![long.as_str(); 16]), (4, "agent", vec!["docker"; 8])] {
            let text = of(&agents(count, name), &scopes);
            assert!(text.starts_with(&format!("sign {} agent tokens for {name}-01", count * scopes.len())) && text.contains(&format!(", 7 days: {}", scopes[0])) && text.len() <= REASON_MAX, "{text}");
        }
    }

    /// An agent once, a place for the lines of each, and no more tokens than one touch signs.
    #[test]
    fn several_agents_need_a_file_each() {
        let names = |v: &[&str]| v.iter().map(|n| (*n).to_string()).collect::<Vec<_>>();
        let refused = |agents: &[&str], scopes: usize, to_chat: bool, to_files: bool| {
            let e = check_agents(&names(agents), scopes, to_chat, to_files).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{e}");
            e.to_string()
        };
        assert!(refused(&["a", "A B"], 1, false, true).contains("--agent \"A B\" is not an id"));
        assert!(refused(&["../a"], 1, false, true).contains("is not an id"), "no way out of the folder");
        assert!(refused(&["a", "b", "a"], 1, false, true).contains("--agent a is named twice"));
        assert!(refused(&["a", "b"], 1, true, false).contains("--chat takes the tokens of one --agent, not of 2"));
        assert!(refused(&["a", "b"], 1, false, false).contains("2 agents need --out-dir DIR"));
        assert!(refused(&["a", "b", "c"], 11, false, true).contains("3 agents with 11 scopes each are 33 tokens: at most 32 at once"));
        for (agents, scopes, to_chat, to_files) in [(&["a"][..], 1, false, false), (&["a"][..], 1, true, false), (&["a"][..], 1, false, true), (&["a", "b"][..], 16, false, true)] {
            check_agents(&names(agents), scopes, to_chat, to_files).unwrap();
        }
    }

    /// The folder is made 0700; one that is there is the user's alone or refused, and is not changed.
    #[test]
    fn the_folder_for_the_files_is_the_users_alone() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        let root = tempfile::tempdir().unwrap();
        let (me, agents) = (crate::bridge::relay::agent::euid(), ["a".to_string(), "b".to_string()]);
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let files = |dir: &Path, me: u32| out_files(dir, &agents, me, |_| true).map(|files| files.into_iter().map(|f| f.path).collect::<Vec<_>>());
        let refused = |dir: &Path, me: u32, says: &str| {
            let e = files(dir, me).unwrap_err();
            assert!(e.exit_code() == 1 && e.to_string().starts_with("relay token mint --out-dir: ") && e.to_string().contains(says), "{says}: {e}");
        };
        let dir = root.path().join("new").join("tokens");
        assert_eq!(files(&dir.join(""), me).unwrap(), [dir.join("a.env"), dir.join("b.env")]);
        assert_eq!((mode(&dir), std::fs::read_dir(&dir).unwrap().count()), (0o700, 0), "made, and nothing in it");
        refused(&dir, me + 1, "is another user's");
        for open in [0o750, 0o701, 0o755, 0o500] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(open)).unwrap();
            refused(&dir, me, &format!("tokens has the mode {open:o}, and must be open to you alone: chmod 700 it"));
            assert_eq!(mode(&dir), open, "left as it is");
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.path().join("link");
        symlink(&dir, &link).unwrap();
        refused(&link, me, "link is a symlink: name the folder itself");
        refused(&link.join(""), me, "link is a symlink: name the folder itself");
        symlink(root.path().join("nothing"), root.path().join("dangling")).unwrap();
        refused(&root.path().join("dangling"), me, "dangling is a symlink");
        let file = root.path().join("file");
        std::fs::write(&file, "").unwrap();
        refused(&file, me, "file is not a folder");
        // A regular file is replaced; what else has its name is not.
        std::fs::write(dir.join("a.env"), "").unwrap();
        files(&dir, me).unwrap();
        symlink(&file, dir.join("b.env")).unwrap();
        refused(&dir, me, "b.env is a symlink: remove it");
        std::fs::remove_file(dir.join("b.env")).unwrap();
        std::fs::create_dir(dir.join("b.env")).unwrap();
        refused(&dir, me, "b.env is no regular file: move it away");
        std::fs::remove_dir(dir.join("b.env")).unwrap();
        std::fs::write(dir.join("b.env"), [0xff]).unwrap();
        refused(&dir, me, "b.env: stream did not contain valid UTF-8: move it away");
    }

    /// A folder of the mode 700 that an access list opens, that is locked, or that holds a locked file. A list that only
    /// forbids, as the folders of a home have one, opens nothing.
    #[cfg(target_os = "macos")]
    #[test]
    fn what_a_folders_mode_does_not_show_is_refused_too() {
        let root = tempfile::tempdir().unwrap();
        let run = |program: &str, args: &[&str], path: &Path| assert!(std::process::Command::new(program).args(args).arg(path).status().unwrap().success(), "{program} {args:?}");
        let ask = |dir: &Path| out_files(dir, &["a".to_string()], crate::bridge::relay::agent::euid(), |_| true).map(|_| ()).map_err(|e| e.to_string());
        let empty = |dir: &Path| std::fs::read_dir(dir).unwrap().count() == 0;

        let shared = root.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        run("/bin/chmod", &["+a", "everyone allow list,search,read,file_inherit,directory_inherit"], &shared);
        let dir = shared.join("tokens");
        for there in [false, true] {
            assert_eq!(dir.exists(), there);
            let e = ask(&dir).unwrap_err();
            assert!(e.contains("tokens has an access list (ls -led shows it) that opens it, and must be open to you alone: chmod -N it") && empty(&dir), "{e}");
        }
        run("/bin/chmod", &["-N"], &dir);
        run("/bin/chmod", &["+a", "everyone deny delete"], &dir);
        let forbids = ask(&dir);
        run("/bin/chmod", &["+a", "everyone allow list"], &dir);
        let both = ask(&dir);
        run("/bin/chmod", &["-N"], &dir);
        assert!(forbids.is_ok() && both.is_err_and(|e| e.contains("has an access list")), "{forbids:?}");

        run("/usr/bin/chflags", &["uchg"], &dir);
        let e = ask(&dir);
        run("/usr/bin/chflags", &["nouchg"], &dir);
        assert!(e.as_ref().is_err_and(|e| e.contains("tokens takes no file: ") && e.contains("name a folder that can be written")) && empty(&dir), "{e:?}");
        let file = dir.join("a.env");
        std::fs::write(&file, "").unwrap();
        run("/usr/bin/chflags", &["uchg"], &file);
        let e = ask(&dir);
        run("/usr/bin/chflags", &["nouchg"], &file);
        assert!(e.as_ref().is_err_and(|e| e.contains("a.env is locked: unlock it")), "{e:?}");
        ask(&dir).unwrap();
    }

    /// The tokens of a file that is to be replaced: those whose time is not over and that nobody took back, by a real id.
    #[test]
    fn a_file_that_is_replaced_names_its_live_tokens() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("tokens");
        ensure_private_dir(&dir).unwrap();
        let (kid, scope) = ("k".repeat(43), Scope { logs: vec![LogsEntry { source: "app-logs".into(), ops: vec!["tail".into()], units: None, lookback_s: None, lines: None }], ..Scope::default() });
        let claims = |jti: &str, exp: u64| AgentClaims { iss: "mac".into(), sub: "a".into(), aud: "relay-test".into(), iat: exp - 604_800, exp, ttl: 604_800, jti: jti.into(), scope: scope.clone() };
        let id = |n: u32| minted(n, "a", &kid, NOW).jti;
        let head = agent_jwt::signing_input(&kid, &claims(&id(0), NOW)).unwrap().split_once('.').unwrap().0.to_string();
        // A token's shape: nothing here checks the signature, or what the claims say.
        let line = |name: &str, jti: &str, exp: u64| {
            let input = format!("{head}.{}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims(jti, exp)).unwrap()));
            agent_env::line(name, &agent_jwt::assemble(&input, &[7; 3_309])) + "\n"
        };
        let lines = [("ENDED", id(1), NOW), ("LAST", id(2), NOW + 1), ("BACK", id(3), NOW + 60), ("KEY", id(4), NOW + 60), ("OLD_KEY", id(5), NOW + 60), ("OTHER_MAC", id(6), NOW + 60), ("NO_ID", "x; reboot".to_string(), NOW + 60)];
        std::fs::write(dir.join("a.env"), format!("X=1\n{}", lines.iter().map(|(name, jti, exp)| line(name, jti, *exp)).collect::<String>())).unwrap();
        assert_eq!(agent_env::read(&std::fs::read_to_string(dir.join("a.env")).unwrap()).len(), lines.len(), "each is read");
        let mut record = Record { tokens: vec![minted(2, "a", &kid, NOW + 1), minted(4, "a", "gone", NOW + 60), minted(5, "a", "old", NOW + 60)], ..Record::default() };
        assert!(keep_seen(&mut record, 1, &[by_jti(3, NOW + 60), by_kid("gone")], 0));
        let files = out_files(&dir, &["a".to_string(), "b".to_string()], crate::bridge::relay::agent::euid(), |claims| record.live(claims, &kid, NOW)).unwrap();
        assert_eq!(files, [OutFile { path: dir.join("a.env"), held: vec![id(2), id(6)] }, OutFile { path: dir.join("b.env"), held: Vec::new() }]);
    }

    /// A name twice, two names of one line, none, and more than one dialog signs.
    #[test]
    fn each_scope_has_a_line_of_its_own() {
        let names = |v: &[&str]| v.iter().map(|n| (*n).to_string()).collect::<Vec<_>>();
        assert_eq!(line_names(&names(&["app-logs", "shop_read"])).unwrap(), ["APP_LOGS", "SHOP_READ"]);
        let many: Vec<String> = (0..=BATCH_MAX).map(|n| format!("s{n}")).collect();
        for bad in [names(&[]), names(&["a", "a"]), names(&["a-b", "a_b"]), many.clone()] {
            assert_eq!(line_names(&bad).unwrap_err().exit_code(), 2, "{bad:?}");
        }
        assert_eq!(line_names(&many[..BATCH_MAX]).unwrap().len(), BATCH_MAX);
    }

    /// Ended before anything else is asked of the published key; revoked by its id, by its key, or by another key's taking over.
    #[test]
    fn a_tokens_state_is_what_this_mac_knows_of_it() {
        let mut record = Record { tokens: vec![minted(1, "a", "k1", NOW + 10)], ..Record::default() };
        let token = record.tokens[0].clone();
        assert_eq!(record.state(&token, Some("k1"), NOW), "live");
        assert_eq!(record.state(&token, Some("k1"), NOW + 10), "ended");
        assert_eq!(record.state(&token, Some("k2"), NOW), "revoked");
        assert_eq!(record.state(&token, Some("k2"), NOW + 10), "ended");
        assert_eq!(record.state(&token, None, NOW), "revoked");
        assert!(keep_seen(&mut record, 3, &[by_jti(1, NOW + 10)], 0) && !keep_seen(&mut record, 2, &[], 0), "an older reading changes nothing");
        assert_eq!(record.state(&token, Some("k1"), NOW), "revoked");
        assert!(keep_seen(&mut record, 4, &[by_kid("k1")], 0) && record.kid_revoked("k1") && !record.kid_revoked("k2"));
        assert_eq!(record.state(&token, Some("k1"), NOW), "revoked");
        assert!(keep_seen(&mut record, 5, &[], 0) && !keep_seen(&mut record, 5, &[], 0));
        assert!(keep_seen(&mut record, 1, &[by_kid("k1")], u64::MAX) && record.kid_revoked("k1"), "a parameter made anew starts at 1");
    }

    /// The record is this user's alone, drops a token a week after its end, and is never taken for empty when it does not parse.
    #[test]
    fn the_record_keeps_a_token_a_week_past_its_end() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        assert_eq!(Record::load(&paths).unwrap(), Record::default());
        let mut record = Record { tokens: vec![minted(1, "a", "k", NOW - KEEP_S), minted(2, "a", "k", NOW - KEEP_S + 1), minted(3, "b", "k", NOW + 60)], ..Record::default() };
        record.save(&paths, NOW).unwrap();
        let back = Record::load(&paths).unwrap();
        assert_eq!(back.tokens, [minted(2, "a", "k", NOW - KEEP_S + 1), minted(3, "b", "k", NOW + 60)]);
        let file = paths.relay_tokens();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        for bad in ["", "{}", "{\"v\":2,\"tokens\":[]}", "{\"v\":1,\"tokens\":[],\"more\":1}"] {
            std::fs::write(&file, bad).unwrap();
            let e = Record::load(&paths).unwrap_err();
            assert!(e.exit_code() == 1 && e.to_string().contains("move it away to start a new record"), "{bad}: {e}");
        }
    }

    /// A write takes out what ended over five minutes ago and nothing else: a key's entry has no end.
    #[test]
    fn a_revocation_prunes_what_has_ended() {
        let held = [by_jti(1, NOW - PRUNE_S), by_jti(2, NOW - PRUNE_S + 1), by_kid("k0")];
        let edit = revoking(&held, &[by_jti(3, NOW + 60), by_jti(2, NOW + 60)], NOW);
        assert_eq!((edit.pruned, edit.added, edit.already), (1, vec![by_jti(3, NOW + 60)], vec![by_jti(2, NOW + 60)]));
        assert_eq!(edit.list, [by_jti(2, NOW - PRUNE_S + 1), by_kid("k0"), by_jti(3, NOW + 60)], "an entry that is there keeps its end");
    }

    /// What the arguments name: an agent's tokens that have not ended, an id once, an unknown id for the longest a token lasts, no ended one.
    #[test]
    fn what_a_revoke_names() {
        let record = Record { tokens: vec![minted(1, "a", "k", NOW + 10), minted(2, "a", "k", NOW), minted(3, "b", "k", NOW + 20)], ..Record::default() };
        let ids = |v: &[u32]| v.iter().map(|n| minted(*n, "a", "k", NOW).jti).collect::<Vec<_>>();
        assert_eq!(named(&record, &[], Some("a"), None, NOW).unwrap(), [by_jti(1, NOW + 10)]);
        assert_eq!(named(&record, &[], Some("c"), None, NOW).unwrap_err().exit_code(), 1);
        assert_eq!(named(&record, &ids(&[3, 3, 2, 9]), None, None, NOW).unwrap(), [by_jti(3, NOW + 20), by_jti(9, NOW + 7 * 86_400)]);
        assert_eq!(named(&record, &[], None, Some("k"), NOW).unwrap(), [by_kid("k")]);
        for (jtis, agent, kid) in [(ids(&[1]), Some("A B"), None), (vec!["x".to_string()], None, None), (Vec::new(), None, Some("k"))] {
            assert_eq!(check_named(&jtis, agent, kid).unwrap_err().exit_code(), 2);
        }
    }
}
