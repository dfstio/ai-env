//! The keys that sign agent tokens: `ai-env relay token-key init|publish|promote|show`.
//!
//! Each is an ML-DSA-65 key that this Mac's Secure Enclave made and alone can use, after a touch ([`Helper`]). What lies
//! under `<keystore>/agent-keys/` is its blob, of no use on any other Mac, and its public half: a directory a key, named by
//! its id, and `index.toml`, which says which is which. There is one key in use (active) and one that takes over from it
//! (standby). Workers hold the public halves of both, in a file on their own host; the relay reads the active one from
//! `/ai-env/relay/agent-key`, which only ai-env-deployer writes.
//!
//! - `init` makes the keys that are missing. No dialog, no AWS call.
//! - `publish` writes the active key, its last day, the rules its tokens are held to (those of every `[agent_scope]` table
//!   together) and the rules of the `[relay].restricted` grants, whose sources ask for the chat's approval beside a token.
//! - `promote` makes the standby the active key and publishes it: a rotation, and the way to stop every token at once.
//! - `show` prints them; `--ring` prints the workers' file.
use super::cli::{audit, note, say, RelayCtx};
use super::params::{gate, locked, locked_at, not_after_day, overlaps, read, rendered, rule_within, side_note, unparsed, write, Held};
use super::signer::{Helper, SignerFault};
use crate::bridge::audit::event::AGENT_KEYGEN;
use crate::bridge::config::{BridgeConfig, Paths};
use crate::bridge::infra::write_atomic_mode;
use crate::bridge::registry::ensure_private_dir;
use crate::cli::RelayTokenKeyCmd;
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use crate::wire::time::{parse_rfc3339_utc, rfc3339_utc, unix_now};
use ai_env_worker::agent_lists::{self, AgentKeyEntry, ACTIVE, AGENT_KEY, AGENT_REVOKED, STANDBY};
use ai_env_worker::globs::{valid_id, valid_kid};
use ai_env_worker::mldsa::MlDsa65Public;
use ai_env_worker::policy::{self, Grant, GRANTS, RULES_MAX};
use base64::Engine as _;
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// The keys' directory, in the keystore's.
const DIR: &str = "agent-keys";
const INDEX: &str = "index.toml";
const META: &str = "meta.toml";
const BLOB: &str = "key.blob";
/// The most of one file that is read: a public key's base64 takes 2604, a blob about as much.
const FILE_MAX: u64 = 65_536;
/// The longest a key is good for, counted from the day it was made: what a worker's file says of it, and the farthest day
/// `publish` takes.
const KEY_DAYS: u64 = 731;
/// `publish`'s default.
const PUBLISH_DAYS: u64 = 365;
const DAY_S: u64 = 86_400;
const DEPLOYER: &str = "ai-env as deployer -- ai-env relay token-key";

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// One key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentKey {
    pub(crate) kid: String,
    /// What its tokens name as their issuer: `[relay].worker_id` when it was made. It stays, since the workers' files hold it.
    pub(crate) iss: String,
    pub(crate) public: MlDsa65Public,
    /// Unix seconds.
    pub(crate) created: u64,
    /// The key as the Secure Enclave wrapped it.
    pub(crate) blob: Vec<u8>,
}

impl AgentKey {
    /// The last second this key is good for, whatever is published.
    fn end(&self) -> u64 {
        self.created - self.created % DAY_S + KEY_DAYS * DAY_S + DAY_S - 1
    }
}

/// What the relay's parameter last got from this Mac.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Published {
    pub(crate) kid: String,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    pub(crate) not_after: String,
    /// The parameter's version.
    pub(crate) version: u64,
    /// The rules its tokens are held to, sorted.
    pub(crate) allow: Vec<String>,
    /// The rules that ask for the chat's approval too, sorted.
    pub(crate) restricted: Vec<String>,
    /// The `[relay].restricted` ids those rules came from, sorted.
    pub(crate) restricted_grants: Vec<String>,
}

impl Published {
    pub(crate) fn not_after_unix(&self) -> u64 {
        policy::unix_of(&self.not_after).unwrap_or(0)
    }
}

/// `index.toml`.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    standby: Option<String>,
    /// Keys out of use, whose directories go once the relay has the one that replaced them.
    #[serde(default)]
    old: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    published: Option<Published>,
}

/// A key's `meta.toml`.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    v: u32,
    kid: String,
    iss: String,
    public_key: String,
    /// RFC 3339 UTC.
    created: String,
}

/// This Mac's keys, as the disk holds them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AgentKeys {
    dir: PathBuf,
    pub(crate) active: Option<AgentKey>,
    pub(crate) standby: Option<AgentKey>,
    old: Vec<String>,
    pub(crate) published: Option<Published>,
}

/// A private file's bytes, none when it is missing; refused when it is a symlink, no regular file, larger than
/// [`FILE_MAX`], another user's, or open to anybody else.
fn read_private(path: &Path) -> Result<Option<Vec<u8>>> {
    let bad = |why: String| CliError::Msg(format!("{}: {why}", path.display()));
    let file = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(bad("it is a symlink".into())),
        Err(e) => return Err(bad(e.to_string())),
    };
    let meta = file.metadata().map_err(|e| bad(e.to_string()))?;
    if !meta.is_file() || meta.len() > FILE_MAX {
        return Err(bad(format!("it is no regular file of at most {FILE_MAX} bytes")));
    }
    check_owner(path, &meta)?;
    let mut bytes = Vec::new();
    file.take(FILE_MAX).read_to_end(&mut bytes).map_err(|e| bad(e.to_string()))?;
    Ok(Some(bytes))
}

fn check_owner(path: &Path, meta: &std::fs::Metadata) -> Result<()> {
    // SAFETY: geteuid takes no argument and cannot fail.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(CliError::Msg(format!("{}: it is not this user's alone (mode {:o}): chmod go= it, once you know who opened it", path.display(), meta.mode() & 0o777)));
    }
    Ok(())
}

fn read_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let Some(bytes) = read_private(path)? else { return Ok(None) };
    let parsed = std::str::from_utf8(&bytes).map_err(|e| e.to_string()).and_then(|text| toml::from_str(text).map_err(|e| e.to_string().lines().next().unwrap_or("unparseable").to_string()));
    parsed.map(Some).map_err(|e| CliError::Msg(format!("{}: {e}", path.display())))
}

/// The key `kid`, none when its directory is gone.
fn load_key(dir: &Path, kid: &str) -> Result<Option<AgentKey>> {
    let bad = |why: &str| CliError::Msg(format!("{}: {why}", dir.join(kid).display()));
    if !valid_kid(kid) {
        return Err(CliError::Msg(format!("{}: it names a key by something else than its id", dir.join(INDEX).display())));
    }
    let home = dir.join(kid);
    match std::fs::symlink_metadata(&home) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(bad(&e.to_string())),
        Ok(meta) if !meta.is_dir() => return Err(bad("it is no directory")),
        Ok(meta) => check_owner(&home, &meta)?,
    }
    let meta: Meta = read_toml(&home.join(META))?.ok_or_else(|| bad("it has no meta.toml"))?;
    let blob = read_private(&home.join(BLOB))?.filter(|b| !b.is_empty()).ok_or_else(|| bad("it has no key.blob"))?;
    let public = B64.decode(&meta.public_key).ok().and_then(|raw| MlDsa65Public::from_raw(&raw).ok()).ok_or_else(|| bad("its meta.toml holds no ML-DSA-65 key"))?;
    if meta.v != 1 || meta.kid != kid || public.kid() != kid || !valid_id(&meta.iss) {
        return Err(bad("its meta.toml is not this key's"));
    }
    let created = parse_rfc3339_utc(&meta.created).ok_or_else(|| bad("its meta.toml names no day it was made"))?;
    Ok(Some(AgentKey { kid: meta.kid, iss: meta.iss, public, created, blob }))
}

impl AgentKeys {
    /// What `<keystore>/agent-keys` holds: nothing when it is missing. A file or directory open to others, a symlink, or a
    /// key under another key's id is refused (exit 1).
    pub(crate) fn load(root: &Path) -> Result<AgentKeys> {
        let dir = root.join(DIR);
        match std::fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AgentKeys { dir, ..AgentKeys::default() }),
            Err(e) => return Err(CliError::Msg(format!("{}: {e}", dir.display()))),
            Ok(meta) if !meta.is_dir() => return Err(CliError::Msg(format!("{}: it is no directory", dir.display()))),
            Ok(meta) => check_owner(&dir, &meta)?,
        }
        let Some(index) = read_toml::<Index>(&dir.join(INDEX))? else { return Ok(AgentKeys { dir, ..AgentKeys::default() }) };
        if index.v != 1 {
            return Err(CliError::Msg(format!("{}: v is {}, which this ai-env does not know", dir.join(INDEX).display(), index.v)));
        }
        let key = |kid: Option<&String>| kid.map_or(Ok(None), |kid| load_key(&dir, kid));
        Ok(AgentKeys { active: key(index.active.as_ref())?, standby: key(index.standby.as_ref())?, old: index.old, published: index.published, dir })
    }

    /// Whether this Mac has, or had, a signing key.
    pub(crate) fn enrolled(&self) -> bool {
        self.active.is_some() || self.standby.is_some() || self.published.is_some()
    }

    fn save_index(&self) -> Result<()> {
        let kid = |key: &Option<AgentKey>| key.as_ref().map(|k| k.kid.clone());
        let index = Index { v: 1, active: kid(&self.active), standby: kid(&self.standby), old: self.old.clone(), published: self.published.clone() };
        let text = toml::to_string(&index).map_err(|e| CliError::Msg(format!("{INDEX}: {e}")))?;
        ensure_private_dir(&self.dir)?;
        Ok(write_atomic_mode(&self.dir.join(INDEX), text.as_bytes(), 0o600)?)
    }

    /// `key`'s directory, whole or not at all: written under another name, then renamed. The index still has to name it.
    fn save_key(&self, key: &AgentKey) -> Result<()> {
        ensure_private_dir(&self.dir)?;
        let (home, new) = (self.dir.join(&key.kid), self.dir.join(format!(".new-{}", std::process::id())));
        remove_dir(&new)?;
        ensure_private_dir(&new)?;
        let meta = Meta { v: 1, kid: key.kid.clone(), iss: key.iss.clone(), public_key: B64.encode(key.public.raw()), created: rfc3339_utc(key.created) };
        let text = toml::to_string(&meta).map_err(|e| CliError::Msg(format!("{META}: {e}")))?;
        write_atomic_mode(&new.join(META), text.as_bytes(), 0o600)?;
        write_atomic_mode(&new.join(BLOB), &key.blob, 0o600)?;
        std::fs::rename(&new, &home).map_err(|e| CliError::Msg(format!("cannot rename {} onto {}: {e}", new.display(), home.display())))
    }

    /// The keys that nothing names any more go, the index first: what is left of a run that stopped between is a directory
    /// that no index names.
    fn drop_old(&mut self) -> Result<()> {
        let old = std::mem::take(&mut self.old);
        self.save_index()?;
        for kid in old.iter().filter(|kid| valid_kid(kid)) {
            remove_dir(&self.dir.join(kid))?;
        }
        Ok(())
    }
}

fn remove_dir(dir: &Path) -> Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(CliError::Msg(format!("cannot remove {}: {e}", dir.display()))),
        _ => Ok(()),
    }
}

/// `ai-env relay token-key …`.
pub fn main(store: &Keystore, cmd: RelayTokenKeyCmd) -> Result<()> {
    match cmd {
        RelayTokenKeyCmd::Init => cmd_init(store),
        RelayTokenKeyCmd::Publish { not_after, unrestrict } => cmd_publish(store, not_after.as_deref(), unrestrict),
        RelayTokenKeyCmd::Promote { unrestrict } => cmd_promote(store, unrestrict),
        RelayTokenKeyCmd::Show { ring, json } => cmd_show(store, ring, json),
    }
}

// ---- init ---------------------------------------------------------------------------------------

/// Whether the Secure Enclave still has `key` and asks for a touch: `Ok(None)` yes, else why it is of no use. A Mac that
/// cannot say (a locked screen, no helper) is an error: no key is given up for that.
fn unusable(helper: &Helper, key: &AgentKey, what: &str) -> Result<Option<String>> {
    match helper.public_key(&key.blob) {
        Ok(public) if public == key.public => Ok(None),
        Ok(_) => Ok(Some("its blob is another key".to_string())),
        Err(e) if e.fault == SignerFault::KeyInvalid => Ok(Some(e.message)),
        Err(e) => Err(e.into_cli(what)),
    }
}

/// `key` as the Secure Enclave has it now, or exit 1 naming what replaces it.
pub(crate) fn usable(helper: &Helper, key: &AgentKey, standing: &str, what: &str) -> Result<()> {
    match unusable(helper, key, what)? {
        None => Ok(()),
        Some(why) => Err(CliError::Msg(format!("{what}: the {standing} key {} is of no use here ({why}): ai-env relay token-key init", key.kid))),
    }
}

fn cmd_init(store: &Keystore) -> Result<()> {
    const WHAT: &str = "relay token-key init";
    let paths = Paths::resolve()?;
    let cfg = super::keys::relay_cfg(&paths)?;
    let helper = Helper::find().map_err(|e| e.into_cli(WHAT))?;
    locked_at(&paths, || {
        let mut keys = AgentKeys::load(store.root())?;
        let state = |key: &Option<AgentKey>| key.as_ref().map_or(Ok(Some("missing".to_string())), |k| unusable(&helper, k, WHAT));
        let (active, standby) = (state(&keys.active)?, state(&keys.standby)?);
        // The workers hold the standby too: to make a new active key here would stop every worker until its file is replaced.
        if let (Some(why), None, Some(next)) = (&active, &standby, &keys.standby) {
            return Err(CliError::Msg(format!(
                "{WHAT}: the active key is of no use here ({why}), and the standby {} is good, which the workers hold already: {DEPLOYER} promote, then this command again for a new standby",
                next.kid
            )));
        }
        let mut made = 0;
        for (standing, why) in [(ACTIVE, active), (STANDBY, standby)] {
            let Some(why) = why else { continue };
            let (blob, public) = helper.keygen().map_err(|e| e.into_cli(WHAT))?;
            let key = AgentKey { kid: public.kid(), iss: cfg.worker_id.clone(), public, created: unix_now(), blob };
            if helper.public_key(&key.blob).map_err(|e| e.into_cli(WHAT))? != key.public {
                return Err(CliError::Msg(format!("{WHAT}: the new key's blob is another key: nothing was kept")));
            }
            keys.save_key(&key)?;
            let kid = key.kid.clone();
            let replaced = if standing == ACTIVE { keys.active.replace(key) } else { keys.standby.replace(key) };
            if let Some(lost) = replaced {
                note(&format!("the {standing} key {} is of no use here ({why}): {kid} replaces it", lost.kid));
                keys.old.push(lost.kid);
            }
            keys.save_index()?;
            audit(&paths, AGENT_KEYGEN, &[("op", "make".to_string()), ("kid", kid.clone()), ("outcome", "made".to_string())]);
            say(&format!("made the {standing} key {kid} in this Mac's Secure Enclave"));
            made += 1;
        }
        if made == 0 {
            say("both keys are there and good; nothing made");
            return Ok(());
        }
        say("next:");
        let published = keys.published.as_ref().map(|p| p.kid.as_str());
        if published.is_none() || published != keys.active.as_ref().map(|k| k.kid.as_str()) {
            say(&format!("  {DEPLOYER} publish"));
        }
        say("  ai-env relay token-key show --ring > agent-ring.json   (both public keys, for every worker's host: root's file, then restart the worker)");
        Ok(())
    })
}

// ---- publish and promote ------------------------------------------------------------------------

/// The rules of the `[relay].restricted` grants as `grants` holds them, sorted, each once. A grant it lacks is refused, since
/// its sources would open without an approval. `Err` is the refusal's text.
pub(crate) fn guarded_rules(restricted: &[String], grants: &[Grant]) -> std::result::Result<Vec<String>, String> {
    let mut rules = std::collections::BTreeSet::new();
    for id in restricted {
        let grant = grants.iter().find(|g| g.grant_id == *id).ok_or_else(|| {
            format!("[relay].restricted names {id}, which {GRANTS} lacks, so nothing says which sources need an approval: ai-env as deployer -- ai-env relay grant {id} '<source-glob>/<op-glob>', or take it out of [relay].restricted")
        })?;
        rules.extend(grant.allow.iter().cloned());
    }
    Ok(rules.into_iter().collect())
}

/// [`guarded_rules`], as `publish` writes them: refused also when a grant outside `restricted` names one of their sources,
/// whose ordinary approval would open it.
fn restricted_rules(restricted: &[String], grants: &[Grant]) -> std::result::Result<Vec<String>, String> {
    let rules = guarded_rules(restricted, grants)?;
    if let Some((open, ours, guarded, theirs)) = overlaps(grants, restricted).first() {
        return Err(format!(
            "grant {0} (rule {ours}) reaches sources of the [relay].restricted grant {1} (rule {theirs}), so an ordinary approval of {0} would open them: ai-env as deployer -- ai-env relay grant {0} '<rules that leave them out>'",
            open.grant_id, guarded.grant_id
        ));
    }
    if rules.len() > RULES_MAX {
        return Err(format!("the [relay].restricted grants have {} rules together, over {RULES_MAX}", rules.len()));
    }
    Ok(rules)
}

/// The `[relay].restricted` ids, sorted: what [`Published::restricted_grants`] is compared with.
pub(crate) fn restricted_ids(cfg: &BridgeConfig) -> Vec<String> {
    super::params::normalized(&cfg.relay.restricted)
}

/// The rules of every `[agent_scope]` table; none, or more than a key may hold, is exit 1.
fn ceiling(cfg: &BridgeConfig, what: &str) -> Result<Vec<String>> {
    let rules = cfg.agent_ceiling()?;
    if rules.is_empty() {
        return Err(CliError::Msg(format!("{what}: bridge.toml has no [agent_scope.NAME] table, and a key that opens nothing is not published (to stop every token: ai-env relay token revoke --kid=KID)")));
    }
    if rules.len() > RULES_MAX {
        return Err(CliError::Msg(format!("{what}: the [agent_scope] tables have {} rules together, over {RULES_MAX}: use wider globs or fewer scopes", rules.len())));
    }
    Ok(rules)
}

/// `--not-after`, checked against the key: its end, `YYYY-MM-DDTHH:MM:SSZ`. A key past its own end is exit 1.
fn key_end(key: &AgentKey, given: Option<&str>, now: u64, what: &str) -> Result<String> {
    let usage = |why: String| CliError::Usage(format!("{what}: {why}"));
    let last = rfc3339_utc(key.end())[..10].to_string();
    if now > key.end() {
        return Err(CliError::Msg(format!("{what}: key {} ended {last}, {KEY_DAYS} days after it was made: {DEPLOYER} promote takes the standby", key.kid)));
    }
    let day = match given {
        Some(_) => not_after_day(given, now).map_err(usage)?,
        // Days of one form compare as text.
        None => rfc3339_utc(now + PUBLISH_DAYS * DAY_S)[..10].to_string().min(last.clone()),
    };
    if day > last {
        return Err(usage(format!("--not-after {day} is past the last day of key {}, {last} ({KEY_DAYS} days after it was made)", key.kid)));
    }
    policy::not_after_of_day(&day).map_err(|e| usage(format!("--not-after {day}: {e}")))
}

/// The three lists of one read: each as it stands, and parsed. One that does not parse is exit 1, nothing written.
struct Lists {
    key: Held,
    keys: Vec<AgentKeyEntry>,
    revoked: Held,
    revoked_kids: Vec<String>,
    grants: Vec<Grant>,
}

/// `what` as `params`' texts take it: they put `relay` before it themselves.
fn short(what: &str) -> &str {
    what.strip_prefix("relay ").unwrap_or(what)
}

fn read_lists(what: &str) -> Result<Lists> {
    let what = short(what);
    let mut held = read(what, &[AGENT_KEY, AGENT_REVOKED, GRANTS])?;
    let (grants, revoked, key) = (held.remove(2), held.remove(1), held.remove(0));
    let keys = agent_lists::parse_agent_key(&key.value).map_err(|e| unparsed(what, key.name, &e))?;
    let revoked_kids = agent_lists::parse_revoked(&revoked.value).map_err(|e| unparsed(what, revoked.name, &e))?.into_iter().filter_map(|e| e.kid).collect();
    let grants = policy::parse_grants(&grants.value).map_err(|e| unparsed(what, grants.name, &e))?;
    Ok(Lists { key, keys, revoked, revoked_kids, grants })
}

/// What [`put_active`] is to write, its key checked, before anything is written.
struct Wanted {
    entry: AgentKeyEntry,
    lists: Lists,
    restricted_grants: Vec<String>,
}

/// `key`'s entry against the relay's lists as they are now: the restricted grants (exit 9), a revoked key (exit 1). A rule
/// for which the relay asks the chat's approval today stays one, unless `unrestrict` (exit 9): on a new Mac, or after an
/// edit of `[relay].restricted`, its sources would open with a token alone.
fn wanted(ctx: &RelayCtx, key: &AgentKey, not_after: &str, unrestrict: bool, what: &str) -> Result<Wanted> {
    let allow = ceiling(&ctx.cfg, what)?;
    let lists = read_lists(what)?;
    let restricted = restricted_rules(&ctx.cfg.relay.restricted, &lists.grants).map_err(|why| CliError::Policy(format!("{what}: {why}; nothing was written")))?;
    let opened: Vec<&str> = lists.keys.iter().flat_map(|e| e.restricted.iter().flatten()).filter(|old| !restricted.iter().any(|new| rule_within(old, new))).map(String::as_str).collect();
    if !opened.is_empty() && !unrestrict {
        return Err(CliError::Policy(format!("{what}: {} would no longer need the chat's approval ({} v{} asks for it, [relay].restricted of {} does not name its grant); nothing was written: name the grant there, or say --unrestrict", opened.join(" "), lists.key.name, lists.key.version, ctx.paths.config.display())));
    }
    if lists.revoked_kids.contains(&key.kid) {
        return Err(CliError::Msg(format!("{what}: key {} is revoked ({} v{}): {DEPLOYER} promote takes the standby", key.kid, lists.revoked.name, lists.revoked.version)));
    }
    let entry = AgentKeyEntry { allow: Some(allow), restricted: Some(restricted), ..agent_lists::key_entry(&key.iss, &key.public, not_after, ACTIVE) };
    rendered(short(what), AGENT_KEY, std::slice::from_ref(&entry), agent_lists::render_agent_key)?;
    Ok(Wanted { entry, lists, restricted_grants: restricted_ids(&ctx.cfg) })
}

/// The relay's two parameters: an empty list of revoked tokens when there is none, without which the relay takes no token,
/// then the key's entry unless it is there already. The index then says what is published, and a row records it.
fn put_active(ctx: &RelayCtx, op: &crate::bridge::identity::Operator, keys: &mut AgentKeys, wanted: Wanted, op_word: &str, what: &str) -> Result<()> {
    let Wanted { entry, lists, restricted_grants } = wanted;
    let what = short(what);
    if !lists.revoked.exists {
        let version = write(ctx, op, what, &lists.revoked, "[]")?;
        say(&format!("{AGENT_REVOKED} v{version}: made, empty"));
    }
    if let Some(other) = lists.keys.iter().find(|e| e.iss != entry.iss) {
        note(&format!("{AGENT_KEY} held the key {} of {}: that Mac's agent tokens end within 60 s", other.kid, other.iss));
    }
    let same = lists.keys.len() == 1 && lists.keys[0] == entry;
    let version = if same { lists.key.version } else { write(ctx, op, what, &lists.key, &rendered(what, AGENT_KEY, std::slice::from_ref(&entry), agent_lists::render_agent_key)?)? };
    let (allow, restricted) = (entry.allow.unwrap_or_default(), entry.restricted.unwrap_or_default());
    let outcome = match (same, op_word) {
        (true, _) => "unchanged",
        (false, "promote") => "promoted",
        (false, _) => "published",
    };
    let day = entry.not_after[..10].to_string();
    let pairs = [("op", op_word.to_string()), ("kid", entry.kid.clone()), ("outcome", outcome.to_string()), ("version", version.to_string()), ("not_after", day.clone()), ("rules", allow.len().to_string()), ("restricted", restricted.len().to_string())];
    keys.published = Some(Published { kid: entry.kid.clone(), not_after: entry.not_after, version, allow, restricted, restricted_grants });
    keys.save_index()?;
    audit(&ctx.paths, AGENT_KEYGEN, &pairs);
    keys.drop_old()?;
    let shown = keys.published.as_ref();
    let list = |rules: Option<&Vec<String>>| rules.filter(|r| !r.is_empty()).map_or_else(|| "none".to_string(), |r| r.join(" "));
    let said = if same { format!("{AGENT_KEY} v{version} holds the key {} already until {day}; nothing written", entry.kid) } else { format!("published the key {} of {} until {day} ({AGENT_KEY} v{version}); the relay takes its tokens within 60 s", entry.kid, entry.iss) };
    say(&said);
    say(&format!("  its tokens may open: {}", list(shown.map(|p| &p.allow))));
    say(&format!("  and need the chat's approval too (ai-env relay access) for: {}", list(shown.map(|p| &p.restricted))));
    Ok(())
}

/// `relay token-key publish [--not-after DAY] [--unrestrict]`, as the deployer.
fn cmd_publish(store: &Keystore, not_after: Option<&str>, unrestrict: bool) -> Result<()> {
    const WHAT: &str = "relay token-key publish";
    let mut given: Vec<String> = not_after.map_or_else(Vec::new, |day| vec!["--not-after".to_string(), day.to_string()]);
    given.extend(unrestrict.then(|| "--unrestrict".to_string()));
    gate("token-key publish", &given)?;
    let ctx = RelayCtx::load()?;
    ctx.cfg.validate_relay()?;
    ceiling(&ctx.cfg, WHAT)?;
    locked(&ctx, || {
        let mut keys = AgentKeys::load(store.root())?;
        let key = keys.active.clone().ok_or_else(|| CliError::NoKey(format!("{WHAT}: this Mac has no signing key: ai-env relay token-key init")))?;
        let until = key_end(&key, not_after, unix_now(), WHAT)?;
        let helper = Helper::find().map_err(|e| e.into_cli(WHAT))?;
        usable(&helper, &key, ACTIVE, WHAT)?;
        let op = ctx.operator(WHAT)?;
        let wanted = wanted(&ctx, &key, &until, unrestrict, WHAT)?;
        put_active(&ctx, &op, &mut keys, wanted, "publish", WHAT)
    })
}

/// `relay token-key promote`, as the deployer. The index changes before the relay's parameter does: from then on nothing is
/// signed with the old key, and nothing with the new one until the relay has it, should the write fail.
fn cmd_promote(store: &Keystore, unrestrict: bool) -> Result<()> {
    const WHAT: &str = "relay token-key promote";
    gate("token-key promote", &unrestrict.then(|| "--unrestrict".to_string()).into_iter().collect::<Vec<_>>())?;
    let ctx = RelayCtx::load()?;
    ctx.cfg.validate_relay()?;
    ceiling(&ctx.cfg, WHAT)?;
    locked(&ctx, || {
        let mut keys = AgentKeys::load(store.root())?;
        let key = keys.standby.clone().ok_or_else(|| CliError::NoKey(format!("{WHAT}: this Mac has no standby key: ai-env relay token-key init")))?;
        let until = key_end(&key, None, unix_now(), WHAT)?;
        let helper = Helper::find().map_err(|e| e.into_cli(WHAT))?;
        usable(&helper, &key, STANDBY, WHAT)?;
        let op = ctx.operator(WHAT)?;
        let wanted = wanted(&ctx, &key, &until, unrestrict, WHAT)?;
        let former = keys.active.replace(key);
        keys.standby = None;
        keys.old.extend(former.iter().map(|k| k.kid.clone()));
        keys.save_index()?;
        put_active(&ctx, &op, &mut keys, wanted, "promote", WHAT).inspect_err(|_| {
            note(&format!("the standby is now this Mac's active key, but the relay may not have it: {DEPLOYER} publish, before any new token"));
        })?;
        if let Some(former) = former {
            say(&format!("the relay refuses every token of the old key {} within 60 s; a worker takes them until its file is replaced", former.kid));
        }
        say("next:");
        say("  ai-env relay token mint …   (new tokens for the agents that go on)");
        say("  ai-env relay token-key init   (a new standby key)");
        say("  ai-env relay token-key show --ring > agent-ring.json   (for every worker's host, then restart the worker)");
        Ok(())
    })
}

// ---- show ---------------------------------------------------------------------------------------

/// The workers' file: both keys, each until [`AgentKey::end`], checked with the Secure Enclave first (no dialog); one that
/// this Mac's record says is revoked is left out.
fn ring(paths: &Paths, keys: &AgentKeys) -> Result<String> {
    const WHAT: &str = "relay token-key show --ring";
    let revoked = super::token::Record::load(paths)?;
    let mut entries = Vec::new();
    for (standing, key) in [(ACTIVE, &keys.active), (STANDBY, &keys.standby)] {
        let Some(key) = key else { continue };
        if revoked.kid_revoked(&key.kid) {
            note(&format!("the {standing} key {} is revoked: left out", key.kid));
            continue;
        }
        usable(&Helper::find().map_err(|e| e.into_cli(WHAT))?, key, standing, WHAT)?;
        entries.push(agent_lists::key_entry(&key.iss, &key.public, &rfc3339_utc(key.end()), standing));
    }
    if entries.is_empty() {
        return Err(CliError::NoKey(format!("{WHAT}: this Mac has no signing key: ai-env relay token-key init")));
    }
    if entries.len() == 1 {
        side_note("one key only: a rotation will need a new file on every worker (ai-env relay token-key init makes the other)");
    }
    agent_lists::render_agent_ring(&entries).map_err(|e| CliError::Msg(format!("{WHAT}: {e}")))
}

/// `relay token-key show [--ring | --json]`: no AWS call, no dialog.
fn cmd_show(store: &Keystore, as_ring: bool, json: bool) -> Result<()> {
    let paths = Paths::resolve()?;
    let keys = AgentKeys::load(store.root())?;
    if as_ring {
        say(&ring(&paths, &keys)?);
        return Ok(());
    }
    if json {
        let key = |k: &Option<AgentKey>| k.as_ref().map(|k| serde_json::json!({"kid": k.kid, "iss": k.iss, "created": rfc3339_utc(k.created), "not_after": rfc3339_utc(k.end())}));
        let doc = serde_json::json!({"active": key(&keys.active), "standby": key(&keys.standby), "published": keys.published});
        say(&serde_json::to_string_pretty(&doc).unwrap_or_default());
        return Ok(());
    }
    if !keys.enrolled() {
        say("no signing key on this Mac: ai-env relay token-key init");
        return Ok(());
    }
    for (standing, key) in [("active ", &keys.active), ("standby", &keys.standby)] {
        match key {
            Some(k) => say(&format!("{standing}  {}  of {}, made {}, good until {}", k.kid, k.iss, &rfc3339_utc(k.created)[..10], &rfc3339_utc(k.end())[..10])),
            None => say(&format!("{standing}  none (ai-env relay token-key init)")),
        }
    }
    match &keys.published {
        Some(p) => {
            say(&format!("published  {}  until {} ({AGENT_KEY} v{})", p.kid, &p.not_after[..10.min(p.not_after.len())], p.version));
            say(&format!("  may open: {}", p.allow.join(" ")));
            say(&format!("  with the chat's approval too: {}", if p.restricted.is_empty() { "none".to_string() } else { p.restricted.join(" ") }));
        }
        None => say(&format!("published  none ({DEPLOYER} publish)")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const NOW: u64 = 1_800_000_000;

    fn key(created: u64) -> AgentKey {
        let public = ai_env_worker::mldsa::MlDsa65Key::generate().unwrap().public_key().clone();
        AgentKey { kid: public.kid(), iss: "mac".into(), public, created, blob: b"wrapped".to_vec() }
    }

    /// `root/agent-keys` holding `active`.
    fn saved(root: &Path, active: &AgentKey) -> AgentKeys {
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut keys = AgentKeys::load(root).unwrap();
        assert!(!keys.enrolled());
        keys.save_key(active).unwrap();
        keys.active = Some(active.clone());
        keys.save_index().unwrap();
        keys
    }

    /// What was written comes back; a file open to others, a symlink, or one key's files under another's id does not.
    #[test]
    fn the_keys_on_disk_are_taken_whole_or_not_at_all() {
        let root = tempfile::tempdir().unwrap();
        let (a, b) = (key(NOW), key(NOW));
        let keys = saved(root.path(), &a);
        assert_eq!(AgentKeys::load(root.path()).unwrap(), keys);
        let (dir, load) = (root.path().join(DIR), || AgentKeys::load(root.path()).map(|_| ()).map_err(|e| e.to_string()));
        let blob = dir.join(&a.kid).join(BLOB);
        std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load().unwrap_err().contains("it is not this user's alone (mode 640)"));
        std::fs::remove_file(&blob).unwrap();
        assert!(load().unwrap_err().contains("it has no key.blob"));
        let elsewhere = root.path().join("blob");
        std::fs::write(&elsewhere, b"wrapped").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &blob).unwrap();
        assert!(load().unwrap_err().contains("it is a symlink"));
        std::fs::remove_file(&blob).unwrap();
        write_atomic_mode(&blob, b"wrapped", 0o600).unwrap();
        load().unwrap();
        keys.save_key(&b).unwrap();
        std::fs::copy(dir.join(&b.kid).join(META), dir.join(&a.kid).join(META)).unwrap();
        assert!(load().unwrap_err().contains("its meta.toml is not this key's"));
        std::fs::remove_dir_all(dir.join(&a.kid)).unwrap();
        assert_eq!(AgentKeys::load(root.path()).unwrap().active, None, "a key whose directory is gone is a missing key");
    }

    /// A key is good through its 731st day; `publish` takes a year of it, or what is left, and no day past the end.
    #[test]
    fn a_key_is_published_until_a_day_within_its_own_end() {
        let k = key(NOW);
        let day = |t: u64| rfc3339_utc(t)[..10].to_string();
        let last = day(NOW + KEY_DAYS * DAY_S);
        assert_eq!(rfc3339_utc(k.end()), format!("{last}T23:59:59Z"));
        assert_eq!(key_end(&k, None, NOW, "x").unwrap(), format!("{}T23:59:59Z", day(NOW + PUBLISH_DAYS * DAY_S)));
        assert_eq!(key_end(&k, None, NOW + 500 * DAY_S, "x").unwrap(), format!("{last}T23:59:59Z"));
        assert_eq!(key_end(&k, Some(&last), NOW + DAY_S, "x").unwrap(), format!("{last}T23:59:59Z"));
        for (given, now) in [(day(NOW + (KEY_DAYS + 1) * DAY_S), NOW + DAY_S), (day(NOW - DAY_S), NOW), ("soon".to_string(), NOW)] {
            assert_eq!(key_end(&k, Some(&given), now, "x").unwrap_err().exit_code(), 2, "{given}");
        }
        assert!(key_end(&k, None, k.end(), "x").is_ok());
        assert_eq!(key_end(&k, None, k.end() + 1, "x").unwrap_err().exit_code(), 1, "a key past its end is not published");
    }

    /// The union of the restricted grants' rules; a missing one, an open one that meets them, and too many are refused.
    #[test]
    fn restricted_rules_are_the_grants_own_or_nothing() {
        let ids = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let grant = |id: &str, allow: &[&str]| Grant { grant_id: id.into(), allow: ids(allow) };
        let grants = [grant("a", &["x/list", "x/get"]), grant("b", &["x/get", "y/*"]), grant("c", &["z/get"])];
        assert_eq!(restricted_rules(&ids(&["a", "b"]), &grants).unwrap(), ["x/get", "x/list", "y/*"]);
        assert_eq!(restricted_rules(&[], &grants).unwrap(), Vec::<String>::new());
        assert!(restricted_rules(&ids(&["a", "d"]), &grants).unwrap_err().contains("[relay].restricted names d, which"));
        let e = restricted_rules(&ids(&["a"]), &grants).unwrap_err();
        assert!(e.contains("grant b (rule x/get)") && e.contains("grant a (rule x/get)"), "{e}");
        assert_eq!(guarded_rules(&ids(&["a"]), &grants).unwrap(), ["x/get", "x/list"], "without the refusal of the open one");
        let many: Vec<String> = (0..=RULES_MAX).map(|n| format!("s{n}/get")).collect();
        assert!(restricted_rules(&ids(&["m"]), &[Grant { grant_id: "m".into(), allow: many }]).unwrap_err().contains(&format!("have {} rules together, over {RULES_MAX}", RULES_MAX + 1)));
    }
}
