//! Agent tokens: `ai-env relay token mint|list|revoke`.
//!
//! A token opens the info sources that one `[agent_scope.NAME]` of bridge.toml names, for 1, 8 or 24 hours, to whoever
//! holds it. The owner mints them, at this Mac, with a touch ([`Helper::sign`]); nothing else does, and nothing renews one.
//! `mint` puts them on stdout as `.env` lines and keeps no copy: [`Record`], what `list` shows and `revoke --agent` reads,
//! holds their ids, scopes and ends.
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

/// How long a row stays in the record after its token's end.
const KEEP_S: u64 = 7 * 86_400;
/// How long an entry stays in the revoked list after its token's end: the relay's clock is not this Mac's.
const PRUNE_S: u64 = 300;
/// The longest a token lasts: when the end of one this Mac did not mint is not known.
const LONGEST_S: u64 = TTLS_S[2];

impl TokenTtl {
    pub(crate) fn seconds(self) -> u64 {
        match self {
            TokenTtl::H1 => TTLS_S[0],
            TokenTtl::H8 => TTLS_S[1],
            TokenTtl::H24 => TTLS_S[2],
        }
    }
}

/// `ai-env relay token …`.
pub fn main(store: &Keystore, cmd: RelayTokenCmd) -> Result<()> {
    match cmd {
        RelayTokenCmd::Mint { scopes, agent, ttl, chat } => cmd_mint(store, &scopes, &agent, ttl.seconds(), chat.as_deref()),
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

/// The dialog's text, at most [`REASON_MAX`] characters: as many names as fit.
fn reason(agent: &str, ttl: u64, names: &[&str]) -> String {
    let head = format!("sign {} for {agent}, {} h: ", counted(names.len(), "agent token"), ttl / 3_600);
    let full = format!("{head}{}", names.join(", "));
    if full.len() <= REASON_MAX {
        return full;
    }
    (0..names.len())
        .rev()
        .map(|shown| format!("{head}{} and {} more", names[..shown].join(", "), names.len() - shown))
        .find(|text| text.len() <= REASON_MAX)
        .unwrap_or_else(|| format!("sign {}, {} h", counted(names.len(), "agent token"), ttl / 3_600))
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

/// `ai-env relay token mint SCOPE... --agent LABEL --ttl 1h|8h|24h [--chat UUID]`. Everything that can be refused is
/// refused before the dialog. After it each token is verified as a worker would, recorded and audited, and only then do
/// the lines go to stdout, which holds nothing else; what they are goes to stderr.
fn cmd_mint(store: &Keystore, names: &[String], agent: &str, ttl: u64, chat: Option<&str>) -> Result<()> {
    const WHAT: &str = "relay token mint";
    if !valid_id(agent) {
        return Err(CliError::Usage(format!("{WHAT}: --agent {agent:?} is not an id ({NAME_RULE})")));
    }
    let lines = line_names(names)?;
    let paths = Paths::resolve()?;
    let cfg = BridgeConfig::load(&paths)?.unwrap_or_default();
    cfg.validate_relay()?;
    let scopes = names.iter().zip(lines).map(|(name, line)| Ok((name.clone(), line, cfg.agent_scope(name)?))).collect::<Result<Vec<_>>>()?;
    let now = unix_now();
    let chat = chat.map(|sid| chat_target(&paths, sid, now, false, "relay token mint --chat", "mint without --chat", "open the chat first, or mint without --chat")).transpose()?;
    let keys = AgentKeys::load(store.root())?;
    let (key, published) = signing_key(WHAT, &keys, &Record::load(&paths)?)?;
    if published.restricted_grants != restricted_ids(&cfg) {
        return Err(CliError::Msg(format!("{WHAT}: [relay].restricted changed since the key was published, so the relay asks for other approvals than bridge.toml says: {PUBLISH}")));
    }
    let planned = plan(&cfg, published, &key.iss, &scopes, agent, ttl, now)?;
    let helper = Helper::find().map_err(|e| e.into_cli(WHAT))?;
    usable(&helper, key, ACTIVE, WHAT)?;
    let into: Vec<String> = planned.iter().map(|p| p.name.clone()).collect();
    let vm = chat.as_ref().map(|target| ChatVm::open(store, target)).transpose()?;
    if let Some(vm) = &vm {
        // Whether its `.env` takes these lines: what can be refused there is refused before anything is signed.
        vm.set(&SetRequest { names: &into, ..SetRequest::default() })?;
    }

    note(&format!("{} for {agent}, until {}:", counted(planned.len(), "agent token"), rfc3339_utc(now + ttl)));
    for p in &planned {
        note(&format!("  {}: {}", p.scope, p.claims.scope.rules().join(" ")));
    }
    let shown: Vec<&str> = planned.iter().map(|p| p.scope.as_str()).collect();
    let inputs: Vec<String> = planned.iter().map(|p| p.input.clone()).collect();
    let signatures = match helper.sign(&key.blob, &reason(agent, ttl, &shown), &inputs) {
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
        record.tokens.extend(planned.iter().map(|p| Minted { jti: p.claims.jti.clone(), agent: agent.to_string(), scope: p.scope.clone(), rules: p.claims.scope.rules(), kid: key.kid.clone(), iat: p.claims.iat, exp: p.claims.exp }));
        record.save(&paths, unix_now())
    })?;
    token_rows(&paths, &planned, &key.kid, "minted", chat.as_ref())?;

    let ids = planned.iter().map(|p| p.claims.jti.as_str()).collect::<Vec<_>>().join(" ");
    let sent = match &vm {
        Some(vm) => vm.set(&SetRequest { tokens: &puts, ..SetRequest::default() }).map(|_| ()),
        None => print_lines(&puts),
    };
    sent.inspect_err(|_| {
        note(&format!("the tokens are signed and recorded; if they are of no use: ai-env relay token revoke {ids}"));
    })?;
    for p in &planned {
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

    /// The dialog names what it signs, within the helper's 200 characters of printable ASCII, whatever the names' lengths.
    #[test]
    fn the_dialogs_text_names_the_scopes_within_its_limit() {
        assert_eq!(reason("ci-bot", 3_600, &["app-logs"]), "sign 1 agent token for ci-bot, 1 h: app-logs");
        let names: Vec<String> = (0..BATCH_MAX).map(|n| format!("scope-{n:02}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let text = reason("ci-bot", 86_400, &names);
        assert!(text.starts_with("sign 32 agent tokens for ci-bot, 24 h: scope-00, scope-01, ") && text.ends_with(" more") && text.len() <= REASON_MAX, "{text}");
        let long = "n".repeat(64);
        for (agent, names) in [(long.as_str(), vec![long.as_str(); 3]), ("a", vec![long.as_str(); 32]), (long.as_str(), vec!["a"])] {
            let text = reason(agent, 28_800, &names);
            assert!(!text.is_empty() && text.len() <= REASON_MAX && text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
        }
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

    /// What the arguments name: an agent's tokens that have not ended, an id once, an unknown id until a day from now, no ended one.
    #[test]
    fn what_a_revoke_names() {
        let record = Record { tokens: vec![minted(1, "a", "k", NOW + 10), minted(2, "a", "k", NOW), minted(3, "b", "k", NOW + 20)], ..Record::default() };
        let ids = |v: &[u32]| v.iter().map(|n| minted(*n, "a", "k", NOW).jti).collect::<Vec<_>>();
        assert_eq!(named(&record, &[], Some("a"), None, NOW).unwrap(), [by_jti(1, NOW + 10)]);
        assert_eq!(named(&record, &[], Some("c"), None, NOW).unwrap_err().exit_code(), 1);
        assert_eq!(named(&record, &ids(&[3, 3, 2, 9]), None, None, NOW).unwrap(), [by_jti(3, NOW + 20), by_jti(9, NOW + 86_400)]);
        assert_eq!(named(&record, &[], None, Some("k"), NOW).unwrap(), [by_kid("k")]);
        for (jtis, agent, kid) in [(ids(&[1]), Some("A B"), None), (vec!["x".to_string()], None, None), (Vec::new(), None, Some("k"))] {
            assert_eq!(check_named(&jtis, agent, kid).unwrap_err().exit_code(), 2);
        }
    }
}
