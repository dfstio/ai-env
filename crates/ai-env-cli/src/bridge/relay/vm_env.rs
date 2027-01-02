//! The agent tokens in the `.env` of a chat's checkout in its VM, and the credentials for Docker work beside them
//! ([`credential`]), from the Mac: read, set, kept over a chat's move to another VM, and taken out of a message the owner
//! pasted them into ([`pasted`]).
//!
//! The Mac runs one short command in the chat's directory there, as the agent: `ai-env-relay-mcp --env-file read|set`
//! (`agent::exec::capture_fed`: a spawn of its own on the same `/agent` route as `vm exec`). It is the program that hands the
//! tokens to the relay, so both sides mean the same file, and it does all the work on it: which line, the atomic
//! replacement, mode 0600, the refusals (a file git does not ignore, a symlink). A request and an answer are JSON on the
//! command's stdin and stdout: no token and no credential is in an argument, a log line, a trace or an audit row, and no other
//! line of the file comes to the Mac.
//!
//! [`TokenKeeper`] holds what a chat's `.env` held at the last turn's end, or as the chat left its VM, in memory only, and
//! writes it, but for the expired tokens, into the chat's next VM before its claude starts there. Nothing here mints, renews
//! or asks for a token or a credential.
use crate::bridge::agent::exec::{agent_env, capture_fed, spawn_env};
use crate::bridge::agent::{AgentEnv, SpawnSpec};
use crate::bridge::api::{EndpointClient, MicrovmApi, VmInfo};
use crate::bridge::errors::BridgeError;
use crate::bridge::vm::cmd::Ctx;
use crate::bridge::vm::registry::VmRow;
use crate::wire::redact::{scrub, Secret};
use ai_env_worker::agent_env::{self, valid_name, PREFIX, TOKENS_MAX};
use ai_env_worker::agent_jwt::{peek, TOKEN_MAX};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::time::Duration;

pub(crate) mod credential;
pub mod pasted;
use credential::{valid_variable, CREDENTIALS_MAX, VALUE_MAX};

/// The program in the VM's image (`ai_env_relay_client::envfile`).
const PROGRAM: &str = "/usr/local/bin/ai-env-relay-mcp";
/// [`PROGRAM`], or a test's own.
fn program() -> String {
    #[cfg(test)]
    if let Some(program) = tests::OWN_PROGRAM.with_borrow(Clone::clone) {
        return program;
    }
    PROGRAM.into()
}

/// One command's whole time: a socket to a running VM, the program, its git.
pub const RUN_LIMIT: Duration = Duration::from_secs(15);
/// The most of it a chat's move waits for ([`TokenKeeper::leaving`], [`TokenKeeper::arrive`]).
const MOVE_LIMIT: Duration = Duration::from_secs(5);
/// The most failures a chat's owner is told: the agent may have written their texts.
const TOLD_MAX: usize = 8;
/// The most of its answer that is kept: every token and every credential a file may hold. JSON writes a quote and a backslash
/// of a credential as two characters.
const ANSWER_MAX: usize = TOKENS_MAX * (TOKEN_MAX + 128) + CREDENTIALS_MAX * (2 * VALUE_MAX + 128);
/// The exit of an argument parser that does not know `--env-file`: an image built before it.
const USAGE_EXIT: i32 = 2;

/// Which line a token or a credential goes to (`ai_env_relay_client::envfile::Place`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// The line of that name, whatever it holds: the owner named it.
    Named,
    /// The line that holds this token already, else the name, else the name with a number: a token without a name of its own,
    /// or one a chat brings along, replaces no unexpired one. A credential a chat brings along: the line of its name, unless
    /// the file has one already.
    Free,
}

/// A token to set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Put {
    /// Its line's name, without `AI_ENV_JWT_`.
    pub name: String,
    pub token: Secret<String>,
    pub place: Place,
}

/// A credential to set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PutCredential {
    /// Its whole variable.
    pub name: String,
    pub value: Secret<String>,
    pub place: Place,
}

/// What goes into a `.env`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Puts {
    pub tokens: Vec<Put>,
    pub credentials: Vec<PutCredential>,
}

impl Puts {
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty() && self.credentials.is_empty()
    }

    /// None of it was set, for this reason.
    #[must_use]
    pub fn unset(&self, why: &EnvFault) -> Stored {
        let of = |none: bool, why: &EnvFault| if none { Ok(Vec::new()) } else { Err(why.clone()) };
        let older = if *why == EnvFault::OldImage { &EnvFault::NoCredentials } else { why };
        Stored { tokens: of(self.tokens.is_empty(), why), credentials: of(self.credentials.is_empty(), older) }
    }

    /// `2 agent tokens and 1 credential`, of the kinds `stored` says `good` of; `None` when there is none.
    fn counted(&self, stored: &Stored, good: impl Fn(&Result<Vec<String>, EnvFault>) -> bool) -> Option<String> {
        let kinds = [(self.tokens.len(), "agent token", &stored.tokens), (self.credentials.len(), "credential", &stored.credentials)];
        let texts: Vec<String> = kinds.iter().filter(|(n, _, end)| *n > 0 && good(end)).map(|(n, what, _)| format!("{n} {what}{}", if *n == 1 { "" } else { "s" })).collect();
        (!texts.is_empty()).then(|| texts.join(" and "))
    }
}

/// What became of [`Puts`]: each token's and each credential's line, in their order, or why the one kind or the other was not
/// set. An image from before credentials takes the tokens still.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub tokens: Result<Vec<String>, EnvFault>,
    pub credentials: Result<Vec<String>, EnvFault>,
}

impl Stored {
    /// Each reason something was not set.
    fn faults(&self) -> Vec<&EnvFault> {
        let mut faults: Vec<&EnvFault> = [&self.tokens, &self.credentials].into_iter().filter_map(|end| end.as_ref().err()).collect();
        faults.dedup();
        faults
    }
}

/// A token line of the VM's `.env`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvToken {
    pub name: String,
    pub token: Secret<String>,
    /// When it ends (unix seconds), as it says itself: nothing on this side verifies it.
    pub exp: u64,
}

/// A credential line of the VM's `.env`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Credential {
    /// Its whole variable.
    pub name: String,
    pub value: Secret<String>,
}

/// The lines of the VM's `.env` that are ai-env's to carry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvLines {
    pub tokens: Vec<EnvToken>,
    pub credentials: Vec<Credential>,
}

/// Why the VM's `.env` was not read or changed. Its text holds no token and no credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvFault {
    /// The command in the VM refused: its code (`not_ignored`, `symlink`, `not_a_file`, …) and its reason.
    Refused { code: String, message: String },
    /// The VM's image is older than the command.
    OldImage,
    /// Its command takes tokens only.
    NoCredentials,
    /// The VM was not reached, or did not answer as it should.
    Failed(String),
}

impl std::fmt::Display for EnvFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnvFault::Refused { message, .. } => f.write_str(message),
            EnvFault::OldImage => f.write_str("the VM's image is older than agent tokens"),
            EnvFault::NoCredentials => f.write_str("the VM's image is older than credentials for Docker work"),
            EnvFault::Failed(why) => f.write_str(why),
        }
    }
}

/// The command's request (`ai_env_relay_client::envfile::SetRequest`). Without credentials it is the one that an image from
/// before them reads.
#[derive(Default, Clone, Copy, Serialize)]
pub struct SetRequest<'a> {
    pub tokens: &'a [Put],
    /// Lines a later request is to set, for which the file must have room too.
    pub names: &'a [String],
    #[serde(skip_serializing_if = "<[PutCredential]>::is_empty")]
    pub credentials: &'a [PutCredential],
}

/// The command's answer (`ai_env_relay_client::envfile::Reply`).
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reply {
    Held {
        lines: Vec<Line>,
        #[serde(default)]
        credentials: Vec<Credential>,
    },
    Set { names: Vec<String> },
    Refused { code: String, message: String },
}

#[derive(Deserialize)]
struct Line {
    name: String,
    token: Secret<String>,
}

/// A text of the VM's for a note or an error: the agent runs there and may have written it, so one line, no control
/// character, none that shows nothing or turns the text around, nothing that looks like a secret, and short.
pub(crate) fn vm_text(text: &str) -> String {
    let unseen = |c: &char| matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}');
    scrub(text).chars().filter(|c| !unseen(c)).map(|c| if c.is_control() { ' ' } else { c }).take(300).collect()
}

/// Run the command ([`PROGRAM`]) in `dir`, the directory the chat's claude runs in there. `vars`: the spawn's environment
/// (`agent::exec::spawn_env`).
async fn run<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, vars: BTreeMap<String, String>, dir: &str, op: &str, stdin: &Secret<Vec<u8>>) -> Result<Reply, EnvFault> {
    let argv = vec![program(), "--env-file".to_string(), op.to_string()];
    let spec = SpawnSpec { argv, cwd: Some(dir.to_string()), env: vars, detach_grace_s: None, id: None, claude: Vec::new() };
    let out = capture_fed(env, spec, None, stdin.expose(), ANSWER_MAX, RUN_LIMIT).await.map_err(|e| EnvFault::Failed(vm_text(&e.to_string())))?;
    let stdout = Secret::new(out.stdout);
    match out.status {
        0 => serde_json::from_slice::<Reply>(stdout.expose()).map_err(|_| EnvFault::Failed("the command for the .env answered no JSON of its own".into())),
        USAGE_EXIT => Err(EnvFault::OldImage),
        n => Err(EnvFault::Failed(format!("the command for the .env ended with {n}: {}", vm_text(String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or_default())))),
    }
}

/// The token and credential lines of the `.env` in the checkout around `dir` (a VM path; the chat's own directory,
/// `WorkspaceRef::vm_cwd`). A missing file holds none; a line whose value is not one whole token, or no credential, is left out.
pub async fn read<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, vars: BTreeMap<String, String>, dir: &str) -> Result<EnvLines, EnvFault> {
    match run(env, vars, dir, "read", &Secret::new(Vec::new())).await? {
        Reply::Held { lines, credentials } => Ok(EnvLines { tokens: checked(lines), credentials: checked_credentials(credentials) }),
        other => Err(unexpected(other)),
    }
}

/// Set what `req` holds in the `.env` of the checkout around `dir`, all in one replacement of the file or none; the name of
/// each token's line, then of each credential's, in their order. Callable from any process that reaches the VM: the wrapper,
/// `relay token mint --chat` and `session env` ([`set_in_chat`]).
pub async fn set<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, vars: BTreeMap<String, String>, dir: &str, req: &SetRequest<'_>) -> Result<Vec<String>, EnvFault> {
    let request = serde_json::to_vec(req).map(Secret::new).map_err(|_| EnvFault::Failed("the request does not serialise".into()))?;
    run(env, vars, dir, "set", &request).await.and_then(|reply| named(reply, req)).map_err(|e| older(e, req))
}

/// The answer to `set`: a good name for each token, and each credential's own.
fn named(reply: Reply, req: &SetRequest<'_>) -> Result<Vec<String>, EnvFault> {
    match reply {
        Reply::Set { names } if names.len() == req.tokens.len() + req.credentials.len() && names[..req.tokens.len()].iter().all(|n| valid_name(n)) && names[req.tokens.len()..].iter().eq(req.credentials.iter().map(|c| &c.name)) => Ok(names),
        other => Err(unexpected(other)),
    }
}

/// A command from before credentials refuses a request that holds some as no JSON of its own (`bad_request`), which one that
/// knows them never says of it (`ai_env_relay_client::envfile::set`).
fn older(e: EnvFault, req: &SetRequest<'_>) -> EnvFault {
    match e {
        EnvFault::OldImage if !req.credentials.is_empty() => EnvFault::NoCredentials,
        EnvFault::Refused { code, .. } if code == "bad_request" && !req.credentials.is_empty() => EnvFault::NoCredentials,
        e => e,
    }
}

fn unexpected(reply: Reply) -> EnvFault {
    match reply {
        Reply::Refused { code, message } => EnvFault::Refused { code: vm_text(&code), message: vm_text(&message) },
        Reply::Held { .. } | Reply::Set { .. } => EnvFault::Failed("the command for the .env answered something else".into()),
    }
}

/// The lines that are what they should be: a name, one whole token, each name once.
fn checked(lines: Vec<Line>) -> Vec<EnvToken> {
    let mut out: Vec<EnvToken> = Vec::new();
    for l in lines.into_iter().take(TOKENS_MAX) {
        let Some(claims) = Some(l.token.expose()).filter(|t| t.len() <= TOKEN_MAX).and_then(|t| peek(t).ok()) else { continue };
        if valid_name(&l.name) && !out.iter().any(|o| o.name == l.name) {
            out.push(EnvToken { name: l.name, token: l.token, exp: claims.exp });
        }
    }
    out
}

/// The credential lines that are what they should be, each name once.
fn checked_credentials(lines: Vec<Credential>) -> Vec<Credential> {
    let mut out: Vec<Credential> = Vec::new();
    for l in lines {
        let good = valid_variable(&l.name) && !l.value.expose().trim().is_empty() && credential::check(l.value.expose()).is_ok();
        if good && out.len() < CREDENTIALS_MAX && !out.iter().any(|o| o.name == l.name) {
            out.push(l);
        }
    }
    out
}

/// The VM of the chat `session` (the id its registry row names) and its directory there, as this Mac knows them: nothing is
/// asked or unsealed for it. A chat with no VM has no `.env` to set.
pub(crate) fn place_of(ctx: &Ctx, session: &str) -> crate::errors::Result<(VmRow, String)> {
    use crate::errors::CliError;
    let row = crate::bridge::registry::read(&ctx.paths, session)?.ok_or_else(|| CliError::Msg(format!("no chat {session} in {}", ctx.paths.sessions().display())))?;
    let cwd = row.cwd.ok_or_else(|| CliError::Msg(format!("the chat {session} names no project")))?;
    let vm_id = row.microvm_id.ok_or_else(|| CliError::Msg(format!("the chat {session} runs in no VM: put the line into the .env of the project itself")))?;
    let ws = crate::bridge::workspace::resolve(&ctx.cfg, std::path::Path::new(&cwd), None)?;
    let vm_row = crate::bridge::vm::registry::read_row(&ctx.paths, &vm_id)?.ok_or_else(|| BridgeError::VmNotFound(format!("{vm_id} (the chat's VM) has no row")))?;
    Ok((vm_row, ws.vm_cwd))
}

/// [`set`] for the chat `session`, from a process that is not its wrapper: its VM ([`place_of`]) is resumed when it is
/// suspended, and refused when it is gone. With nothing to set the file stays as it is, and the answer says whether the lines
/// `names` would be taken.
pub async fn set_in_chat<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, session: &str, req: &SetRequest<'_>) -> crate::errors::Result<Vec<String>> {
    let (vm_row, dir) = place_of(ctx, session)?;
    let vm = crate::bridge::remote::pipeline::running(api, &vm_row.id, ctx.poll(crate::bridge::vm::run::Poll::RESUMED)).await?;
    let env = agent_env(ctx, api, ep, &vm_row, Some(&vm))?;
    set(&env, spawn_env(ctx, &vm_row, &[]), &dir, req).await.map_err(|e| crate::errors::CliError::Msg(format!("the .env of the chat {session} was not changed: {e}")))
}

/// The end of a [`EnvChannel`]'s call.
pub type EnvFuture<T> = Pin<Box<dyn Future<Output = Result<T, EnvFault>>>>;

/// The end of a [`TokenKeeper::store`].
pub type StoreFuture = Pin<Box<dyn Future<Output = Stored>>>;

/// The `.env` of one chat in one VM, as the wrapper reaches it.
pub trait EnvChannel {
    /// The VM.
    fn vm(&self) -> &str;
    /// [`read`].
    fn read(&self) -> EnvFuture<EnvLines>;
    /// [`set`].
    fn set(&self, puts: Puts) -> EnvFuture<Vec<String>>;
}

/// [`EnvChannel::set`] for the tokens and for the credentials of `puts`, each kind on its own; `limit`: the most either waits.
async fn give(channel: &dyn EnvChannel, puts: &Puts, limit: Option<Duration>) -> Stored {
    let set = async |puts: Puts| match limit {
        _ if puts.is_empty() => Ok(Vec::new()),
        None => channel.set(puts).await,
        Some(limit) => tokio::time::timeout(limit, channel.set(puts)).await.unwrap_or_else(|_| Err(EnvFault::Failed(format!("no answer within {} s", limit.as_secs())))),
    };
    let (tokens, credentials) = tokio::join!(set(Puts { tokens: puts.tokens.clone(), ..Puts::default() }), set(Puts { credentials: puts.credentials.clone(), ..Puts::default() }));
    Stored { tokens, credentials }
}

/// A chat's `.env` in a live VM: its own endpoint clients, so it lives as long as the generation that runs there.
pub struct VmEnv<A, E> {
    ctx: Rc<Ctx>,
    api: std::sync::Arc<A>,
    ep: std::sync::Arc<E>,
    row: VmRow,
    vm: VmInfo,
    dir: String,
}

impl<A, E> VmEnv<A, E> {
    /// `dir`: `WorkspaceRef::vm_cwd`.
    pub(crate) fn new(ctx: Ctx, api: std::sync::Arc<A>, ep: std::sync::Arc<E>, row: VmRow, vm: VmInfo, dir: String) -> VmEnv<A, E> {
        VmEnv { ctx: Rc::new(ctx), api, ep, row, vm, dir }
    }
}

impl<A: MicrovmApi + 'static, E: EndpointClient + 'static> EnvChannel for VmEnv<A, E> {
    fn vm(&self) -> &str {
        &self.vm.id
    }

    fn read(&self) -> EnvFuture<EnvLines> {
        let (ctx, api, ep, row, vm, dir) = (Rc::clone(&self.ctx), self.api.clone(), self.ep.clone(), self.row.clone(), self.vm.clone(), self.dir.clone());
        Box::pin(async move {
            let env = agent_env(&ctx, &*api, &*ep, &row, Some(&vm)).map_err(|e| EnvFault::Failed(vm_text(&e.to_string())))?;
            read(&env, spawn_env(&ctx, &row, &[]), &dir).await
        })
    }

    fn set(&self, puts: Puts) -> EnvFuture<Vec<String>> {
        let (ctx, api, ep, row, vm, dir) = (Rc::clone(&self.ctx), self.api.clone(), self.ep.clone(), self.row.clone(), self.vm.clone(), self.dir.clone());
        Box::pin(async move {
            let env = agent_env(&ctx, &*api, &*ep, &row, Some(&vm)).map_err(|e| EnvFault::Failed(vm_text(&e.to_string())))?;
            set(&env, spawn_env(&ctx, &row, &[]), &dir, &SetRequest { tokens: &puts.tokens, names: &[], credentials: &puts.credentials }).await
        })
    }
}

/// The agent tokens and the credentials of one chat, for as long as its wrapper runs: in memory, zeroed when they go, never on
/// this Mac's disk. A wrapper that starts anew holds none: the chat's VM still has its `.env`, and a chat that finds its VM
/// gone asks its owner for a new one.
#[derive(Default)]
pub struct TokenKeeper {
    inner: RefCell<Kept>,
}

#[derive(Default)]
struct Kept {
    /// The chat's `.env` where its claude runs now.
    channel: Option<Rc<dyn EnvChannel>>,
    /// The lines, as last read or set.
    held: EnvLines,
    /// They were read in this VM: a line that is not among them came since.
    known: bool,
    /// The ones no VM took yet: each turn's end tries again.
    unsent: Puts,
    /// How many times this side set lines: a reading from before the last time misses some.
    writes: u64,
    /// Each turn's end reads the lines: the chat has relay tools, and its VM's image knows the command.
    reads: bool,
    /// A turn's end is being read; another one came meanwhile.
    reading: bool,
    again: bool,
    /// The failures already told: each one once in a chat.
    told: Vec<EnvFault>,
    /// Lines for the owner no live link took yet.
    lines: Vec<String>,
}

/// Counts only.
impl std::fmt::Debug for TokenKeeper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let k = self.inner.borrow();
        let (held, unsent) = (&k.held, &k.unsent);
        write!(f, "TokenKeeper(held {}+{}, unsent {}+{}, vm {})", held.tokens.len(), held.credentials.len(), unsent.tokens.len(), unsent.credentials.len(), k.channel.as_ref().map_or("none", |c| c.vm()))
    }
}

impl TokenKeeper {
    /// The chat's claude is about to run in `channel`'s VM. When that is another VM than the last one's, or something waits,
    /// the credentials and the unexpired tokens go into its `.env` now, before the claude starts; but in the same VM a line may
    /// be newer than a credential that waits, so there the reading that each start begins sends it. It never fails the start:
    /// it answers a line for the owner when some did not get there, and each turn's end tries again. `reads`: whether the
    /// turns' ends read the lines at all (a chat without relay tools, which Docker work needs too, costs its VM nothing,
    /// unless something was pasted into it).
    pub async fn arrive(&self, channel: Rc<dyn EnvChannel>, reads: bool, now: u64) -> Option<String> {
        let puts = {
            let mut k = self.inner.borrow_mut();
            // The last one's VM; `None` when this is the first.
            let same = k.channel.replace(Rc::clone(&channel)).map(|c| c.vm() == channel.vm());
            k.reads = reads;
            k.known &= same == Some(true);
            if same == Some(false) {
                // Behind the ones that waited already: those a message brought.
                let held = std::mem::take(&mut k.held);
                k.carry(held);
            }
            let mut puts = k.waiting(now);
            if same == Some(true) {
                puts.credentials.clear();
            }
            puts
        };
        if puts.is_empty() {
            return None;
        }
        let stored = give(&*channel, &puts, Some(MOVE_LIMIT)).await;
        if let Some(what) = puts.counted(&stored, Result::is_ok) {
            tracing::info!(vm = channel.vm(), "in the chat's new VM: {what}");
        }
        if self.inner.borrow_mut().sent(&puts, &stored) {
            self.read_now(&*channel).await;
        }
        let mut lines = Vec::new();
        for e in stored.faults() {
            let what = puts.counted(&stored, |end| end.as_ref().err() == Some(e)).unwrap_or_default();
            tracing::warn!(vm = channel.vm(), "not in the chat's new VM: {what}: {e}");
            self.inner.borrow_mut().tell(e);
            lines.push(format!("this chat's {what} did not get into the .env of its new VM ({e}). ai-env tries again after each turn."));
        }
        (!lines.is_empty()).then(|| lines.join(" "))
    }

    /// The chat is about to leave its VM, which still runs: what came into the `.env` there since the last turn's end goes along
    /// too. Without an answer the last reading serves.
    pub(crate) async fn leaving(&self) {
        let Some(channel) = Some(self.inner.borrow()).filter(|k| k.reads).and_then(|k| k.channel.clone()) else { return };
        self.read_now(&*channel).await;
    }

    /// Read the lines while the chat moves. Without an answer the ones held stay.
    async fn read_now(&self, channel: &dyn EnvChannel) {
        let read = async {
            loop {
                let writes = self.inner.borrow().writes;
                let lines = channel.read().await?;
                let mut k = self.inner.borrow_mut();
                if k.writes == writes {
                    let line = k.see(lines);
                    k.lines.extend(line);
                    return Ok::<(), EnvFault>(());
                }
            }
        };
        match tokio::time::timeout(MOVE_LIMIT, read).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::info!(vm = channel.vm(), "the lines of the chat's .env were not read as it moved: {e}"),
            Err(_) => tracing::info!(vm = channel.vm(), "the lines of the chat's .env were not read as it moved: no answer within {} s", MOVE_LIMIT.as_secs()),
        }
    }

    /// Store `puts`, taken out of a message, in the chat's VM: each one's line. What is not stored waits for the next turn's end.
    /// One message at a time: of two beside each other the older one's lines could stay.
    pub async fn store(&self, puts: Puts) -> Stored {
        let channel = {
            let mut k = self.inner.borrow_mut();
            // What waits for one of these lines is older: no turn's end that runs beside this may still send it.
            k.unsent.credentials.retain(|u| !puts.credentials.iter().any(|p| p.name == u.name));
            k.channel.clone()
        };
        let stored = match &channel {
            Some(c) => give(&**c, &puts, None).await,
            None => puts.unset(&EnvFault::Failed("the chat runs in no VM now".into())),
        };
        let mut k = self.inner.borrow_mut();
        // The chat moved while the VM it left took them: the new one gets them at the next turn's end.
        let moved = k.channel.as_ref().map(|c| c.vm()) != channel.as_ref().map(|c| c.vm());
        for e in stored.faults() {
            // Its reason goes into the note about the message: the retry does not say it again.
            k.tell(e);
        }
        let (mut again, Puts { tokens, credentials }) = (Puts::default(), puts);
        match &stored.tokens {
            Ok(names) if !names.is_empty() => {
                k.stored();
                // What still waits for one of these lines is older than what is on it now.
                k.unsent.tokens.retain(|u| u.place == Place::Free || !names.contains(&u.name));
                for (p, name) in tokens.iter().zip(names) {
                    k.hold(name, &p.token);
                }
                if moved {
                    again.tokens = tokens.into_iter().zip(names).map(|(p, name)| Put { name: name.clone(), place: Place::Free, ..p }).collect();
                }
            }
            Ok(_) => {}
            Err(_) => again.tokens = tokens,
        }
        match &stored.credentials {
            Ok(names) if !names.is_empty() => {
                k.stored();
                if moved {
                    again.credentials = credentials;
                } else {
                    credentials.iter().for_each(|p| k.hold_credential(p));
                }
            }
            Ok(_) => {}
            Err(_) => again.credentials = credentials,
        }
        k.queue(again);
        stored
    }

    /// A turn ended: the lines are read, then what waits goes out. One run at a time; a turn that ends meanwhile gets one more.
    /// It answers a line for the owner: a reason that something still waits, each one once, that it is in now, or that a newer
    /// one is. A read that failed is only logged when nothing waits, since the lines of the last one are still held.
    pub async fn after_turn(&self, now: u64) -> Option<String> {
        {
            let mut k = self.inner.borrow_mut();
            if !k.reads && k.unsent.is_empty() {
                return None;
            }
            if k.reading {
                k.again = true;
                return None;
            }
            k.reading = true;
        }
        let done = Reading(self);
        let mut said: Vec<String> = Vec::new();
        loop {
            let (channel, writes) = {
                let mut k = self.inner.borrow_mut();
                k.again = false;
                (k.channel.clone(), k.writes)
            };
            let Some(channel) = channel else { break };
            let read = channel.read().await;
            let (puts, unread) = {
                let mut k = self.inner.borrow_mut();
                let moved = k.channel.as_ref().is_none_or(|c| c.vm() != channel.vm());
                let unread = match read {
                    Ok(mut late) if moved => {
                        // What the VM it left got since the turn before goes to the new one now.
                        late.tokens.retain(|l| !k.held.tokens.iter().any(|h| h.token == l.token));
                        late.credentials.retain(|l| !k.held.credentials.contains(l));
                        k.again |= !(late.tokens.is_empty() && late.credentials.is_empty());
                        k.carry(late);
                        None
                    }
                    Ok(_) if k.writes != writes => {
                        // Read before or after a message's lines came in: once more.
                        k.again = true;
                        None
                    }
                    Ok(lines) => {
                        said.extend(k.see(lines));
                        None
                    }
                    Err(e) => {
                        tracing::info!(vm = channel.vm(), "the lines of the chat's .env were not read: {e}");
                        if !moved && e == EnvFault::OldImage {
                            k.reads = false;
                        }
                        Some(e)
                    }
                };
                (if moved || k.again { Puts::default() } else { k.waiting(now) }, unread)
            };
            if !puts.is_empty() {
                let stored = match unread {
                    // No credential is written over lines that were not read: one may be newer. A token needs no reading.
                    Some(e) => Stored { credentials: puts.unset(&e).credentials, ..give(&*channel, &Puts { tokens: puts.tokens.clone(), ..Puts::default() }, None).await },
                    None => give(&*channel, &puts, None).await,
                };
                let mut k = self.inner.borrow_mut();
                k.again |= k.sent(&puts, &stored);
                // Its line: one brought along leaves the VM's own there.
                let lines = |what: &str| if what.starts_with("1 ") && !what.contains(" and ") { "has its line" } else { "have their lines" };
                said.extend(puts.counted(&stored, Result::is_ok).map(|what| format!("this chat's {what} that waited {} in the .env in its VM now.", lines(&what))));
                for e in stored.faults().into_iter().filter(|e| k.tell(e)) {
                    let what = puts.counted(&stored, |end| end.as_ref().err() == Some(e)).unwrap_or_default();
                    said.push(format!("this chat's {what} still did not get into the .env in its VM: {e}."));
                }
            }
            if !self.inner.borrow().again {
                break;
            }
        }
        drop(done);
        (!said.is_empty()).then(|| said.join(" "))
    }

    /// The lines a chat brings from a VM it leaves before any turn of this process ended there (a reopened chat).
    pub(crate) fn bring(&self, lines: EnvLines) {
        self.inner.borrow_mut().carry(lines);
    }

    /// A line for the owner that waits for the chat's next live link.
    pub(crate) fn keep_line(&self, line: String) {
        self.inner.borrow_mut().lines.push(line);
    }

    /// The lines that waited.
    pub(crate) fn take_lines(&self) -> Vec<String> {
        std::mem::take(&mut self.inner.borrow_mut().lines)
    }
}

/// The run of [`TokenKeeper::after_turn`]: over also when its future is dropped.
struct Reading<'a>(&'a TokenKeeper);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        self.0.inner.borrow_mut().reading = false;
    }
}

impl Kept {
    /// `puts` wait too, each token once, behind the ones that wait: of two for a line the owner named the last one ends up on
    /// it. So one named again goes to the end. A credential the owner gave replaces the one that waits for its line; one a chat
    /// brings along does not.
    fn queue(&mut self, puts: Puts) {
        for p in puts.tokens {
            if p.place == Place::Named {
                self.unsent.tokens.retain(|u| u.token != p.token);
            } else if self.unsent.tokens.iter().any(|u| u.token == p.token) {
                continue;
            }
            self.unsent.tokens.push(p);
        }
        self.unsent.tokens.truncate(TOKENS_MAX);
        for p in puts.credentials {
            if p.place == Place::Named {
                self.unsent.credentials.retain(|u| u.name != p.name);
            } else if self.unsent.credentials.iter().any(|u| u.name == p.name) {
                continue;
            }
            self.unsent.credentials.push(p);
        }
        self.unsent.credentials.truncate(CREDENTIALS_MAX);
    }

    /// The lines of a VM the chat leaves wait for its next one, but for one that a waiting token of a message replaces.
    fn carry(&mut self, lines: EnvLines) {
        let replaced = |name: &str| self.unsent.tokens.iter().any(|u| u.place == Place::Named && u.name == name);
        let tokens = lines.tokens.into_iter().filter(|t| !replaced(&t.name)).map(|t| Put { name: t.name, token: t.token, place: Place::Free }).collect();
        let credentials = lines.credentials.into_iter().map(|c| PutCredential { name: c.name, value: c.value, place: Place::Free }).collect();
        self.queue(Puts { tokens, credentials });
    }

    /// The `.env` holds `lines` now. A credential of a message's that waits is older than another value which came onto its line
    /// since: it goes, and the answer is a line for the owner. A VM's first reading shows of no line that it came since.
    fn see(&mut self, lines: EnvLines) -> Option<String> {
        let (held, known) = (std::mem::replace(&mut self.held, lines), std::mem::replace(&mut self.known, true));
        let newer = |u: &PutCredential| known && self.held.credentials.iter().any(|c| c.name == u.name && c.value != u.value && !held.credentials.contains(c));
        let mut names = Vec::new();
        self.unsent.credentials.retain(|u| {
            let older = u.place == Place::Named && newer(u);
            if older {
                names.push(u.name.clone());
            }
            !older
        });
        (!names.is_empty()).then(|| format!("the .env in this chat's VM has another value for {}, so ai-env dropped the one of your message that waited. To replace it, paste yours again.", names.join(" and ")))
    }

    /// What waits and has not ended.
    fn waiting(&mut self, now: u64) -> Puts {
        self.unsent.tokens.retain(|p| peek(p.token.expose()).is_ok_and(|c| c.exp > now));
        self.unsent.clone()
    }

    /// What of `puts`, which waited, is in the VM now. `true`: a credential was brought along, whose line a reading alone shows,
    /// since the VM may have had its own.
    fn sent(&mut self, puts: &Puts, stored: &Stored) -> bool {
        if let Ok(names) = &stored.tokens {
            self.unsent.tokens.retain(|u| !puts.tokens.contains(u));
            for (p, name) in puts.tokens.iter().zip(names) {
                self.hold(name, &p.token);
            }
        }
        if stored.credentials.is_ok() {
            self.unsent.credentials.retain(|u| !puts.credentials.contains(u));
            for p in &puts.credentials {
                self.hold_credential(p);
            }
        }
        self.writes += 1;
        stored.credentials.is_ok() && puts.credentials.iter().any(|p| p.place == Place::Free)
    }

    /// Something of a message's is in the VM: the turns' ends read it from now on.
    fn stored(&mut self) {
        self.reads = true;
        self.writes += 1;
    }

    /// `true` when `e` was not told in this chat yet, and few others were.
    fn tell(&mut self, e: &EnvFault) -> bool {
        let new = !self.told.contains(e) && self.told.len() < TOLD_MAX;
        if new {
            self.told.push(e.clone());
        }
        new
    }

    fn hold(&mut self, name: &str, token: &Secret<String>) {
        self.held.tokens.retain(|t| t.name != name);
        if let Ok(claims) = peek(token.expose()) {
            self.held.tokens.push(EnvToken { name: name.to_string(), token: token.clone(), exp: claims.exp });
        }
    }

    fn hold_credential(&mut self, p: &PutCredential) {
        self.held.credentials.retain(|c| c.name != p.name);
        self.held.credentials.push(Credential { name: p.name.clone(), value: p.value.clone() });
    }
}

/// A line's variable, as texts name it.
pub(crate) fn variable(name: &str) -> String {
    format!("{PREFIX}{name}")
}

/// The name for a token that came without one: its scope's sources (`app-logs` is `APP_LOGS`), `ALL` for a glob alone.
fn name_from_scope(token: &str) -> String {
    let Ok(claims) = peek(token) else { return "TOKEN".into() };
    let mut sources: Vec<&str> = Vec::new();
    for s in claims.scope.db.iter().map(|e| &e.source).chain(claims.scope.logs.iter().map(|e| &e.source)).chain(claims.scope.url.iter().map(|e| &e.source)) {
        if !sources.contains(&s.as_str()) {
            sources.push(s);
        }
    }
    let name = agent_env::name_of(&sources.join("_"));
    let name = name.trim_matches('_');
    if name.is_empty() { "ALL".into() } else { name.to_string() }
}

#[cfg(test)]
#[path = "../../../tests/common/agent_tokens.rs"]
pub(crate) mod agent_tokens;

#[cfg(test)]
pub(crate) mod tests;
