//! The agent tokens in the `.env` of a chat's checkout in its VM, from the Mac: read, set, kept over a chat's move to
//! another VM, and taken out of a message the owner pasted them into ([`pasted`]).
//!
//! The Mac runs one short command in the chat's directory there, as the agent: `ai-env-relay-mcp --env-file read|set`
//! (`agent::exec::capture_fed`: a spawn of its own on the same `/agent` route as `vm exec`). It is the program that hands the
//! tokens to the relay, so both sides mean the same file, and it does all the work on it: which line, the atomic
//! replacement, mode 0600, the refusals (a file git does not ignore, a symlink). A request and an answer are JSON on the
//! command's stdin and stdout: no token is in an argument, a log line, a trace or an audit row, and no other line of the file
//! comes to the Mac.
//!
//! [`TokenKeeper`] holds what a chat's `.env` held at the last turn's end, or as the chat left its VM, in memory only, and
//! writes the unexpired ones into the chat's next VM before its claude starts there. Nothing here mints, renews or asks for a token.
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

pub mod pasted;

/// The program in the VM's image (`ai_env_relay_client::envfile`).
const PROGRAM: &str = "/usr/local/bin/ai-env-relay-mcp";
/// One command's whole time: a socket to a running VM, the program, its git.
pub const RUN_LIMIT: Duration = Duration::from_secs(15);
/// The most of it a chat's move waits for ([`TokenKeeper::leaving`], [`TokenKeeper::arrive`]).
const MOVE_LIMIT: Duration = Duration::from_secs(5);
/// The most failures a chat's owner is told: the agent may have written their texts.
const TOLD_MAX: usize = 8;
/// The most of its answer that is kept: every token a file may hold.
const ANSWER_MAX: usize = TOKENS_MAX * (TOKEN_MAX + 128);
/// The exit of an argument parser that does not know `--env-file`: an image built before it.
const USAGE_EXIT: i32 = 2;

/// Which line a token goes to (`ai_env_relay_client::envfile::Place`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// The line of that name, whatever it holds: the owner named it.
    Named,
    /// The line that holds this token already, else the name, else the name with a number: a token without a name of its own,
    /// or one a chat brings along, replaces no unexpired one.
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

/// A token line of the VM's `.env`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvToken {
    pub name: String,
    pub token: Secret<String>,
    /// When it ends (unix seconds), as it says itself: nothing on this side verifies it.
    pub exp: u64,
}

/// Why the VM's `.env` was not read or changed. Its text holds no token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvFault {
    /// The command in the VM refused: its code (`not_ignored`, `symlink`, `not_a_file`, …) and its reason.
    Refused { code: String, message: String },
    /// The VM's image is older than the command.
    OldImage,
    /// The VM was not reached, or did not answer as it should.
    Failed(String),
}

impl std::fmt::Display for EnvFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnvFault::Refused { message, .. } => f.write_str(message),
            EnvFault::OldImage => f.write_str("the VM's image is older than agent tokens"),
            EnvFault::Failed(why) => f.write_str(why),
        }
    }
}

#[derive(Serialize)]
struct SetRequest<'a> {
    tokens: &'a [Put],
    /// Lines a later request is to set.
    names: &'a [String],
}

/// The command's answer (`ai_env_relay_client::envfile::Reply`).
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reply {
    Held { lines: Vec<Line> },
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
fn vm_text(text: &str) -> String {
    let unseen = |c: &char| matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}');
    scrub(text).chars().filter(|c| !unseen(c)).map(|c| if c.is_control() { ' ' } else { c }).take(300).collect()
}

/// Run the command ([`PROGRAM`]) in `dir`, the directory the chat's claude runs in there. `vars`: the spawn's environment
/// (`agent::exec::spawn_env`).
async fn run<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, vars: BTreeMap<String, String>, dir: &str, program: &str, op: &str, stdin: &Secret<Vec<u8>>) -> Result<Reply, EnvFault> {
    let argv = vec![program.to_string(), "--env-file".to_string(), op.to_string()];
    let spec = SpawnSpec { argv, cwd: Some(dir.to_string()), env: vars, detach_grace_s: None, id: None, claude: Vec::new() };
    let out = capture_fed(env, spec, None, stdin.expose(), ANSWER_MAX, RUN_LIMIT).await.map_err(|e| EnvFault::Failed(vm_text(&e.to_string())))?;
    let stdout = Secret::new(out.stdout);
    match out.status {
        0 => serde_json::from_slice::<Reply>(stdout.expose()).map_err(|_| EnvFault::Failed("the command for the .env answered no JSON of its own".into())),
        USAGE_EXIT => Err(EnvFault::OldImage),
        n => Err(EnvFault::Failed(format!("the command for the .env ended with {n}: {}", vm_text(String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or_default())))),
    }
}

/// The token lines of the `.env` in the checkout around `dir` (a VM path; the chat's own directory, `WorkspaceRef::vm_cwd`).
/// A missing file holds none; a line whose value is not one whole token is left out.
pub async fn read<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, vars: BTreeMap<String, String>, dir: &str) -> Result<Vec<EnvToken>, EnvFault> {
    match run(env, vars, dir, PROGRAM, "read", &Secret::new(Vec::new())).await? {
        Reply::Held { lines } => Ok(checked(lines)),
        other => Err(unexpected(other)),
    }
}

/// Set `puts` in the `.env` of the checkout around `dir`, all in one replacement of the file or none; the name of each
/// one's line, in their order. `later`: lines another call is to set, for which the file must have room too. Callable from
/// any process that reaches the VM: the wrapper and `relay token mint --chat` ([`set_in_chat`]).
pub async fn set<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, vars: BTreeMap<String, String>, dir: &str, puts: &[Put], later: &[String]) -> Result<Vec<String>, EnvFault> {
    let request = serde_json::to_vec(&SetRequest { tokens: puts, names: later }).map(Secret::new).map_err(|_| EnvFault::Failed("the request does not serialise".into()))?;
    named(run(env, vars, dir, PROGRAM, "set", &request).await?, puts.len())
}

/// The answer to `set`: a good name for each of the `count` tokens.
fn named(reply: Reply, count: usize) -> Result<Vec<String>, EnvFault> {
    match reply {
        Reply::Set { names } if names.len() == count && names.iter().all(|n| valid_name(n)) => Ok(names),
        other => Err(unexpected(other)),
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

/// [`set`] for the chat `session` (the id its registry row names), from a process that is not its wrapper: its VM is resumed
/// when it is suspended, and refused when it is gone. A chat with no VM has no `.env` to set. With no `puts` the file stays
/// as it is, and the answer says whether the lines `later` would be taken.
pub async fn set_in_chat<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, session: &str, puts: &[Put], later: &[String]) -> crate::errors::Result<Vec<String>> {
    use crate::errors::CliError;
    let row = crate::bridge::registry::read(&ctx.paths, session)?.ok_or_else(|| CliError::Msg(format!("no chat {session} in {}", ctx.paths.sessions().display())))?;
    let cwd = row.cwd.ok_or_else(|| CliError::Msg(format!("the chat {session} names no project")))?;
    let vm_id = row.microvm_id.ok_or_else(|| CliError::Msg(format!("the chat {session} runs in no VM: put the line into the .env of the project itself")))?;
    let ws = crate::bridge::workspace::resolve(&ctx.cfg, std::path::Path::new(&cwd), None)?;
    let vm_row = crate::bridge::vm::registry::read_row(&ctx.paths, &vm_id)?.ok_or_else(|| BridgeError::VmNotFound(format!("{vm_id} (the chat's VM) has no row")))?;
    let vm = crate::bridge::remote::pipeline::running(api, &vm_id, ctx.poll(crate::bridge::vm::run::Poll::RESUMED)).await?;
    let env = agent_env(ctx, api, ep, &vm_row, Some(&vm))?;
    set(&env, spawn_env(ctx, &vm_row, &[]), &ws.vm_cwd, puts, later).await.map_err(|e| CliError::Msg(format!("the .env of the chat {session} was not changed: {e}")))
}

/// The end of a [`EnvChannel`]'s call.
pub type EnvFuture<T> = Pin<Box<dyn Future<Output = Result<T, EnvFault>>>>;

/// The `.env` of one chat in one VM, as the wrapper reaches it.
pub trait EnvChannel {
    /// The VM.
    fn vm(&self) -> &str;
    /// [`read`].
    fn read(&self) -> EnvFuture<Vec<EnvToken>>;
    /// [`set`].
    fn set(&self, puts: Vec<Put>) -> EnvFuture<Vec<String>>;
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

    fn read(&self) -> EnvFuture<Vec<EnvToken>> {
        let (ctx, api, ep, row, vm, dir) = (Rc::clone(&self.ctx), self.api.clone(), self.ep.clone(), self.row.clone(), self.vm.clone(), self.dir.clone());
        Box::pin(async move {
            let env = agent_env(&ctx, &*api, &*ep, &row, Some(&vm)).map_err(|e| EnvFault::Failed(vm_text(&e.to_string())))?;
            read(&env, spawn_env(&ctx, &row, &[]), &dir).await
        })
    }

    fn set(&self, puts: Vec<Put>) -> EnvFuture<Vec<String>> {
        let (ctx, api, ep, row, vm, dir) = (Rc::clone(&self.ctx), self.api.clone(), self.ep.clone(), self.row.clone(), self.vm.clone(), self.dir.clone());
        Box::pin(async move {
            let env = agent_env(&ctx, &*api, &*ep, &row, Some(&vm)).map_err(|e| EnvFault::Failed(vm_text(&e.to_string())))?;
            set(&env, spawn_env(&ctx, &row, &[]), &dir, &puts, &[]).await
        })
    }
}

/// The agent tokens of one chat, for as long as its wrapper runs: in memory, zeroed when they go, never on this Mac's disk.
/// A wrapper that starts anew holds none: the chat's VM still has its `.env`, and a chat that finds its VM gone asks its
/// owner for a new token.
#[derive(Default)]
pub struct TokenKeeper {
    inner: RefCell<Kept>,
}

#[derive(Default)]
struct Kept {
    /// The chat's `.env` where its claude runs now.
    channel: Option<Rc<dyn EnvChannel>>,
    /// The token lines, as last read or set.
    held: Vec<EnvToken>,
    /// The ones no VM took yet: each turn's end tries again.
    unsent: Vec<Put>,
    /// How many times this side set token lines: a reading from before the last time misses some.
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
        write!(f, "TokenKeeper(held {}, unsent {}, vm {})", k.held.len(), k.unsent.len(), k.channel.as_ref().map_or("none", |c| c.vm()))
    }
}

impl TokenKeeper {
    /// The chat's claude is about to run in `channel`'s VM. When that is another VM than the last one's, or something waits,
    /// the unexpired tokens go into its `.env` now, before the claude starts. It never fails the start: it answers a line for the
    /// owner when they did not get there, and each turn's end tries again. `reads`: whether the turns' ends read the lines at
    /// all (a chat without relay tools costs its VM nothing, unless a token was pasted into it).
    pub async fn arrive(&self, channel: Rc<dyn EnvChannel>, reads: bool, now: u64) -> Option<String> {
        let puts = {
            let mut k = self.inner.borrow_mut();
            let moved = k.channel.as_ref().is_some_and(|c| c.vm() != channel.vm());
            k.channel = Some(Rc::clone(&channel));
            k.reads = reads;
            if moved {
                // Behind the ones that waited already: those a message brought.
                let held = std::mem::take(&mut k.held);
                k.carry(held);
            }
            k.waiting(now)
        };
        if puts.is_empty() {
            return None;
        }
        let set = tokio::time::timeout(MOVE_LIMIT, channel.set(puts.clone())).await.unwrap_or_else(|_| Err(EnvFault::Failed(format!("no answer within {} s", MOVE_LIMIT.as_secs()))));
        match set {
            Ok(names) => {
                tracing::info!(vm = channel.vm(), tokens = puts.len(), "the chat's agent tokens are in its new VM");
                self.inner.borrow_mut().sent(&puts, &names);
                None
            }
            Err(e) => {
                tracing::warn!(vm = channel.vm(), tokens = puts.len(), "the chat's agent tokens did not reach its new VM: {e}");
                self.inner.borrow_mut().tell(&e);
                Some(format!("this chat's {} did not get into the .env of its new VM ({e}). ai-env tries again after each turn.", count(puts.len())))
            }
        }
    }

    /// The chat is about to leave its VM, which still runs: what came into the `.env` there since the last turn's end goes along
    /// too. Without an answer the last reading serves.
    pub(crate) async fn leaving(&self) {
        let Some(channel) = Some(self.inner.borrow()).filter(|k| k.reads).and_then(|k| k.channel.clone()) else { return };
        let read = async {
            loop {
                let writes = self.inner.borrow().writes;
                let lines = channel.read().await?;
                let mut k = self.inner.borrow_mut();
                if k.writes == writes {
                    k.held = lines;
                    return Ok::<(), EnvFault>(());
                }
            }
        };
        match tokio::time::timeout(MOVE_LIMIT, read).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::info!(vm = channel.vm(), "the chat's agent tokens were not read as it left: {e}"),
            Err(_) => tracing::info!(vm = channel.vm(), "the chat's agent tokens were not read as it left: no answer within {} s", MOVE_LIMIT.as_secs()),
        }
    }

    /// Store `puts`, taken out of a message, in the chat's VM. Each one's line; on a failure they wait for the next turn's end.
    pub async fn store(&self, puts: Vec<Put>) -> Result<Vec<String>, EnvFault> {
        let channel = self.inner.borrow().channel.clone();
        let stored = match &channel {
            Some(c) => c.set(puts.clone()).await,
            None => Err(EnvFault::Failed("the chat runs in no VM now".into())),
        };
        let mut k = self.inner.borrow_mut();
        match &stored {
            Ok(names) => {
                k.reads = true;
                k.writes += 1;
                // What still waits for one of these lines is older than what is on it now.
                k.unsent.retain(|u| u.place == Place::Free || !names.contains(&u.name));
                for (p, name) in puts.iter().zip(names) {
                    k.hold(name, &p.token);
                }
                if k.channel.as_ref().map(|c| c.vm()) != channel.as_ref().map(|c| c.vm()) {
                    // The chat moved while the VM it left took them: the new one gets them at the next turn's end.
                    k.queue(puts.into_iter().zip(names).map(|(p, name)| Put { name: name.clone(), place: Place::Free, ..p }).collect());
                }
            }
            Err(e) => {
                // Its reason goes into the note about the message: the retry does not say it again.
                k.tell(e);
                k.queue(puts);
            }
        }
        stored
    }

    /// A turn ended: what waits goes out, then the token lines are read. One run at a time; a turn that ends meanwhile gets
    /// one more. It answers a line for the owner: a reason that something still waits, each one once, or that it is in now.
    /// A read that failed is only logged, since the tokens of the last one are still held.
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
        let mut said = None;
        loop {
            let (channel, puts) = {
                let mut k = self.inner.borrow_mut();
                k.again = false;
                (k.channel.clone(), k.waiting(now))
            };
            let Some(channel) = channel else { break };
            if !puts.is_empty() {
                match channel.set(puts.clone()).await {
                    Ok(names) => {
                        self.inner.borrow_mut().sent(&puts, &names);
                        said = Some(format!("this chat's {} that waited is in the .env in its VM now.", count(puts.len())));
                    }
                    Err(e) if self.inner.borrow_mut().tell(&e) => said = Some(format!("this chat's {} still did not get into the .env in its VM: {e}.", count(puts.len()))),
                    Err(_) => {}
                }
            }
            let writes = self.inner.borrow().writes;
            match channel.read().await {
                Ok(lines) => {
                    let mut k = self.inner.borrow_mut();
                    if k.channel.as_ref().is_none_or(|c| c.vm() != channel.vm()) {
                        // The chat moved meanwhile: what the VM it left got since the turn before goes to the new one now.
                        let late: Vec<EnvToken> = lines.into_iter().filter(|l| !k.held.iter().any(|h| h.token == l.token)).collect();
                        k.again |= !late.is_empty();
                        k.carry(late);
                    } else if k.writes != writes {
                        // Read before or after a message's tokens came in: once more.
                        k.again = true;
                    } else {
                        k.held = lines;
                    }
                }
                Err(e) => {
                    tracing::info!(vm = channel.vm(), "the chat's agent tokens were not read: {e}");
                    if e == EnvFault::OldImage {
                        self.inner.borrow_mut().reads = false;
                    }
                }
            }
            if !self.inner.borrow().again {
                break;
            }
        }
        drop(done);
        said
    }

    /// The token lines a chat brings from a VM it leaves before any turn of this process ended there (a reopened chat).
    pub(crate) fn bring(&self, lines: Vec<EnvToken>) {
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
    /// it. So one named again goes to the end.
    fn queue(&mut self, puts: Vec<Put>) {
        for p in puts {
            if p.place == Place::Named {
                self.unsent.retain(|u| u.token != p.token);
            } else if self.unsent.iter().any(|u| u.token == p.token) {
                continue;
            }
            self.unsent.push(p);
        }
        self.unsent.truncate(TOKENS_MAX);
    }

    /// Token lines of a VM the chat leaves wait for its next one, but for one that a waiting token of a message replaces.
    fn carry(&mut self, lines: Vec<EnvToken>) {
        let replaced = |name: &str| self.unsent.iter().any(|u| u.place == Place::Named && u.name == name);
        let puts = lines.into_iter().filter(|t| !replaced(&t.name)).map(|t| Put { name: t.name, token: t.token, place: Place::Free }).collect();
        self.queue(puts);
    }

    /// What waits and has not ended.
    fn waiting(&mut self, now: u64) -> Vec<Put> {
        self.unsent.retain(|p| peek(p.token.expose()).is_ok_and(|c| c.exp > now));
        self.unsent.clone()
    }

    /// `puts` are in the VM, on the lines `names`.
    fn sent(&mut self, puts: &[Put], names: &[String]) {
        self.writes += 1;
        self.unsent.retain(|u| !puts.contains(u));
        for (p, name) in puts.iter().zip(names) {
            self.hold(name, &p.token);
        }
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
        self.held.retain(|t| t.name != name);
        if let Ok(claims) = peek(token.expose()) {
            self.held.push(EnvToken { name: name.to_string(), token: token.clone(), exp: claims.exp });
        }
    }
}

/// `1 agent token`, `3 agent tokens`.
fn count(n: usize) -> String {
    format!("{n} agent token{}", if n == 1 { "" } else { "s" })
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
