//! `ai-env relay agent` (S13, WM-R38 to WM-R40, WM-R58; LD-WM2, LD-WM12, LD-WM13): this Mac's signing agent,
//! like ssh-agent. It unseals this Mac's relay keys once (one Touch ID), then answers on a 0600 Unix socket,
//! `state/relay-agent.sock`, in `ai_env_worker::agent`'s line protocol (one request per connection):
//!
//! - `status`: its pid, its end, its worker id, both public keys and its counts;
//! - `sign_worker_auth`: the handshake of a worker on this Mac (its `AgentSigner`), for this agent's worker id
//!   and worker key only; the agent builds the transcript itself (§P's `wire::transcript`), never signing bytes
//!   it is handed;
//! - `mint_session`: a VM session token for a remote spawn (`relay::mint`), only for a VM this Mac's registry
//!   holds as a live vpc VM whose egress gate passed, only for a grant `bridge.toml` names (read at each
//!   request) and never a `[relay].restricted` one, at most 8 h and never past the VM's wall, for the relay
//!   `[relay].relay_id` names (R-137); signed with the session key, or with the sole key for the chat a VM was
//!   placed for alone while `[relay].restricted` names a grant (R-155).
//!
//! It answers in the request's version. Version 1 has no form for an ML-DSA-65 worker key: an agent that holds one
//! refuses its `status` and `sign_worker_auth`, and mints as any other.
//!
//! It answers only its own uid (the peer's credentials), at most 16 connections at once, one request within
//! 5 s each. Its life is measured on the wall clock (Darwin's `Instant` stops while the Mac sleeps): 1 to 24 h,
//! checked every 30 s and at each request; at its end, or at SIGINT, SIGTERM or SIGHUP, it stops accepting,
//! removes the socket only if it is still the one it bound (device and inode), drops its keys and exits 0.
//! One stderr line per signature, mint and refusal; never a nonce, a signature or a token. Its unseal runs under its stop
//! listeners, kept for its serving: a stop during the Touch ID dialog closes it and ends the start (130 or 143).
//!
//! go-live W1 (`make start`, `make stop`): `--detach` starts the agent detached (`bridge::detach`: a session of its own,
//! its stdout and stderr in `logs/relay-agent.log`) and waits until it answers, keeping an agent that answers with 4 h
//! or more left and renewing one with less; `--stop` stops the agent that answers, by the pid its own `status` names
//! (never a pid file). No launchd, no login item: nothing starts by itself.
//!
//! This file is the only place a Unix listener is bound (`make lint`).
use super::cli::{audit, note, runtime, say};
use super::keys::{checked_cfg, read_notes, relay_cfg, unseal_until, MacKeys};
use super::ops::agent_status;
use crate::bridge::audit::event::RELAY_AGENT;
use crate::bridge::config::{BridgeConfig, Paths, RelayCfg};
use crate::bridge::detach;
use crate::bridge::registry::ensure_private_dir;
use crate::bridge::remote::prewarm::{newest_verdict, PROMPTED, TOUCHID_PROBE};
use crate::bridge::signals::{self, Stop};
use crate::bridge::vm::lock::{try_lock_exclusive, FlockGuard};
use crate::bridge::vm::registry::{read_row, RowStatus, VmRow, GATE_PASSED};
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use crate::wire::time::{rfc3339_utc, unix_now};
use ai_env_worker::agent::{decode_request, encode_response, AgentStatus, MintRequest, Request, Response, SignRequest, IO_TIMEOUT, REQUEST_MAX};
use ai_env_worker::globs::{valid_relay_id, valid_uuid};
use ai_env_worker::keys::{Alg, SigningKey};
use ai_env_worker::session::{self, SessionClaims, SESSION_MAX_S};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::signal::unix::SignalKind;

/// The most connections served at once (WM-R39); the next is answered `busy`.
pub(crate) const MAX_CONNECTIONS: usize = 16;
/// How often the wall clock is checked against the agent's end besides each request (WM-R40).
const EXPIRY_CHECK: Duration = Duration::from_secs(30);
/// The longest socket path a `sockaddr_un` holds on macOS, its terminating NUL aside.
const SOCKET_PATH_MAX: usize = 103;
/// The least a minted token lives (WM-R39): a shorter `exp` asked is `bad_request`.
const MINT_MIN_S: u64 = 60;
/// The protocol's version 1: also what an answer is written in while its request's is not known, since every client
/// reads it.
const V1: u32 = 1;

/// The wall clock the agent's life and its tokens are measured on (the tests' seam).
pub(crate) trait Clock {
    fn now_unix(&self) -> u64;
}

/// `SystemTime::now`.
pub(crate) struct WallClock;

impl Clock for WallClock {
    fn now_unix(&self) -> u64 {
        unix_now()
    }
}

/// What the agent serves with.
pub(crate) struct AgentState {
    pub(crate) keys: MacKeys,
    /// The agent's end, unix seconds on [`AgentState::clock`].
    pub(crate) until: u64,
    /// The bridge root: VM rows and `bridge.toml` are read at each mint.
    pub(crate) paths: Paths,
    /// The socket bound, and its device and inode then: removed at the end only while they still are.
    pub(crate) socket: PathBuf,
    pub(crate) bound: (u64, u64),
    pub(crate) clock: Arc<dyn Clock + Send + Sync>,
    /// The one uid answered (WM-R39, WM-R58): the agent's effective uid ([`cmd_agent`]; the tests' seam).
    pub(crate) euid: u32,
}

/// How the agent ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// A stop signal (or the caller's stop).
    Stopped,
    /// The wall clock passed its end.
    Expired,
}

impl End {
    pub(crate) fn word(self) -> &'static str {
        match self {
            End::Stopped => "stopped",
            End::Expired => "expired",
        }
    }
}

/// [`serve`]'s result: how it ended and its counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub(crate) end: End,
    pub(crate) signed: u64,
    pub(crate) minted: u64,
}

/// Whether a peer of uid `uid` is answered by an agent running as `euid` (WM-R39, WM-R58): only its own.
pub(crate) fn peer_ok(uid: u32, euid: u32) -> bool {
    uid == euid
}

/// The effective uid of this process.
pub(super) fn euid() -> u32 {
    // SAFETY: geteuid(2) has no failure mode and touches no memory.
    unsafe { libc::geteuid() }
}

/// WM-R38's checks before any Touch ID, in order: `state/` made a private 0700 directory; the socket path under
/// 104 bytes; `state/relay-agent.lock` taken without waiting (another agent: exit 1 naming its pid and end, as
/// its `status` answers, `unknown` when none does); a leftover socket at the path removed, anything else there
/// exit 1. The lock, held for the agent's life.
pub(crate) fn prepare_socket(paths: &Paths) -> Result<FlockGuard> {
    ensure_private_dir(&paths.root.join("state"))?;
    let socket = paths.relay_agent_socket();
    let n = socket.as_os_str().len();
    if n > SOCKET_PATH_MAX {
        return Err(CliError::Msg(format!("{} is {n} bytes, over the {SOCKET_PATH_MAX} a Unix socket path may hold: set AI_ENV_BRIDGE_DIR to a shorter directory", socket.display())));
    }
    let Some(lock) = try_lock_exclusive(&paths.relay_agent_lock())? else {
        let (pid, until) = match runtime().ok().and_then(|rt| rt.block_on(ai_env_worker::agent::request(&socket, &Request::Status, Duration::from_secs(1))).ok()) {
            Some(Response::Status(s)) => (s.pid.to_string(), rfc3339_utc(s.until)),
            _ => ("unknown".to_string(), "unknown".to_string()),
        };
        return Err(CliError::Msg(format!("another relay agent runs (pid {pid}, until {until})")));
    };
    match std::fs::symlink_metadata(&socket) {
        Ok(m) if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => {
            std::fs::remove_file(&socket).map_err(|e| CliError::Msg(format!("cannot remove the leftover socket {}: {e}", socket.display())))?;
        }
        Ok(_) => return Err(CliError::Msg(format!("{} exists and is not a socket: move it away", socket.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CliError::Msg(format!("cannot inspect {}: {e}", socket.display()))),
    }
    Ok(lock)
}

/// Bind `socket` with the umask `0o077`, then chmod it 0600 (WM-R38): the listener, and the socket's device and
/// inode as bound. The umask is the whole process's, so [`cmd_agent`] binds before its runtime's threads start.
pub(crate) fn bind(socket: &Path) -> Result<(std::os::unix::net::UnixListener, (u64, u64))> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    // The lib's own unit tests bind beside other tests that create files, where a process-wide umask would narrow
    // their modes; the 0700 state directory keeps every other user out of the socket's window before the chmod.
    // SAFETY: umask(2) swaps this process's file-creation mask and cannot fail; the old one is put back at once.
    let old = (!cfg!(test)).then(|| unsafe { libc::umask(0o077) });
    let bound = std::os::unix::net::UnixListener::bind(socket);
    if let Some(old) = old {
        // SAFETY: as above.
        unsafe { libc::umask(old) };
    }
    let listener = bound.map_err(|e| CliError::Msg(format!("cannot listen on {}: {e}", socket.display())))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).map_err(|e| CliError::Msg(format!("cannot chmod {}: {e}", socket.display())))?;
    let meta = std::fs::symlink_metadata(socket).map_err(|e| CliError::Msg(format!("cannot inspect {}: {e}", socket.display())))?;
    listener.set_nonblocking(true).map_err(|e| CliError::Msg(format!("{}: {e}", socket.display())))?;
    Ok((listener, (meta.dev(), meta.ino())))
}

/// What `ai-env relay agent` was asked (`cli::RelayCmd::Agent`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgentArgs {
    pub hours: Option<u32>,
    /// `--detach`: the agent started detached ([`cmd_detach`]).
    pub detach: bool,
    /// `--stop`: the agent that answers stopped ([`cmd_stop`]).
    pub stop: bool,
    /// `--detached-child` (hidden): this process is the agent `--detach` started.
    pub detached_child: bool,
}

/// `ai-env relay agent [--hours N] [--detach] | --stop` (WM-R38 to WM-R40; go-live W1: `make start` and `make stop`).
pub fn cmd_agent(store: &Keystore, args: AgentArgs) -> Result<()> {
    if args.stop {
        return cmd_stop();
    }
    if let Some(h) = args.hours.filter(|h| !(1..=RelayCfg::AGENT_HOURS_MAX).contains(h)) {
        return Err(CliError::Usage(format!("relay agent: --hours {h} is outside 1..={}", RelayCfg::AGENT_HOURS_MAX)));
    }
    if args.detach {
        return cmd_detach(store, args.hours);
    }
    let served = serve_here(store, args.hours, args.detached_child);
    if !args.detached_child {
        return served;
    }
    // The detached agent's last line names its exit, in its log: `--detach` prints the log when no answer came.
    served.map_err(|e| {
        let code = e.exit_code();
        if !matches!(e, CliError::Exit(_)) {
            signals::say(&format!("ai-env: {e} (exit {code})"));
        }
        CliError::Exit(code)
    })
}

/// The agent itself, in this process (WM-R38 to WM-R40): in the foreground, or as the agent `--detach` started
/// (`detached`: its start line says how to stop it, and its `relay_agent` rows carry `detached=1`). Its unseal runs
/// under its stop listeners ([`unseal_under_stops`]).
fn serve_here(store: &Keystore, hours: Option<u32>, detached: bool) -> Result<()> {
    let paths = Paths::resolve()?;
    let relay = relay_cfg(&paths)?;
    let hours = hours.unwrap_or(relay.agent_hours);
    // Before any listener could replace them: a stop signal ignored at start stays ignored.
    signals::note_dispositions();
    let lock = prepare_socket(&paths)?;
    let notes = read_notes(&paths)?;
    if notes.worker_id != relay.worker_id {
        return Err(sealed_for(&notes.worker_id, &relay.worker_id));
    }
    let keys = unseal_under_stops(store, &paths)?;
    // Bound before the runtime's threads exist: the umask `bind` sets is the whole process's (WM-R38).
    let socket = paths.relay_agent_socket();
    let (std_listener, bound) = bind(&socket)?;
    let (rt, mut stops, listener) = match start_runtime(std_listener) {
        Ok(started) => started,
        Err(e) => {
            remove_if_ours(&socket, bound);
            return Err(e);
        }
    };
    let until = unix_now() + u64::from(hours) * 3600;
    let rows = |mut pairs: Vec<(&'static str, String)>| {
        if detached {
            pairs.push(("detached", "1".to_string()));
        }
        pairs
    };
    audit(&paths, RELAY_AGENT, &rows(vec![("outcome", "started".to_string()), ("hours", hours.to_string())]));
    // R-155: the sole key, when the container holds one, and the signer it signs as.
    let sole = keys.sole.as_ref().map_or_else(String::new, |k| format!(", sole key fp {} ({})", k.public_key().fingerprint(), RelayCfg::sole_id_of(&keys.worker_id)));
    let stop = if detached { format!("detached (pid {}): ai-env relay agent --stop, or make stop, stops it", std::process::id()) } else { "Ctrl-C stops it".to_string() };
    signals::say(&format!(
        "relay agent: worker {} (fp {}), session key fp {}{sole}; socket {}; until {} ({hours} h); {stop}",
        keys.worker_id,
        keys.worker.public_key().fingerprint(),
        keys.session.public_key().fingerprint(),
        socket.display(),
        rfc3339_utc(until)
    ));
    if let Some(line) = sole_key_warning(&relay, keys.sole.is_some()) {
        signals::say(&line);
    }
    let state = AgentState { keys, until, paths: paths.clone(), socket, bound, clock: Arc::new(WallClock), euid: euid() };
    let out = rt.block_on(serve(state, listener, async move {
        stops.next().await;
    }));
    // The runtime first (WM-R40): a connection task still running shares the keys, which go with it, so they
    // are dropped before the row and the line say so.
    drop(rt);
    let pairs = rows(vec![("outcome", out.end.word().to_string()), ("hours", hours.to_string()), ("signed", out.signed.to_string()), ("minted", out.minted.to_string())]);
    audit(&paths, RELAY_AGENT, &pairs);
    signals::say(&format!("relay agent: {} ({} signed, {} minted); its keys are dropped", out.end.word(), out.signed, out.minted));
    drop(lock);
    Ok(())
}

/// The refusal of a container sealed for another worker id than `[relay].worker_id` (WM-R38), before any Touch ID.
fn sealed_for(sealed: &str, configured: &str) -> CliError {
    CliError::Msg(format!("credentials/relay-worker.env was sealed for worker {sealed}, but [relay].worker_id is {configured}"))
}

/// The unseal (one Touch ID) under this command's stop listeners, taken before the dialog and kept for [`serve`]
/// (`signals`' rule: a credentialed command listens from its start to its end). A stop before or during the dialog
/// closes it and ends the start, with a line that names its exit (130 after SIGINT, 143 after SIGTERM or SIGHUP), which
/// the detached agent's log keeps; one after the answer waits in the kept listeners, and the agent stops as soon as it
/// serves. On a runtime of its own, gone before the bind, whose umask is the whole process's.
fn unseal_under_stops(store: &Keystore, paths: &Paths) -> Result<MacKeys> {
    let rt = runtime()?;
    let unsealed = rt.block_on(async {
        let mut stops = signals::Stops::take()?;
        let unsealed = match stops.pending().await {
            Some(stop) => Ok(Err(stop)),
            None => unseal_until(store, paths, stops.next()).await,
        };
        stops.keep();
        unsealed
    });
    drop(rt);
    match unsealed? {
        Ok(keys) => Ok(keys),
        Err(stop) => {
            signals::say(&format!("relay agent: {} ({}) while waiting for Touch ID: the dialog was closed and this Mac's relay keys stayed sealed (exit {})", stop.word(), stop.name(), stop.status()));
            Err(CliError::Exit(stop.status()))
        }
    }
}

/// The least an agent keeps when `--detach` finds it answering: with less left it is stopped and a new one started
/// (go-live W1), and `relay status` warns.
pub(crate) const RENEW_BELOW_S: u64 = 4 * 3600;
/// How long `--stop`, and `--detach`'s renewal, wait for an agent's pid to end and its socket to go after SIGTERM.
const STOP_WAIT: Duration = Duration::from_secs(10);
/// How often `--stop` looks meanwhile.
const STOP_POLL: Duration = Duration::from_millis(50);
/// How often `--detach` asks its agent for its `status`.
const DETACH_POLL: Duration = Duration::from_millis(200);
/// What `--detach` waits for its agent's answer past the unseal's budget (`[creds].unseal_timeout_s`).
const DETACH_SLACK: Duration = Duration::from_secs(15);
/// `logs/relay-agent.log` is moved to `relay-agent.log.1` once it holds more than this (1 MiB).
pub(crate) const LOG_ROTATE_BYTES: u64 = 1 << 20;
/// The most of its agent's log `--detach` prints when no answer came: the end of what it wrote.
const LOG_TAIL_MAX: u64 = 64 * 1024;

/// `relay agent --detach [--hours N]` (go-live W1, `make start`): the agent started detached (`bridge::detach`: a
/// session of its own, its stdout and stderr in `logs/relay-agent.log`), then waited for until it answers. Before any
/// Touch ID, in order: the hours (`cmd_agent`), `[relay]`, the sealed keys' notes and their worker id, as the agent
/// checks them; an agent that answers with [`RENEW_BELOW_S`] or more left is kept (exit 0, naming its pid, worker and
/// end); the newest `touchid-gui` verdict must be `prompted` (the dialog reaches a process with no terminal), else
/// exit 5 naming the probe and the foreground agent, before anything is stopped or started; an agent with less left
/// is stopped as `--stop` stops it; the lock held with no answer is exit 1; the log is opened ([`open_log`]). Then the
/// agent: this binary, canonical, as `relay agent --hours N --detached-child` with this keystore and bridge root as
/// absolute paths (it runs at `/`), the stop signals at their defaults and [`detach::env`]'s environment; asked for its
/// `status` every 200 ms for at most the unseal's budget and 15 s. Its answer, naming its pid, is one line: pid,
/// worker, end, the log and how to stop it. Its end first (`kill(pid, 0)` fails) prints the log's lines since its start
/// (ids and fingerprints only), exit 1; so does no answer in time, after its SIGTERM. Ctrl-C or SIGTERM meanwhile sends
/// it SIGTERM, which closes its dialog, waits for its end, prints the same, and exits 130 or 143; SIGHUP is ignored, so
/// a terminal closed during the dialog lets the start go on.
fn cmd_detach(store: &Keystore, hours: Option<u32>) -> Result<()> {
    let paths = Paths::resolve()?;
    let cfg = checked_cfg(&paths)?;
    let hours = hours.unwrap_or(cfg.relay.agent_hours);
    let notes = read_notes(&paths)?;
    if notes.worker_id != cfg.relay.worker_id {
        return Err(sealed_for(&notes.worker_id, &cfg.relay.worker_id));
    }
    let running = agent_status(&paths);
    if let Some(s) = &running {
        let left = s.until.saturating_sub(unix_now());
        if left >= RENEW_BELOW_S {
            say(&format!("relay agent: already running (pid {}, worker {}, until {}, {} left): nothing started; ai-env relay agent --stop stops it", s.pid, s.worker_id, rfc3339_utc(s.until), time_left(left)));
            return Ok(());
        }
    }
    touchid_gui_prompted(&paths)?;
    match &running {
        Some(s) => {
            say(&format!("relay agent: pid {} has {} left, under {} h: it is stopped, then a new one started", s.pid, time_left(s.until.saturating_sub(unix_now())), RENEW_BELOW_S / 3600));
            stop_answering(&paths, s)?;
        }
        None if lock_held(&paths) => {
            return Err(CliError::Msg(format!(
                "a relay agent is starting or does not answer ({} is held, and nothing answers on {}): wait for its start to end, then ai-env relay status --local",
                paths.relay_agent_lock().display(),
                paths.relay_agent_socket().display()
            )))
        }
        None => {}
    }
    let log_path = paths.relay_agent_log();
    let log = open_log(&log_path)?;
    {
        use std::io::Write as _;
        let _ = writeln!(&log, "{}: ai-env relay agent --detach --hours {hours}: starting (this start's pid {})", rfc3339_utc(unix_now()), std::process::id());
    }
    let offset = log.metadata().map(|m| m.len()).map_err(|e| CliError::Msg(format!("cannot inspect {}: {e}", log_path.display())))?;
    let program = std::env::current_exe().and_then(std::fs::canonicalize).map_err(|e| CliError::Msg(format!("relay agent --detach: cannot find this ai-env's own path: {e}")))?;
    let keystore = std::path::absolute(store.root())?;
    let hours_arg = hours.to_string();
    let args: [&OsStr; 7] = ["--key-dir".as_ref(), keystore.as_os_str(), "relay".as_ref(), "agent".as_ref(), "--hours".as_ref(), hours_arg.as_ref(), "--detached-child".as_ref()];
    let mut env = detach::env();
    detach::set_var(&mut env, "AI_ENV_BRIDGE_DIR", std::path::absolute(&paths.root)?.as_os_str())?;
    if let Some(config) = std::env::var_os("AI_ENV_BRIDGE_CONFIG").filter(|c| !c.is_empty()) {
        detach::set_var(&mut env, "AI_ENV_BRIDGE_CONFIG", std::path::absolute(config)?.as_os_str())?;
    }
    // The listeners before the spawn, so a stop that comes during it is answered too; SIGHUP ignored from here on.
    signals::note_dispositions();
    ignore_hangup();
    let rt = runtime()?;
    let (mut int, mut term) = rt.block_on(async { Ok::<_, CliError>((signals::handle(libc::SIGINT, SignalKind::interrupt())?, signals::handle(libc::SIGTERM, SignalKind::terminate())?)) })?;
    let pid = detach::spawn(&program, &args, &env, detach::Out::Log(&log), true).map_err(|e| CliError::Msg(format!("relay agent --detach: cannot start the agent: {e}")))?;
    let budget = cfg.creds.unseal_budget() + DETACH_SLACK;
    let deadline = Instant::now() + budget;
    let socket = paths.relay_agent_socket();
    let waited = rt.block_on(async {
        loop {
            if let Some(s) = answer_of(&socket).await.filter(|s| s.pid == pid) {
                break Waited::Ready(Box::new(s));
            }
            if !alive(pid) {
                break Waited::Gone;
            }
            if Instant::now() >= deadline {
                break Waited::Late;
            }
            tokio::select! {
                biased;
                Some(()) = signals::delivered(&mut int) => break Waited::Stopped(Stop::Int),
                Some(()) = signals::delivered(&mut term) => break Waited::Stopped(Stop::Term),
                () = tokio::time::sleep(DETACH_POLL) => {}
            }
        }
    });
    drop(rt);
    let log_named = log_path.display();
    match waited {
        Waited::Ready(s) => {
            say(&format!("relay agent: running detached (pid {}, worker {}, until {}); its log: {log_named}; ai-env relay agent --stop (make stop) stops it", s.pid, s.worker_id, rfc3339_utc(s.until)));
            Ok(())
        }
        Waited::Gone => {
            print_since(&log, offset);
            Err(CliError::Msg(format!("relay agent --detach: the agent (pid {pid}) ended before it answered: its lines above, from {log_named}")))
        }
        Waited::Late => {
            terminate(pid);
            print_since(&log, offset);
            Err(CliError::Msg(format!("relay agent --detach: the agent (pid {pid}) did not answer within {} s, and was sent SIGTERM: its lines above, from {log_named}", budget.as_secs())))
        }
        Waited::Stopped(stop) => {
            terminate(pid);
            print_since(&log, offset);
            signals::say(&format!("relay agent --detach: {} ({}) while the agent (pid {pid}) started: it was sent SIGTERM, which closes its Touch ID dialog; its lines above, from {log_named}", stop.word(), stop.name()));
            Err(CliError::Exit(stop.status()))
        }
    }
}

/// How `--detach`'s wait for its agent ended.
enum Waited {
    /// Its `status` answer, naming its pid.
    Ready(Box<AgentStatus>),
    /// Its pid ended first.
    Gone,
    /// No answer within the unseal's budget and [`DETACH_SLACK`].
    Late,
    /// Ctrl-C or SIGTERM to `--detach` itself.
    Stopped(Stop),
}

/// The newest `touchid-gui` verdict of `lab/probes.jsonl` (`remote::prewarm`'s reading): `prompted`, or exit 5 naming
/// the probe and the foreground agent, before anything is stopped or started. A detached agent has no terminal, and
/// only that verdict says its Touch ID dialog reaches the screen (S7's probe).
fn touchid_gui_prompted(paths: &Paths) -> Result<()> {
    match newest_verdict(paths, TOUCHID_PROBE) {
        Some(v) if v == PROMPTED => Ok(()),
        newest => Err(CliError::AuthUnavailable(format!(
            "relay agent --detach: no {TOUCHID_PROBE} verdict says the Touch ID dialog reaches a process with no terminal on this Mac (the newest is {}, not {PROMPTED}): run ai-env lab run {TOUCHID_PROBE} in the Mac's own session, never over ssh, or run the agent in a terminal of its own: ai-env relay agent",
            newest.as_deref().unwrap_or("none")
        ))),
    }
}

/// Whether another process holds `state/relay-agent.lock`: an agent starting (before its Touch ID nothing answers), or
/// one that does not answer. An absent lock file, or one that cannot be opened, is no holder.
fn lock_held(paths: &Paths) -> bool {
    let lock = paths.relay_agent_lock();
    std::fs::symlink_metadata(&lock).is_ok() && matches!(try_lock_exclusive(&lock), Ok(None))
}

/// `logs/relay-agent.log`, for `--detach`'s agent: its directory a private 0700 one; the file moved to
/// `relay-agent.log.1` once past [`LOG_ROTATE_BYTES`] (the `.1` it replaces dropped); then opened to read and to
/// append (`O_APPEND`), created 0600, never through a symlink (`O_NOFOLLOW`), and refused unless it is a regular file
/// of this uid (a wider mode is narrowed to 0600 on the descriptor).
fn open_log(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    if let Some(dir) = path.parent() {
        ensure_private_dir(dir)?;
    }
    let refuse = |why: &str| CliError::Msg(format!("{} {why}: move it away, then start the agent again", path.display()));
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() && m.len() > LOG_ROTATE_BYTES) {
        let older = path.with_extension("log.1");
        std::fs::rename(path, &older).map_err(|e| CliError::Msg(format!("cannot move {} to {}: {e}", path.display(), older.display())))?;
    }
    let file = match std::fs::OpenOptions::new().read(true).append(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(path) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(refuse("is a symlink")),
        Err(e) => return Err(CliError::Msg(format!("cannot open {}: {e}", path.display()))),
    };
    let meta = file.metadata().map_err(|e| CliError::Msg(format!("cannot inspect {}: {e}", path.display())))?;
    if !meta.file_type().is_file() || meta.uid() != euid() {
        return Err(refuse("is not a regular file of this user"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        // fchmod on the descriptor held, never a chmod by path.
        file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|e| CliError::Msg(format!("cannot chmod {}: {e}", path.display())))?;
    }
    Ok(file)
}

/// What the agent wrote to `log` since `offset` (its start), at most [`LOG_TAIL_MAX`] bytes of its end, one line each on
/// stderr, indented: the agent's lines and its unseal's, ids and fingerprints only.
fn print_since(log: &std::fs::File, offset: u64) {
    use std::os::unix::fs::FileExt as _;
    let len = log.metadata().map_or(offset, |m| m.len());
    let from = offset.max(len.saturating_sub(LOG_TAIL_MAX));
    let mut buf = vec![0_u8; usize::try_from(len.saturating_sub(from)).unwrap_or(0)];
    let n = log.read_at(&mut buf, from).unwrap_or(0);
    for line in String::from_utf8_lossy(&buf[..n]).lines() {
        signals::say(&format!("  {line}"));
    }
}

/// SIGHUP ignored by this process from here on (`--detach`'s wait); the agent gets its default back
/// (`detach::spawn`'s `reset_stops`).
fn ignore_hangup() {
    // SAFETY: signal(3) setting SIGHUP to SIG_IGN; no handler of this process runs for it.
    unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
}

/// Whether `pid` still runs as a process this uid may signal (`kill(pid, 0)`).
fn alive(pid: u32) -> bool {
    // SAFETY: kill(2) with signal 0 only checks that the process exists and may be signalled.
    libc::pid_t::try_from(pid).is_ok_and(|p| p > 0 && unsafe { libc::kill(p, 0) } == 0)
}

/// SIGTERM to `pid`, then up to [`STOP_WAIT`] for it to end (best effort: `--detach` gives up on its agent).
fn terminate(pid: u32) {
    if let Ok(p) = libc::pid_t::try_from(pid) {
        // SAFETY: kill(2) of the agent this process started.
        unsafe { libc::kill(p, libc::SIGTERM) };
    }
    let start = Instant::now();
    while alive(pid) && start.elapsed() < STOP_WAIT {
        std::thread::sleep(STOP_POLL);
    }
}

/// Whether `pid` leads a session of its own (`getsid`), as an agent `--detach` started does: `relay status` then names
/// its log.
pub(crate) fn runs_detached(pid: u32) -> bool {
    // SAFETY: getsid(2) only reads the session id of a process.
    libc::pid_t::try_from(pid).is_ok_and(|p| p > 1 && unsafe { libc::getsid(p) } == p)
}

/// `N d N h`, `N h N min` or `N min`, rounded down: what is left of an agent, or of an egress record.
pub(crate) fn time_left(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    if d > 0 {
        format!("{d} d {h} h")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else {
        format!("{m} min")
    }
}

/// The `status` answer on `socket` within a second, if one answers (`ops::agent_status`, async: `--detach`'s wait runs
/// on a runtime of its own).
async fn answer_of(socket: &Path) -> Option<AgentStatus> {
    if std::fs::symlink_metadata(socket).is_err() {
        return None;
    }
    match ai_env_worker::agent::request(socket, &Request::Status, Duration::from_secs(1)).await {
        Ok(Response::Status(s)) => Some(s),
        _ => None,
    }
}

/// `relay agent --stop` (go-live W1, `make stop`): the agent that answers on this Mac's socket, stopped as
/// [`stop_answering`] stops it, then `relay agent pid N stopped`. None answering is exit 0, saying so; a held lock then
/// adds that an agent is starting (nothing answers before its Touch ID, and no pid file names it) or hangs.
fn cmd_stop() -> Result<()> {
    let paths = Paths::resolve()?;
    let Some(s) = agent_status(&paths) else {
        say("no relay agent answers on this Mac");
        if lock_held(&paths) {
            note(&format!(
                "{} is held: an agent is starting (its Touch ID dialog may be up) or does not answer; a start ends with Ctrl-C where it runs, or with its dialog's Cancel",
                paths.relay_agent_lock().display()
            ));
        }
        return Ok(());
    };
    stop_answering(&paths, &s)?;
    say(&format!("relay agent pid {} stopped", s.pid));
    Ok(())
}

/// SIGTERM to the pid the agent's own `status` answer `s` names (never a pid file), then up to [`STOP_WAIT`] for it to
/// end: on its way out it removes the socket it bound, drops its keys, writes its row and its line, and only then lets
/// go of `state/relay-agent.lock`, which the kernel releases at its exit anyway. So it has ended once the socket is gone
/// and the lock is free (a zombie its parent has not reaped yet included), or once its pid is gone. Still running then:
/// exit 1 naming the pid.
fn stop_answering(paths: &Paths, s: &AgentStatus) -> Result<()> {
    let pid = libc::pid_t::try_from(s.pid).ok().filter(|p| *p > 1 && u32::try_from(*p).ok() != Some(std::process::id()));
    let pid = pid.ok_or_else(|| CliError::Msg(format!("relay agent: the agent's status names pid {}, which is no agent to stop", s.pid)))?;
    // SAFETY: kill(2) of the pid the agent's own status gave; the agent answers this uid alone (WM-R39).
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ESRCH) {
            return Err(CliError::Msg(format!("relay agent: cannot send SIGTERM to pid {pid}: {e}")));
        }
    }
    let socket = paths.relay_agent_socket();
    let start = Instant::now();
    loop {
        let socket_gone = std::fs::symlink_metadata(&socket).is_err();
        if (socket_gone && !lock_held(paths)) || !alive(s.pid) {
            if !socket_gone {
                note(&format!("relay agent pid {pid} ended and left {}: the next agent removes it", socket.display()));
            }
            return Ok(());
        }
        if start.elapsed() >= STOP_WAIT {
            return Err(CliError::Msg(format!("relay agent pid {pid} still runs {} s after SIGTERM: stop it where it runs (Ctrl-C), or kill {pid}", STOP_WAIT.as_secs())));
        }
        std::thread::sleep(STOP_POLL);
    }
}

/// R-155: the agent's one warning at its start when `[relay].restricted` (as it reads it then) names a grant and the agent
/// holds no sole key: every token it signs is then this Mac's session key's, so a chat on a VM of its own reaches no
/// restricted grant (fail closed), which `relay status` alone would say. `None` otherwise.
fn sole_key_warning(relay: &RelayCfg, holds_sole: bool) -> Option<String> {
    (!relay.restricted.is_empty() && !holds_sole).then(|| {
        format!(
            "relay agent: warning: [relay].restricted names {}, but credentials/relay-worker.env holds no sole key, so a chat on a VM of its own gets tokens signed as {}, which reach no restricted grant: ai-env relay keygen --sole adds the key, then start the agent again",
            relay.restricted.join(","),
            relay.worker_id
        )
    })
}

/// The agent's runtime, its stop signals, and `listener` registered with it.
fn start_runtime(listener: std::os::unix::net::UnixListener) -> Result<(tokio::runtime::Runtime, signals::Stops, tokio::net::UnixListener)> {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("ai-env-relay-agent").enable_all().build().map_err(|e| CliError::Msg(format!("relay agent: cannot start the async runtime: {e}")))?;
    let stops = rt.block_on(async { signals::Stops::take() })?;
    let listener = rt.block_on(async { tokio::net::UnixListener::from_std(listener) }).map_err(|e| CliError::Msg(format!("relay agent: {e}")))?;
    Ok((rt, stops, listener))
}

/// The agent's shared state, its counts beside it.
struct Shared {
    keys: MacKeys,
    until: u64,
    paths: Paths,
    clock: Arc<dyn Clock + Send + Sync>,
    euid: u32,
    signed: AtomicU64,
    minted: AtomicU64,
    active: AtomicUsize,
}

/// Whether `row` is a vpc VM that runs, or sleeps, at `now` and passed its egress gate: what a session token is minted for.
pub(crate) fn live_vm(row: &VmRow, now: u64) -> bool {
    !matches!(row.status, RowStatus::Pending | RowStatus::Terminated) && row.egress == "vpc" && row.egress_gate.as_deref() == Some(GATE_PASSED) && row.wall_deadline.is_none_or(|w| w > now)
}

impl Shared {
    fn expired(&self) -> bool {
        self.clock.now_unix() > self.until
    }

    /// One refusal: its line on stderr, its answer.
    fn refuse(op: &str, code: &str, message: impl Into<String>) -> Response {
        signals::say(&format!("relay agent: refused {op}: {code}"));
        Response::Refused { error: code.to_string(), message: message.into() }
    }

    /// The answer to `req`, which came in version `v`.
    fn answer(&self, v: u32, req: Request) -> Response {
        match req {
            Request::Status if v == V1 && self.keys.worker.alg() == Alg::MlDsa65 => {
                Shared::refuse("status", "unsupported", "this agent's worker key is ml-dsa-65: this ai-env is too old for it")
            }
            Request::Status => Response::Status(AgentStatus {
                pid: std::process::id(),
                until: self.until,
                worker_id: self.keys.worker_id.clone(),
                worker_key: self.keys.worker.public_key(),
                session_key: self.keys.session.public_key(),
                signed: self.signed.load(Ordering::SeqCst),
                minted: self.minted.load(Ordering::SeqCst),
            }),
            Request::SignWorkerAuth(s) => self.sign(&s),
            Request::MintSession(m) => self.mint(&m),
        }
    }

    /// WM-R39's `sign_worker_auth`: this agent's worker id and key only, then the transcript it builds itself.
    fn sign(&self, s: &SignRequest) -> Response {
        const OP: &str = "sign_worker_auth";
        if s.worker_id != self.keys.worker_id {
            return Shared::refuse(OP, "wrong_worker", format!("this agent signs for worker {} only", self.keys.worker_id));
        }
        let key = self.keys.worker.public_key();
        if s.key.alg() != key.alg() {
            return Shared::refuse(OP, "unsupported", format!("this agent's worker key is {}, not {}", key.alg().as_str(), s.key.alg().as_str()));
        }
        if s.key != key.key_ref() {
            return Shared::refuse(OP, "wrong_key", format!("this agent holds the worker key fp {} only", key.fingerprint()));
        }
        if s.protocol < 1 {
            return Shared::refuse(OP, "unsupported", format!("protocol {} is not one this agent signs", s.protocol));
        }
        if s.nonce.len() != ai_env_worker::ai_env_source::wire::NONCE_LEN || !valid_relay_id(&s.relay_id) {
            return Shared::refuse(OP, "bad_request", "a nonce of 32 bytes and a relay id are needed");
        }
        let transcript = ai_env_worker::ai_env_source::wire::transcript(&s.relay_id, &s.nonce, &s.worker_id, key.alg().wire() as u32, key.bytes(), s.protocol);
        let Ok(signature) = self.keys.worker.sign(&transcript) else {
            return Shared::refuse(OP, "failed", "the worker key could not sign");
        };
        self.signed.fetch_add(1, Ordering::SeqCst);
        signals::say(&format!("relay agent: signed the handshake of worker {} for relay {}", s.worker_id, s.relay_id));
        Response::Signed { signature }
    }

    /// WM-R39's `mint_session` (LD-WM12): a live vpc VM of this Mac whose gate passed, a grant `bridge.toml`
    /// names now and that is not `[relay].restricted` (R-155: never a token's own grant, whatever the file says), uuids,
    /// at least a minute; `exp` clamped to 8 h and to the VM's wall. Its signer ([`Shared::signer`]) is named in its line.
    fn mint(&self, m: &MintRequest) -> Response {
        const OP: &str = "mint_session";
        let now = self.clock.now_unix();
        let row = match read_row(&self.paths, &m.vm_id) {
            Ok(Some(row)) => row,
            _ => return Shared::refuse(OP, "unknown_vm", "no live vpc VM of this Mac passed its egress gate under that id"),
        };
        if !live_vm(&row, now) {
            return Shared::refuse(OP, "unknown_vm", "no live vpc VM of this Mac passed its egress gate under that id");
        }
        let cfg = BridgeConfig::load(&self.paths).ok().flatten().unwrap_or_default();
        let named = std::iter::once(cfg.relay.grant.as_str()).chain(cfg.workspace_overrides.iter().filter_map(|w| w.relay_grant.as_deref()));
        let grants: Vec<&str> = named.filter(|g| !g.is_empty()).collect();
        if !grants.contains(&m.grant_id.as_str()) {
            return Shared::refuse(OP, "unknown_grant", "bridge.toml names no such grant ([relay].grant, [[workspace]].relay_grant)");
        }
        if cfg.relay.is_restricted(&m.grant_id) {
            return Shared::refuse(OP, "restricted_grant", "a [relay].restricted grant is never a token's own: a chat reaches it only through its approval");
        }
        if !valid_uuid(&m.session_id) || m.chat_id.as_deref().is_some_and(|c| !valid_uuid(c)) || m.exp < now + MINT_MIN_S {
            return Shared::refuse(OP, "bad_request", "session_id and chat_id are uuids, and exp is at least a minute ahead");
        }
        let mut exp = m.exp.min(now + SESSION_MAX_S);
        if let Some(wall) = row.wall_deadline {
            exp = exp.min(wall);
        }
        let (signer, key) = self.signer(&cfg.relay, row.sole.as_deref(), m.chat_id.as_deref());
        let aud = cfg.relay.relay_id.as_str();
        let claims = SessionClaims { kid: signer.clone(), aud: aud.to_string(), caller_id: signer.clone(), session_id: m.session_id.clone(), chat_id: m.chat_id.clone(), grant_id: m.grant_id.clone(), vm_id: m.vm_id.clone(), iat: now, exp };
        match session::mint_for(key, &claims, aud, now) {
            Ok(token) => {
                self.minted.fetch_add(1, Ordering::SeqCst);
                signals::say(&format!("relay agent: minted a session token for {} (spawn {}, grant {}, signer {signer}, until {})", m.vm_id, m.session_id, m.grant_id, rfc3339_utc(exp)));
                Response::Minted { token, exp }
            }
            Err(e) => Shared::refuse(OP, "bad_request", format!("the token's claims are refused ({e})")),
        }
    }

    /// R-155: who signs a token for the chat `chat` on a VM placed for `sole` alone (its row's `VmRow.sole`), as its `kid`
    /// and `caller_id`, and with which key. The sole key, as `<worker_id>-sole`, only when this agent holds one,
    /// `[relay].restricted` names a grant and the VM was placed for this very chat; otherwise the session key, as the
    /// worker id: the signer the relay never lets reach a restricted grant.
    fn signer(&self, relay: &RelayCfg, sole: Option<&str>, chat: Option<&str>) -> (String, &SigningKey) {
        match (&self.keys.sole, chat) {
            (Some(key), Some(chat)) if !relay.restricted.is_empty() && sole == Some(chat) => (RelayCfg::sole_id_of(&self.keys.worker_id), key),
            _ => (self.keys.worker_id.clone(), &self.keys.session),
        }
    }

    /// One connection (WM-R39): the peer's uid first (another is closed with no answer), then one line within
    /// 5 s, the clock against the agent's end, the request.
    async fn connection(&self, stream: tokio::net::UnixStream, expire: &tokio::sync::watch::Sender<bool>) {
        let Ok(cred) = stream.peer_cred() else { return };
        if !peer_ok(cred.uid(), self.euid) {
            return;
        }
        let (read, mut write) = stream.into_split();
        let mut reader = tokio::io::BufReader::new(read.take(REQUEST_MAX as u64));
        let mut line = Vec::new();
        match tokio::time::timeout(IO_TIMEOUT, reader.read_until(b'\n', &mut line)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => return,
        }
        let (v, response) = if self.expired() {
            let _ = expire.send(true);
            (V1, Shared::refuse("request", "expired", format!("this agent ended at {}", rfc3339_utc(self.until))))
        } else if !line.ends_with(b"\n") {
            (V1, Shared::refuse("request", "bad_request", format!("a request is one line of at most {REQUEST_MAX} bytes")))
        } else {
            match decode_request(&line) {
                Ok((v, req)) => (v, self.answer(v, req)),
                Err(e) => (V1, Shared::refuse("request", "bad_request", e.to_string())),
            }
        };
        let _ = tokio::time::timeout(IO_TIMEOUT, write.write_all(&encode_response(v, &response))).await;
        let _ = write.shutdown().await;
    }

    /// The connection past [`MAX_CONNECTIONS`]: answered `busy` (its own uid only) and closed.
    async fn busy(&self, mut stream: tokio::net::UnixStream) {
        if stream.peer_cred().is_ok_and(|c| peer_ok(c.uid(), self.euid)) {
            let busy = Shared::refuse("request", "busy", format!("this agent serves {MAX_CONNECTIONS} connections at once"));
            let _ = tokio::time::timeout(IO_TIMEOUT, stream.write_all(&encode_response(V1, &busy))).await;
            let _ = stream.shutdown().await;
        }
    }
}

/// Serve `listener` until `stop` resolves or the wall clock passes `state.until` (WM-R39, WM-R40); then stop
/// accepting and remove the socket if it is still the one bound. The keys go with `state`.
pub(crate) async fn serve(state: AgentState, listener: tokio::net::UnixListener, stop: impl std::future::Future<Output = ()>) -> Outcome {
    let AgentState { keys, until, paths, socket, bound, clock, euid } = state;
    let shared = Arc::new(Shared { keys, until, paths, clock, euid, signed: AtomicU64::new(0), minted: AtomicU64::new(0), active: AtomicUsize::new(0) });
    let (expire_tx, mut expired) = tokio::sync::watch::channel(false);
    let expire_tx = Arc::new(expire_tx);
    let mut tick = tokio::time::interval(EXPIRY_CHECK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::pin!(stop);
    let end = loop {
        tokio::select! {
            () = &mut stop => break End::Stopped,
            _ = expired.changed() => break End::Expired,
            _ = tick.tick() => {
                if shared.expired() {
                    break End::Expired;
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let s = Arc::clone(&shared);
                    if s.active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                        s.active.fetch_sub(1, Ordering::SeqCst);
                        tokio::spawn(async move { s.busy(stream).await });
                        continue;
                    }
                    let tx = Arc::clone(&expire_tx);
                    tokio::spawn(async move {
                        s.connection(stream, &tx).await;
                        s.active.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(e) => {
                    tracing::warn!("relay agent: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    };
    drop(listener);
    remove_if_ours(&socket, bound);
    Outcome { end, signed: shared.signed.load(Ordering::SeqCst), minted: shared.minted.load(Ordering::SeqCst) }
}

/// Remove `socket` only if it is still the one bound (its device and inode): a path replaced meanwhile is left.
fn remove_if_ours(socket: &Path, bound: (u64, u64)) {
    use std::os::unix::fs::MetadataExt as _;
    if std::fs::symlink_metadata(socket).is_ok_and(|m| (m.dev(), m.ino()) == bound) {
        let _ = std::fs::remove_file(socket);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::vm::registry::{write_row, VmRow};
    use crate::bridge::MUST_HAPPEN;
    use crate::temp_values::{key_seed, test_mldsa_key};
    use ai_env_worker::agent::{encode_request, request};
    use ai_env_worker::keys::{KeyRef, PublicKey, SigningKey, WorkerKey};
    use ai_env_worker::session::{SignerKey, SESSION_AUD};
    use aws_lc_rs::signature::{UnparsedPublicKey, ED25519};
    use std::sync::atomic::AtomicU64;

    const VM: &str = "microvm-0199a1b2-0000-7000-8000-000000000001";
    const SPAWN: &str = "0199a1b2-0000-7000-8000-000000000002";

    /// The tests' wall clock, moved by hand, and how often it was read.
    struct TestClock {
        now: AtomicU64,
        reads: AtomicU64,
    }

    impl TestClock {
        fn at(now: u64) -> TestClock {
            TestClock { now: AtomicU64::new(now), reads: AtomicU64::new(0) }
        }
    }

    impl Clock for TestClock {
        fn now_unix(&self) -> u64 {
            let now = self.now.load(Ordering::SeqCst);
            self.reads.fetch_add(1, Ordering::SeqCst);
            now
        }
    }

    /// The transcript for relay `relay-test`, nonce 00 to 1f, `worker-a`, algorithm 1 and protocol 1: every byte frozen
    /// but the key's. ai-env-worker's `signer.rs` (WM-T10), ai-env-relay's `handshake.rs` (unit 7) and ai-env-cli's
    /// `bridge/relay/agent.rs` (WM-T37) hold the same bytes, so all three sign one message.
    fn golden_transcript(public_key: &[u8]) -> Vec<u8> {
        let head = "0000001b61692d656e762f72656c61792f776f726b65722d617574682f76310000000a72656c61792d7465737400000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00000008776f726b65722d610000000400000001";
        let mut out: Vec<u8> = (0..head.len()).step_by(2).map(|i| u8::from_str_radix(&head[i..i + 2], 16).expect("hex")).collect();
        out.extend([0, 0, 0, 32]);
        out.extend(public_key);
        out.extend([0, 0, 0, 4, 0, 0, 0, 1]);
        out
    }

    /// A bridge root under /tmp (socket paths stay short) with `[relay] grant = "default"` and worker `worker-a`.
    fn root() -> (tempfile::TempDir, Paths) {
        let t = tempfile::Builder::new().prefix("aer").tempdir_in("/tmp").unwrap();
        let paths = Paths::from_root_and_env(t.path().join("b"), None);
        std::fs::create_dir_all(&paths.root).unwrap();
        std::fs::write(&paths.config, "[relay]\nworker_id = \"worker-a\"\ngrant = \"default\"\n").unwrap();
        (t, paths)
    }

    fn row(id: &str, egress: &str, gate: &str, status: RowStatus, wall: Option<u64>) -> VmRow {
        VmRow { id: id.into(), status, egress: egress.into(), egress_gate: Some(gate.into()), wall_deadline: wall, client_token: "0199a1b2-0000-7000-8000-0000000000a1".into(), ..VmRow::default() }
    }

    fn keys() -> MacKeys {
        MacKeys { worker_id: "worker-a".into(), worker: SigningKey::from_seed(&key_seed(1)).unwrap().into(), session: SigningKey::from_seed(&key_seed(7)).unwrap(), sole: None }
    }

    /// The agent on `paths`' socket, its clock at `now`, its end `until`, answering this process's uid: the task,
    /// the clock, the socket, its stop.
    async fn start(paths: &Paths, now: u64, until: u64) -> (tokio::task::JoinHandle<Outcome>, Arc<TestClock>, PathBuf, tokio::sync::oneshot::Sender<()>) {
        start_as(paths, now, until, euid()).await
    }

    /// [`start`] with the uid the agent answers.
    async fn start_as(paths: &Paths, now: u64, until: u64, uid: u32) -> (tokio::task::JoinHandle<Outcome>, Arc<TestClock>, PathBuf, tokio::sync::oneshot::Sender<()>) {
        start_with(paths, now, until, uid, keys()).await
    }

    /// [`start_as`] with the keys the agent holds.
    async fn start_with(paths: &Paths, now: u64, until: u64, uid: u32, keys: MacKeys) -> (tokio::task::JoinHandle<Outcome>, Arc<TestClock>, PathBuf, tokio::sync::oneshot::Sender<()>) {
        let socket = paths.relay_agent_socket();
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let (std_listener, bound) = bind(&socket).unwrap();
        let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();
        let clock = Arc::new(TestClock::at(now));
        let state = AgentState { keys, until, paths: paths.clone(), socket: socket.clone(), bound, clock: Arc::clone(&clock) as Arc<dyn Clock + Send + Sync>, euid: uid };
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve(state, listener, async move {
            let _ = rx.await;
        }));
        // The agent looks at the clock as it starts and then every `EXPIRY_CHECK`: a clock moved before that first look
        // would end it before a request came.
        let looked = async {
            while clock.reads.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(MUST_HAPPEN, looked).await.expect("the agent looked at the clock");
        (task, clock, socket, tx)
    }

    async fn ask(socket: &Path, req: Request) -> Response {
        request(socket, &req, MUST_HAPPEN).await.unwrap()
    }

    fn mint_req(vm: &str, grant: &str, exp: u64) -> Request {
        Request::MintSession(MintRequest { vm_id: vm.into(), session_id: SPAWN.into(), chat_id: None, grant_id: grant.into(), exp })
    }

    fn refused(r: &Response) -> &str {
        match r {
            Response::Refused { error, .. } => error,
            other => panic!("not a refusal: {other:?}"),
        }
    }

    /// WM-T37: an `AgentSigner` on the socket signs WM-T10's golden transcript; another worker id
    /// is `wrong_worker`, another key `wrong_key`; a mint for the gated vpc VM answers a token `session::verify`
    /// takes, with the request's `exp`, clamped to 8 h and to the VM's wall; 30 s is `bad_request`; another VM,
    /// an internet one, one whose gate did not pass and a terminated one are `unknown_vm`; another grant is
    /// `unknown_grant`; `status` names both keys and the counts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agent_signs_its_own_and_mints_bounded_tokens() {
        let (_t, paths) = root();
        let now = unix_now();
        write_row(&paths, &row(VM, "vpc", GATE_PASSED, RowStatus::Running, Some(now + 36_000))).unwrap();
        let (task, _clock, socket, stop) = start(&paths, now, now + 3600).await;
        // The worker's signer through the agent.
        let signer = ai_env_worker::signer::AgentSigner::connect(Some(socket.clone())).await.unwrap();
        use ai_env_worker::signer::Signer as _;
        assert_eq!(signer.bound_worker_id(), Some("worker-a"));
        assert_eq!(signer.public_key(), SigningKey::from_seed(&key_seed(1)).unwrap().public_key());
        let challenge = ai_env_worker::signer::AuthChallenge { relay_id: "relay-test".into(), nonce: (0..32).collect(), worker_id: "worker-a".into(), protocol: 1 };
        let sig = signer.sign_worker_auth(&challenge).await.unwrap();
        let worker_key = SigningKey::from_seed(&key_seed(1)).unwrap().public_key();
        let key = UnparsedPublicKey::new(&ED25519, worker_key.bytes());
        let mut golden = golden_transcript(worker_key.bytes());
        assert!(key.verify(&golden, &sig).is_ok(), "the golden bytes are signed");
        golden[0] ^= 1;
        assert!(key.verify(&golden, &sig).is_err(), "a changed byte");
        let sign = |worker_id: &str, key: PublicKey| Request::SignWorkerAuth(SignRequest { worker_id: worker_id.into(), relay_id: "relay-test".into(), nonce: vec![9; 32], key: key.key_ref(), protocol: 1 });
        assert_eq!(refused(&ask(&socket, sign("other", worker_key.clone())).await), "wrong_worker");
        assert_eq!(refused(&ask(&socket, sign("worker-a", SigningKey::from_seed(&key_seed(2)).unwrap().public_key())).await), "wrong_key");
        // A token for the gated VM, verified with the session key.
        let session_key = SigningKey::from_seed(&key_seed(7)).unwrap().public_key();
        let lookup = |kid: &str| (kid == "worker-a").then_some(SignerKey { public_key: session_key.clone(), not_after: now + 86_400, grants: None });
        let Response::Minted { token, exp } = ask(&socket, mint_req(VM, "default", now + 3600)).await else { panic!("no token") };
        assert_eq!(exp, now + 3600, "the request's exp");
        let v = session::verify(&token, now, &lookup).unwrap();
        assert_eq!((v.claims.vm_id.as_str(), v.claims.session_id.as_str(), v.claims.grant_id.as_str(), v.claims.kid.as_str(), v.claims.exp), (VM, SPAWN, "default", "worker-a", now + 3600));
        let Response::Status(st) = ask(&socket, Request::Status).await else { panic!("no status") };
        assert_eq!((st.worker_id.as_str(), st.worker_key, st.session_key, st.signed, st.minted), ("worker-a", worker_key, session_key, 1, 1));
        let Response::Minted { exp, .. } = ask(&socket, mint_req(VM, "default", now + 9 * 3600)).await else { panic!("no token") };
        assert_eq!(exp, now + 28_800, "at most 8 h");
        write_row(&paths, &row(VM, "vpc", GATE_PASSED, RowStatus::Running, Some(now + 3600))).unwrap();
        let Response::Minted { exp, .. } = ask(&socket, mint_req(VM, "default", now + 2 * 3600)).await else { panic!("no token") };
        assert_eq!(exp, now + 3600, "never past the VM's wall");
        assert_eq!(refused(&ask(&socket, mint_req(VM, "default", now + 30)).await), "bad_request", "under a minute");
        for (id, egress, gate, status) in [
            ("microvm-0199a1b2-0000-7000-8000-000000000009", "", "", RowStatus::Running),
            ("microvm-0199a1b2-0000-7000-8000-00000000000a", "internet", GATE_PASSED, RowStatus::Running),
            ("microvm-0199a1b2-0000-7000-8000-00000000000b", "vpc", "pending", RowStatus::Running),
            ("microvm-0199a1b2-0000-7000-8000-00000000000c", "vpc", GATE_PASSED, RowStatus::Terminated),
        ] {
            if !egress.is_empty() {
                write_row(&paths, &row(id, egress, gate, status, Some(now + 36_000))).unwrap();
            }
            assert_eq!(refused(&ask(&socket, mint_req(id, "default", now + 3600)).await), "unknown_vm", "{id} {egress} {gate} {status:?}");
        }
        assert_eq!(refused(&ask(&socket, mint_req(VM, "other", now + 3600)).await), "unknown_grant");
        stop.send(()).unwrap();
        let out = task.await.unwrap();
        assert_eq!(out, Outcome { end: End::Stopped, signed: 1, minted: 3 });
        assert!(!socket.exists(), "the socket goes with the agent");
    }

    /// The agent's answer to `line`, both as they stand on the socket.
    async fn answer_to(socket: &Path, line: &[u8]) -> String {
        let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
        stream.write_all(line).await.unwrap();
        let mut answer = String::new();
        tokio::time::timeout(Duration::from_secs(60), stream.read_to_string(&mut answer)).await.expect("the agent answers and closes").unwrap();
        answer
    }

    /// A refusal's line.
    fn refusal(v: u32, error: &str, message: &str) -> String {
        format!("{{\"v\":{v},\"ok\":false,\"error\":\"{error}\",\"message\":\"{message}\"}}\n")
    }

    /// An agent with an ML-DSA-65 worker key signs a worker's handshake in version 2: the transcript names algorithm 2 and
    /// holds the whole key. A refusal names the first fault of a request that has all the later ones too. Version 1, which
    /// an older ai-env or worker writes, gets `unsupported` for the status and a signature, and a token as before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_agent_with_an_ml_dsa_key_signs_in_version_2_and_mints_as_before() {
        use ai_env_worker::signer::{AgentSigner, AuthChallenge, Signer as _};
        let (_t, paths) = root();
        let now = unix_now();
        write_row(&paths, &row(VM, "vpc", GATE_PASSED, RowStatus::Running, Some(now + 36_000))).unwrap();
        let held = MacKeys { worker: test_mldsa_key(1).into(), ..keys() };
        let worker_key = held.worker.public_key();
        let (task, _clock, socket, stop) = start_with(&paths, now, now + 3600, euid(), held).await;

        let signer = AgentSigner::connect(Some(socket.clone())).await.unwrap();
        assert_eq!((signer.alg(), signer.public_key()), (Alg::MlDsa65, worker_key.clone()));
        let challenge = AuthChallenge { relay_id: "relay-test".into(), nonce: (0..32).collect(), worker_id: "worker-a".into(), protocol: 1 };
        let signature = signer.sign_worker_auth(&challenge).await.unwrap();
        let mut transcript = ai_env_worker::ai_env_source::wire::transcript("relay-test", &challenge.nonce, "worker-a", 2, worker_key.bytes(), 1);
        assert_eq!((transcript.len(), signature.len()), (2065, 3309));
        assert!(worker_key.verify(&transcript, &signature));
        transcript[0] ^= 1;
        assert!(!worker_key.verify(&transcript, &signature), "a changed byte");

        let sign = |worker_id: &str, key: KeyRef, protocol: u32, relay_id: &str| Request::SignWorkerAuth(SignRequest { worker_id: worker_id.into(), relay_id: relay_id.into(), nonce: vec![9; 32], key, protocol });
        let (own, another) = (worker_key.key_ref(), WorkerKey::from(test_mldsa_key(2)).public_key().key_ref());
        let ed25519 = SigningKey::from_seed(&key_seed(1)).unwrap().public_key().key_ref();
        let holds = format!("this agent holds the worker key fp {} only", worker_key.fingerprint());
        for (request, v, error, message) in [
            (sign("other", ed25519, 0, "Relay B"), 1, "wrong_worker", "this agent signs for worker worker-a only"),
            (sign("worker-a", ed25519, 0, "Relay B"), 1, "unsupported", "this agent's worker key is ml-dsa-65, not ed25519"),
            (sign("worker-a", another, 0, "Relay B"), 2, "wrong_key", holds.as_str()),
            (sign("worker-a", own, 0, "Relay B"), 2, "unsupported", "protocol 0 is not one this agent signs"),
            (sign("worker-a", own, 1, "Relay B"), 2, "bad_request", "a nonce of 32 bytes and a relay id are needed"),
        ] {
            assert_eq!(answer_to(&socket, &encode_request(&request)).await, refusal(v, error, message));
        }

        assert_eq!(answer_to(&socket, b"{\"v\":1,\"op\":\"status\"}\n").await, refusal(1, "unsupported", "this agent's worker key is ml-dsa-65: this ai-env is too old for it"));
        assert!(encode_request(&mint_req(VM, "default", now + 3600)).starts_with(b"{\"v\":1,"), "a mint is version 1's");
        let Response::Minted { token, exp } = ask(&socket, mint_req(VM, "default", now + 3600)).await else { panic!("no token") };
        let session_key = SigningKey::from_seed(&key_seed(7)).unwrap().public_key();
        let lookup = |kid: &str| (kid == "worker-a").then_some(SignerKey { public_key: session_key.clone(), not_after: now + 86_400, grants: None });
        assert_eq!((session::verify(&token, now, &lookup).expect("the session key signed it").claims.exp, exp), (now + 3600, now + 3600));
        let Response::Status(st) = ask(&socket, Request::Status).await else { panic!("no status") };
        assert_eq!((st.worker_key, st.session_key, st.signed, st.minted), (worker_key, session_key, 1, 1));
        stop.send(()).unwrap();
        assert_eq!(task.await.unwrap(), Outcome { end: End::Stopped, signed: 1, minted: 1 });
    }

    /// An agent with an Ed25519 worker key answers version 1 byte for byte as before there was another version. Version 2
    /// gets its own form of the status, and no signature: it asks for an ML-DSA-65 key's. An answer to a request whose
    /// version was not read is version 1's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_agent_with_an_ed25519_key_answers_version_1_as_before() {
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let (_t, paths) = root();
        let now = unix_now();
        let (task, clock, socket, _stop) = start(&paths, now, now + 3600).await;
        let key = |seed: u8| SigningKey::from_seed(&key_seed(seed)).unwrap();
        let (worker, session) = (key(1).public_key(), key(7).public_key());

        let nonce: Vec<u8> = (0..32).collect();
        let request = format!("{{\"v\":1,\"op\":\"sign_worker_auth\",\"worker_id\":\"worker-a\",\"relay_id\":\"relay-test\",\"nonce\":\"{}\",\"alg\":\"ed25519\",\"public_key\":\"{}\",\"protocol\":1}}\n", b64(&nonce), worker.b64());
        let signature = b64(&key(1).sign(&golden_transcript(worker.bytes())));
        assert_eq!(answer_to(&socket, request.as_bytes()).await, format!("{{\"v\":1,\"ok\":true,\"signature\":\"{signature}\"}}\n"));

        let both = format!("\"ok\":true,\"pid\":{},\"until\":{},\"worker_id\":\"worker-a\",\"worker_key\":\"{}\",\"session_key\":\"{}\",\"signed\":1,\"minted\":0", std::process::id(), now + 3600, worker.text(), session.text());
        for (v, more) in [(1, String::new()), (2, format!(",\"worker_public_key\":\"{}\"", worker.b64()))] {
            assert_eq!(answer_to(&socket, format!("{{\"v\":{v},\"op\":\"status\"}}\n").as_bytes()).await, format!("{{\"v\":{v},{both}{more}}}\n"));
        }
        let of_the_other = SignRequest { worker_id: "worker-a".into(), relay_id: "relay-test".into(), nonce, key: WorkerKey::from(test_mldsa_key(1)).public_key().key_ref(), protocol: 1 };
        assert_eq!(answer_to(&socket, &encode_request(&Request::SignWorkerAuth(of_the_other))).await, refusal(2, "unsupported", "this agent's worker key is ed25519, not ml-dsa-65"));

        assert_eq!(answer_to(&socket, b"{\"v\":3,\"op\":\"status\"}\n").await, refusal(1, "bad_request", "a request is not version 1 or 2"));
        clock.now.store(now + 3601, Ordering::SeqCst);
        assert_eq!(answer_to(&socket, b"{\"v\":2,\"op\":\"status\"}\n").await, refusal(1, "expired", &format!("this agent ended at {}", rfc3339_utc(now + 3600))));
        let out = tokio::time::timeout(Duration::from_secs(60), task).await.expect("serve ends").unwrap();
        assert_eq!(out, Outcome { end: End::Expired, signed: 1, minted: 0 });
    }

    /// R-137: a token's `aud` is `[relay].relay_id`, read at each mint, and its `kid` and `caller_id` this agent's worker
    /// (R-133): by default the relay's own default; with another relay named, a token that relay alone takes; with a name
    /// that is no id, no token.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agent_mints_for_the_relay_bridge_toml_names() {
        let (_t, paths) = root();
        let now = unix_now();
        write_row(&paths, &row(VM, "vpc", GATE_PASSED, RowStatus::Running, Some(now + 36_000))).unwrap();
        let (task, _clock, socket, stop) = start(&paths, now, now + 3600).await;
        let session_key = SigningKey::from_seed(&key_seed(7)).unwrap().public_key();
        let lookup = |kid: &str| (kid == "worker-a").then_some(SignerKey { public_key: session_key.clone(), not_after: now + 86_400, grants: None });
        let Response::Minted { token, .. } = ask(&socket, mint_req(VM, "default", now + 3600)).await else { panic!("no token") };
        let claims = session::verify(&token, now, &lookup).expect("the default relay's token").claims;
        assert_eq!((claims.aud.as_str(), claims.kid.as_str(), claims.caller_id.as_str()), (SESSION_AUD, "worker-a", "worker-a"));
        std::fs::write(&paths.config, "[relay]\nworker_id = \"worker-a\"\ngrant = \"default\"\nrelay_id = \"relay-b\"\n").unwrap();
        let Response::Minted { token, .. } = ask(&socket, mint_req(VM, "default", now + 3600)).await else { panic!("no token") };
        assert_eq!(session::verify_for(&token, "relay-b", now, &lookup).expect("relay-b's token").claims.aud, "relay-b");
        assert_eq!(session::verify(&token, now, &lookup), Err(session::SessionError::BadClaim("aud")), "the default relay refuses it");
        std::fs::write(&paths.config, "[relay]\nworker_id = \"worker-a\"\ngrant = \"default\"\nrelay_id = \"Relay B\"\n").unwrap();
        assert_eq!(refused(&ask(&socket, mint_req(VM, "default", now + 3600)).await), "bad_request");
        stop.send(()).unwrap();
        assert_eq!(task.await.unwrap(), Outcome { end: End::Stopped, signed: 0, minted: 2 });
    }

    /// Two chats' access ids, placeholders of no meaning.
    const CHAT: &str = "0199a1b2-0000-7000-8000-0000000012a3";
    const OTHER_CHAT: &str = "0199a1b2-0000-7000-8000-0000000012a4";
    /// `[relay]` with a restricted grant offered beside an open one, its own grant `default`.
    const RESTRICTED: &str = "[relay]\nworker_id = \"worker-a\"\ngrant = \"default\"\noffer = [\"g-open\", \"g-closed\"]\nrestricted = [\"g-closed\"]\n";

    /// [`keys`] with the sole key, key 8.
    fn sole_keys() -> MacKeys {
        MacKeys { sole: Some(SigningKey::from_seed(&key_seed(8)).unwrap()), ..keys() }
    }

    /// A mint of the spawn `SPAWN` on `vm` for `chat` and `grant`, an hour long.
    fn chat_mint(vm: &str, chat: Option<&str>, grant: &str, now: u64) -> Request {
        Request::MintSession(MintRequest { vm_id: vm.into(), session_id: SPAWN.into(), chat_id: chat.map(str::to_string), grant_id: grant.into(), exp: now + 3600 })
    }

    /// The `kid` of a minted token, which verifies with its signer's key alone (`worker-a`: key 7, `worker-a-sole`: key
    /// 8) and names its signer as its caller too (R-133).
    fn signer_of(r: Response, now: u64) -> String {
        let Response::Minted { token, .. } = r else { panic!("no token: {r:?}") };
        let key = |seed: u8| SigningKey::from_seed(&key_seed(seed)).unwrap().public_key();
        let entry = |seed: u8| SignerKey { public_key: key(seed), not_after: now + 86_400, grants: None };
        let lookup = |kid: &str| match kid {
            "worker-a" => Some(entry(7)),
            "worker-a-sole" => Some(entry(8)),
            _ => None,
        };
        let claims = session::verify(&token, now, &lookup).expect("its signer's key verifies it").claims;
        let swapped = |kid: &str| match kid {
            "worker-a" => Some(entry(8)),
            "worker-a-sole" => Some(entry(7)),
            _ => None,
        };
        assert!(session::verify(&token, now, &swapped).is_err(), "the other key does not");
        assert_eq!(claims.kid, claims.caller_id, "its own caller");
        claims.kid
    }

    /// R-155: while `[relay].restricted` names a grant and the agent holds a sole key, the token of the chat a VM was placed
    /// for alone is the sole key's, its `kid` and `caller_id` `worker-a-sole`; every other token is the session key's, as
    /// `worker-a`: no chat on that VM, another chat on it, the chat on a shared VM or on another chat's own, `restricted`
    /// naming none (read at each mint), or an agent with no sole key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agent_signs_with_the_sole_key_only_for_its_chat_on_its_own_vm() {
        let (_t, paths) = root();
        let now = unix_now();
        std::fs::write(&paths.config, RESTRICTED).unwrap();
        let (own, shared, theirs) = (VM, "microvm-0199a1b2-0000-7000-8000-00000000000d", "microvm-0199a1b2-0000-7000-8000-00000000000e");
        for (id, sole) in [(own, Some(CHAT)), (shared, None), (theirs, Some(OTHER_CHAT))] {
            write_row(&paths, &VmRow { sole: sole.map(str::to_string), ..row(id, "vpc", GATE_PASSED, RowStatus::Running, Some(now + 36_000)) }).unwrap();
        }
        let (task, _clock, socket, stop) = start_with(&paths, now, now + 3600, euid(), sole_keys()).await;
        assert_eq!(signer_of(ask(&socket, chat_mint(own, Some(CHAT), "default", now)).await, now), "worker-a-sole", "its chat on its own VM");
        for (vm, chat, what) in [(own, None, "no chat"), (own, Some(OTHER_CHAT), "another chat on it"), (shared, Some(CHAT), "a shared VM"), (theirs, Some(CHAT), "another chat's own VM")] {
            assert_eq!(signer_of(ask(&socket, chat_mint(vm, chat, "default", now)).await, now), "worker-a", "{what}");
        }
        std::fs::write(&paths.config, "[relay]\nworker_id = \"worker-a\"\ngrant = \"default\"\noffer = [\"g-open\", \"g-closed\"]\n").unwrap();
        assert_eq!(signer_of(ask(&socket, chat_mint(own, Some(CHAT), "default", now)).await, now), "worker-a", "restricted names none");
        std::fs::write(&paths.config, RESTRICTED).unwrap();
        assert_eq!(signer_of(ask(&socket, chat_mint(own, Some(CHAT), "default", now)).await, now), "worker-a-sole", "read at each mint");
        stop.send(()).unwrap();
        assert_eq!(task.await.unwrap(), Outcome { end: End::Stopped, signed: 0, minted: 7 });
        let (task, _clock, socket, stop) = start(&paths, now, now + 3600).await;
        assert_eq!(signer_of(ask(&socket, chat_mint(own, Some(CHAT), "default", now)).await, now), "worker-a", "no sole key held");
        stop.send(()).unwrap();
        task.await.unwrap();
    }

    /// R-155: the agent warns once at its start when `[relay].restricted` names a grant and it holds no sole key (its
    /// tokens then reach no restricted grant), naming the ids, its signer and `keygen --sole`; with the key, or with
    /// nothing restricted, it says nothing.
    #[test]
    fn the_agent_warns_at_its_start_without_a_sole_key_while_a_grant_is_restricted() {
        let relay = RelayCfg { worker_id: "worker-a".into(), restricted: vec!["g-closed".into(), "g-more".into()], ..RelayCfg::default() };
        assert_eq!(
            sole_key_warning(&relay, false).as_deref(),
            Some("relay agent: warning: [relay].restricted names g-closed,g-more, but credentials/relay-worker.env holds no sole key, so a chat on a VM of its own gets tokens signed as worker-a, which reach no restricted grant: ai-env relay keygen --sole adds the key, then start the agent again")
        );
        assert_eq!(sole_key_warning(&relay, true), None, "it holds one");
        assert_eq!(sole_key_warning(&RelayCfg { restricted: Vec::new(), ..relay }, false), None, "nothing restricted");
    }

    /// R-155: a restricted grant is never a token's own. `[relay].grant` or a workspace's `relay_grant` that
    /// `[relay].restricted` names too (a file `validate_relay` refuses; the agent reads it unchecked at each mint) is
    /// `restricted_grant`, for the chat on its own VM too, and mints nothing; `unknown_grant` comes first; the same grant
    /// once no longer restricted is minted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agent_refuses_a_restricted_grant_as_a_tokens_own() {
        let (_t, paths) = root();
        let now = unix_now();
        write_row(&paths, &VmRow { sole: Some(CHAT.into()), ..row(VM, "vpc", GATE_PASSED, RowStatus::Running, Some(now + 36_000)) }).unwrap();
        let (task, _clock, socket, stop) = start_with(&paths, now, now + 3600, euid(), sole_keys()).await;
        std::fs::write(&paths.config, "[relay]\nworker_id = \"worker-a\"\ngrant = \"g-closed\"\noffer = [\"g-closed\"]\nrestricted = [\"g-closed\"]\n").unwrap();
        for chat in [Some(CHAT), None] {
            assert_eq!(refused(&ask(&socket, chat_mint(VM, chat, "g-closed", now)).await), "restricted_grant", "[relay].grant, chat {chat:?}");
        }
        assert_eq!(refused(&ask(&socket, chat_mint(VM, Some(CHAT), "g-other", now)).await), "unknown_grant");
        std::fs::write(&paths.config, "[relay]\nworker_id = \"worker-a\"\ngrant = \"default\"\noffer = [\"g-ws\"]\nrestricted = [\"g-ws\"]\n\n[[workspace]]\npath = \"/w\"\nsole_vm = true\nrelay_grant = \"g-ws\"\n").unwrap();
        assert_eq!(refused(&ask(&socket, chat_mint(VM, Some(CHAT), "g-ws", now)).await), "restricted_grant", "a workspace's own grant");
        assert_eq!(signer_of(ask(&socket, chat_mint(VM, Some(CHAT), "default", now)).await, now), "worker-a-sole", "its other grant");
        std::fs::write(&paths.config, "[relay]\nworker_id = \"worker-a\"\ngrant = \"default\"\noffer = [\"g-ws\"]\n\n[[workspace]]\npath = \"/w\"\nsole_vm = true\nrelay_grant = \"g-ws\"\n").unwrap();
        assert_eq!(signer_of(ask(&socket, chat_mint(VM, Some(CHAT), "g-ws", now)).await, now), "worker-a", "no longer restricted, and restricted names none");
        stop.send(()).unwrap();
        assert_eq!(task.await.unwrap(), Outcome { end: End::Stopped, signed: 0, minted: 2 });
    }

    /// WM-T38: the lock refuses a second agent (naming the first's pid); a leftover socket is replaced; a regular
    /// file is refused and left; a 104-byte socket path is refused before anything else; the socket is 0600; the
    /// peer check answers its own uid only (an agent answering another uid answers and mints nothing, `busy`
    /// included); the 17th connection is `busy`; a request over 4096 bytes `bad_request`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agent_guards_its_socket() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_t, paths) = root();
        let socket = paths.relay_agent_socket();
        // A leftover socket (a crashed agent's) is removed; a regular file is refused and left as it is.
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        assert!(socket.exists());
        let lock = tokio::task::spawn_blocking({
            let p = paths.clone();
            move || prepare_socket(&p)
        })
        .await
        .unwrap()
        .unwrap();
        assert!(!socket.exists(), "the leftover socket is removed");
        drop(lock);
        std::fs::write(&socket, "not a socket").unwrap();
        let e = tokio::task::spawn_blocking({
            let p = paths.clone();
            move || prepare_socket(&p)
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(e.exit_code() == 1 && e.to_string().ends_with("exists and is not a socket: move it away"), "{e}");
        assert_eq!(std::fs::read_to_string(&socket).unwrap(), "not a socket", "left as it is");
        std::fs::remove_file(&socket).unwrap();
        // A running agent holds the lock: a second one names its pid.
        let now = unix_now();
        let held = tokio::task::spawn_blocking({
            let p = paths.clone();
            move || prepare_socket(&p)
        })
        .await
        .unwrap()
        .unwrap();
        let (task, _clock, socket, stop) = start(&paths, now, now + 3600).await;
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the socket is 0600");
        let e = tokio::task::spawn_blocking({
            let p = paths.clone();
            move || prepare_socket(&p)
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(e.exit_code() == 1 && e.to_string().starts_with(&format!("another relay agent runs (pid {}, until ", std::process::id())), "{e}");
        // The peer check, as a rule and where it runs (M-WM36): an agent answering another uid (this one's plus
        // one) closes a status and a mint request unanswered and mints nothing; its `busy` answer is as silent.
        assert!(peer_ok(501, 501) && !peer_ok(502, 501) && !peer_ok(0, 501));
        let (_t2, other) = root();
        write_row(&other, &row(VM, "vpc", GATE_PASSED, RowStatus::Running, Some(now + 36_000))).unwrap();
        let (stranger, _clock2, socket2, stop2) = start_as(&other, now, now + 3600, euid().wrapping_add(1)).await;
        for req in [Request::Status, mint_req(VM, "default", now + 3600)] {
            let mut s = tokio::net::UnixStream::connect(&socket2).await.unwrap();
            let _ = s.write_all(&ai_env_worker::agent::encode_request(&req)).await;
            let mut answer = Vec::new();
            let _ = tokio::time::timeout(MUST_HAPPEN, s.read_to_end(&mut answer)).await.expect("closed");
            assert!(answer.is_empty(), "{req:?}: no answer to another uid: {}", String::from_utf8_lossy(&answer));
        }
        stop2.send(()).unwrap();
        assert_eq!(stranger.await.unwrap(), Outcome { end: End::Stopped, signed: 0, minted: 0 }, "nothing minted for another uid");
        let shared = |uid: u32| Shared { keys: keys(), until: now + 3600, paths: paths.clone(), clock: Arc::new(TestClock::at(now)), euid: uid, signed: AtomicU64::new(0), minted: AtomicU64::new(0), active: AtomicUsize::new(0) };
        for (uid, answered) in [(euid(), true), (euid().wrapping_add(1), false)] {
            let (ours, mut theirs) = tokio::net::UnixStream::pair().unwrap();
            shared(uid).busy(ours).await;
            let mut answer = Vec::new();
            let _ = tokio::time::timeout(MUST_HAPPEN, theirs.read_to_end(&mut answer)).await.expect("closed");
            if answered {
                assert_eq!(refused(&ai_env_worker::agent::decode_response(&answer).unwrap()), "busy");
                assert!(answer.starts_with(b"{\"v\":1,"), "every client reads version 1");
            } else {
                assert!(answer.is_empty(), "busy answers another uid nothing: {}", String::from_utf8_lossy(&answer));
            }
        }
        // 16 connections at once; the 17th is busy (they are accepted, and counted, in the order they connected).
        let mut held_open = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            held_open.push(tokio::net::UnixStream::connect(&socket).await.unwrap());
        }
        let mut seventeenth = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(MUST_HAPPEN, seventeenth.read_to_end(&mut answer)).await.unwrap().unwrap();
        assert_eq!(refused(&ai_env_worker::agent::decode_response(&answer).unwrap()), "busy");
        // The 16 were served, not `busy`: each is closed unanswered as its client ends, and its place is free then.
        for mut open in held_open {
            let _ = open.shutdown().await;
            let mut answer = Vec::new();
            let _ = tokio::time::timeout(MUST_HAPPEN, open.read_to_end(&mut answer)).await.expect("closed");
            assert!(answer.is_empty(), "one of the 16: {}", String::from_utf8_lossy(&answer));
        }
        // A request over 4096 bytes. The agent answers and closes at the 4096th, so the write of the rest may fail.
        let mut long = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let mut line = vec![b' '; REQUEST_MAX];
        line.push(b'\n');
        let _ = long.write_all(&line).await;
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(MUST_HAPPEN, long.read_to_end(&mut answer)).await.expect("closed");
        assert_eq!(refused(&ai_env_worker::agent::decode_response(&answer).unwrap()), "bad_request");
        assert!(answer.starts_with(b"{\"v\":1,"), "every client reads version 1");
        stop.send(()).unwrap();
        task.await.unwrap();
        drop(held);
        // A socket path of 104 bytes is refused before anything else.
        let t = tempfile::Builder::new().prefix("aer").tempdir_in("/tmp").unwrap();
        let tail = "/state/relay-agent.sock".len();
        let pad = 104 - tail - t.path().as_os_str().len() - 1;
        let long_root = t.path().join("p".repeat(pad));
        let long_paths = Paths::from_root_and_env(long_root, None);
        assert_eq!(long_paths.relay_agent_socket().as_os_str().len(), 104);
        let e = prepare_socket(&long_paths).unwrap_err();
        assert!(e.exit_code() == 1 && e.to_string().contains("is 104 bytes, over the 103 a Unix socket path may hold: set AI_ENV_BRIDGE_DIR to a shorter directory"), "{e}");
        assert!(!long_paths.relay_agent_lock().exists(), "refused before the lock");
    }

    /// WM-T39: the agent's life is the wall clock's: with the clock seam past its end and the monotonic clock
    /// still, the next request is answered `expired`, `serve` returns `expired` and the socket is gone; a path
    /// replaced meanwhile by another file is left alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_agent_ends_by_the_wall_clock() {
        let (_t, paths) = root();
        let now = unix_now();
        let (task, clock, socket, _stop) = start(&paths, now, now + 3600).await;
        assert!(matches!(ask(&socket, Request::Status).await, Response::Status(_)));
        clock.now.store(now + 3601, Ordering::SeqCst);
        assert_eq!(refused(&ask(&socket, Request::Status).await), "expired");
        // Ended by that request: the agent's own next look at the clock is `EXPIRY_CHECK` after its first.
        let out = tokio::time::timeout(EXPIRY_CHECK / 2, task).await.expect("the request ends serve").unwrap();
        assert_eq!(out.end, End::Expired);
        assert!(!socket.exists(), "the socket is gone");
        // The path replaced by another file meanwhile: left alone when the agent ends.
        let (task, _clock, socket, stop) = start(&paths, now, now + 3600).await;
        std::fs::remove_file(&socket).unwrap();
        std::fs::write(&socket, "someone else's").unwrap();
        assert!(tokio::net::UnixStream::connect(&socket).await.is_err(), "nothing listens at a regular file");
        stop.send(()).unwrap();
        let out = tokio::time::timeout(MUST_HAPPEN, task).await.expect("serve ends").unwrap();
        assert_eq!(out.end, End::Stopped);
        assert_eq!(std::fs::read_to_string(&socket).unwrap(), "someone else's", "left alone");
    }
}
