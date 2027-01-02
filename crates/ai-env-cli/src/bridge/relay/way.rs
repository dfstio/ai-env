//! This Mac's way to a relay without a public address: one SSH connection through the bastion.
//!
//! `ai-env relay way serve` is one small program. Whoever needs it starts it ([`ready`], `ai-env relay way start`), and it
//! ends 10 minutes after the last connection: no launchd, no login item. It listens on two ports of 127.0.0.1 and passes
//! each connection through its SSH connection:
//!
//! | Port | Leads to the relay's | For |
//! |---|---|---|
//! | [`PORT`] | 8443 | the messenger |
//! | [`WORKER_PORT`] | 443 | a worker on this Mac |
//!
//! Any program of this Mac can connect there, as anybody could to a public port: inside is TLS to the relay's own
//! authority, with a token or a worker's key. Neither the bastion nor this program can read what passes.
//!
//! - SSH starts with the first connection, which waits for it, and ends after 4 minutes without one: the bastion would end it
//!   after 5. Where the bastion is comes from `state/infra.toml` at each start.
//! - After a failure no SSH starts for a while ([`SILENT`], [`REFUSED`]). Connections in that time are closed at once, and
//!   [`reason`] says why.
//! - Files, all of them this user's alone: `state/relay-way.lock`, held by the program for its life; `state/relay-way.json`
//!   ([`State`]); SSH's two sockets beside them; `way/id`, the key for the bastion.
use super::cli::{note, runtime, say, HINT};
use crate::bridge::config::Paths;
use crate::bridge::infra::{read_infra_state, write_atomic_mode};
use crate::bridge::registry::{ensure_private_dir, read_regular_file, remove_if_present};
use crate::bridge::sibling::{find_sibling, Sibling, INSTALL_HINT};
use crate::bridge::signals::{self, Stops};
use crate::bridge::vm::lock::{try_lock_exclusive, try_lock_shared, FlockGuard};
use crate::bridge::detach;
use crate::commands::{print_doctor, DoctorLine, Tag};
use crate::errors::{CliError, Result};
use crate::wire::redact::scrub;
use crate::wire::time::{rfc3339_utc, unix_now};
use ai_env_messenger::limits::PORT as MESSENGER;
use futures_util::FutureExt as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::process::{Child, ChildStderr, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};

#[cfg(test)]
mod stand_in;

/// The port of 127.0.0.1 that leads to the messenger; `relay.json` names it.
pub const PORT: u16 = 28443;
/// The one for a worker on this Mac. A server's tunnel has the same number.
pub const WORKER_PORT: u16 = 28444;
/// The relay's port for workers.
const WORKERS: u16 = 443;

const SSH: &str = "/usr/bin/ssh";
const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
/// The longest path of a Unix socket on macOS, without its final NUL.
const SOCKET_PATH_MAX: usize = 103;

/// The pauses in seconds after rounds in which no address answered, and when SSH ended by itself.
const SILENT: [u64; 5] = [2, 5, 10, 30, 60];
/// After a refused key: sshd's penalties last 10 minutes at most, so with these they never add up.
const REFUSED: [u64; 3] = [60, 300, 900];
/// An SSH connection that ended sooner was none: the pauses go on growing.
const STOOD: Duration = Duration::from_secs(30);
/// SSH may take 4 s to connect ([`ssh_args`]); one that has then not signed in either is given up.
const SIGN_IN: Duration = Duration::from_secs(10);
/// How long a connection waits for SSH: a little more than the 16 s of a whole round, a little less than the 20 s that the
/// messenger's client gives a connection.
const WAIT: Duration = Duration::from_secs(18);
/// SSH without a connection ends after this, the program after [`QUIET`].
const IDLE: Duration = Duration::from_secs(4 * 60);
const QUIET: Duration = Duration::from_secs(10 * 60);
/// The wall clock ran this far ahead of the steady one, which stops with the Mac: it slept, and so SSH is dead.
const SLEPT: Duration = Duration::from_secs(30);
/// After one side of a connection has ended, the other one has this long.
const LINGER: Duration = Duration::from_secs(30);
/// A relay that is there says something within this.
const MUTE: Duration = Duration::from_secs(5);
/// The most connections at once.
const CONNECTIONS: usize = 64;
/// How often this looks whether SSH has made its sockets.
const LOOK: Duration = Duration::from_millis(25);
/// How long [`ready`] waits for the program.
const START_WAIT: Duration = Duration::from_secs(3);
const STOP_WAIT: Duration = Duration::from_secs(10);

const KEY_CURE: &str = "ai-env relay way key";

/// The files, below the bridge's folder.
#[derive(Debug, Clone)]
struct Files(PathBuf);

impl Files {
    fn here() -> std::result::Result<Files, String> {
        let root = Paths::resolve().map_err(|e| e.to_string())?.root;
        std::path::absolute(root).map(Files).map_err(|e| e.to_string())
    }

    fn state_dir(&self) -> PathBuf {
        self.0.join("state")
    }

    fn state(&self) -> PathBuf {
        self.state_dir().join("relay-way.json")
    }

    fn lock(&self) -> PathBuf {
        self.state_dir().join("relay-way.lock")
    }

    /// SSH's sockets: the messenger's, then the workers'.
    fn sockets(&self) -> [PathBuf; 2] {
        ["relay-way.sock", "relay-way-worker.sock"].map(|name| self.state_dir().join(name))
    }

    fn key(&self) -> PathBuf {
        self.0.join("way").join("id")
    }

    /// Whether the program runs. Looking takes the lock for a moment, shared: [`Files::hold`] knows that.
    fn held(&self) -> std::result::Result<bool, String> {
        try_lock_shared(&self.lock()).map(|guard| guard.is_none()).map_err(|e| e.to_string())
    }

    /// The lock, for the program's life; none when another program has it.
    fn hold(&self) -> std::result::Result<Option<FlockGuard>, String> {
        loop {
            if let Some(guard) = try_lock_exclusive(&self.lock()).map_err(|e| e.to_string())? {
                return Ok(Some(guard));
            }
            if self.held()? {
                return Ok(None);
            }
            // Only somebody who looked.
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

// ---- the bastion --------------------------------------------------------------------------------

/// One try to reach the bastion: at one address and port, with one key, for the relay's two ports and nothing else. Its
/// fields are private and [`Way::all`] alone makes one, from the bastion in `state/infra.toml`: see [`ssh_args`].
struct Way {
    at: SocketAddr,
    user: String,
    relay: Ipv6Addr,
    key: PathBuf,
    sockets: [PathBuf; 2],
}

/// The bastion as `state/infra.toml` has it.
struct Bastion {
    addresses: [IpAddr; 2],
    port: u16,
    user: String,
    relay: Ipv6Addr,
}

impl Bastion {
    /// Its words, or why there is none for this Mac.
    fn read(files: &Files) -> std::result::Result<Bastion, String> {
        let paths = Paths::from_root_and_env(files.0.clone(), None);
        let file = paths.infra_state();
        let state = read_infra_state(&paths).map_err(|e| e.to_string())?.ok_or_else(|| format!("{} not found: {HINT}", file.display()))?;
        let entrances = state.relay_entrances.as_deref().unwrap_or("public");
        if !is_private(entrances) {
            return Err(format!("the relay is still the one with a public address (relay_entrances is {entrances:?} in {}): no tunnel leads to it", file.display()));
        }
        fn want<T: std::str::FromStr>(file: &Path, name: &str, value: Option<&String>) -> std::result::Result<T, String> {
            let value = value.map(|v| v.trim()).filter(|v| !v.is_empty()).ok_or_else(|| format!("{} has no {name}: without a bastion only MicroVMs reach the relay. If the stack has one: {HINT}", file.display()))?;
            value.parse().map_err(|_| format!("{}: {name} is {value:?}: {HINT}", file.display()))
        }
        let v4: Ipv4Addr = want(&file, "bastion_ipv4", state.bastion_ipv4.as_ref())?;
        let v6: Ipv6Addr = want(&file, "bastion_ipv6", state.bastion_ipv6.as_ref())?;
        let port: u16 = want(&file, "bastion_port", state.bastion_port.as_ref())?;
        let user: String = want(&file, "bastion_user", state.bastion_user.as_ref())?;
        let relay: Ipv6Addr = want(&file, "relay_address", state.relay_address.as_ref())?;
        // It becomes an argument of ssh.
        if port == 0 || !(user.starts_with(|c: char| c.is_ascii_lowercase()) && user.len() <= 32 && user.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))) {
            return Err(format!("{}: bastion_port {port} or bastion_user {user:?} is none: {HINT}", file.display()));
        }
        Ok(Bastion { addresses: [v4.into(), v6.into()], port, user, relay })
    }

    /// Where it is tried, in this order: the port for listed networks, then 443, which a passkey window opens.
    fn places(&self) -> Vec<SocketAddr> {
        let ports = if self.port == 443 { vec![443] } else { vec![self.port, 443] };
        ports.into_iter().flat_map(|port| self.addresses.map(|ip| SocketAddr::new(ip, port))).collect()
    }
}

/// Whether a stack with these `relay_entrances` has the new relay, which has no public address.
pub(crate) fn is_private(entrances: &str) -> bool {
    matches!(entrances, "both" | "moved" | "private" | "done")
}

impl Way {
    /// The tries of one round.
    fn all(files: &Files) -> std::result::Result<Vec<Way>, String> {
        let bastion = Bastion::read(files)?;
        let (key, sockets) = (files.key(), files.sockets());
        for path in sockets.iter().chain([&key]) {
            // ssh reads `%`, `$`, `:`, quotes and spaces of a path as something else.
            let text = path.to_str().filter(|text| text.starts_with('/') && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._+@,-".contains(&b)));
            let text = text.ok_or_else(|| format!("{}: ssh cannot take this path: set AI_ENV_BRIDGE_DIR to a folder with plain letters, digits and ._+@,- alone in its path", path.display()))?;
            if path != &key && text.len() > SOCKET_PATH_MAX {
                return Err(format!("{text} is {} bytes, over the {SOCKET_PATH_MAX} that the path of a socket may have: set AI_ENV_BRIDGE_DIR to a shorter folder", text.len()));
            }
        }
        // Without its file ssh would go on, and say only that the bastion refused.
        if !std::fs::symlink_metadata(&key).is_ok_and(|m| m.is_file()) {
            return Err(format!("this Mac has no key for the bastion ({}): {KEY_CURE}", key.display()));
        }
        Ok(bastion.places().into_iter().map(|at| Way { at, user: bastion.user.clone(), relay: bastion.relay, key: key.clone(), sockets: sockets.clone() }).collect())
    }
}

/// Everything that ssh is told, and nothing of it in a configuration file.
///
/// It does not check the bastion's host key. That is right for this bastion alone: it makes a new key at each start, and
/// inside is TLS to the relay's own authority, so a wrong bastion can refuse and cut, and nothing else. It must not spread:
/// a [`Way`] is made from the bastion of `state/infra.toml` alone, a test compares this list word for word, and `make lint`
/// allows the option in this file alone.
///
/// The key is given as `-o IdentityFile=`, never as `-i`: with `-i` and a missing file ssh warns and takes the owner's own
/// keys.
fn ssh_args(way: &Way) -> Vec<String> {
    let mut args: Vec<String> = ["-F", "/dev/null", "-N", "-T", "-p"].map(String::from).into();
    args.extend([way.at.port().to_string(), "-l".to_string(), way.user.clone(), "-o".to_string(), format!("IdentityFile={}", way.key.display())]);
    for (socket, port) in way.sockets.iter().zip([MESSENGER, WORKERS]) {
        args.extend(["-L".to_string(), format!("{}:[{}]:{port}", socket.display(), way.relay)]);
    }
    for option in [
        "KexAlgorithms=mlkem768x25519-sha256",
        "HostKeyAlgorithms=ssh-ed25519",
        "PubkeyAcceptedAlgorithms=ssh-ed25519",
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
        "GlobalKnownHostsFile=/dev/null",
        "UpdateHostKeys=no",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "PreferredAuthentications=publickey",
        "BatchMode=yes",
        "ForwardAgent=no",
        "ExitOnForwardFailure=yes",
        "StreamLocalBindUnlink=yes",
        "StreamLocalBindMask=0177",
        "ControlMaster=no",
        "ControlPath=none",
        "ConnectTimeout=4",
        "ConnectionAttempts=1",
        "ServerAliveInterval=15",
        "ServerAliveCountMax=3",
        "LogLevel=ERROR",
    ] {
        args.extend(["-o".to_string(), option.to_string()]);
    }
    args.push(way.at.ip().to_string());
    args
}

/// Why nothing passes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Trouble {
    /// No address of the bastion answered, or SSH ended; ssh's last line.
    Silent(String),
    Refused,
    NoRelay,
    /// Something on this Mac: its text.
    Here(String),
}

impl Trouble {
    /// What ssh said before it ended.
    fn of(said: &str) -> Trouble {
        // One line, not long, nothing that a terminal obeys: some of it can come from the other side.
        let clean = |line: &str| scrub(&line.trim().chars().map(|c| if c.is_control() { ' ' } else { c }).take(200).collect::<String>()).into_owned();
        // Its options, its key's file, its sockets, or no key exchange in common with the bastion.
        const HERE: [&str; 6] = ["command-line", "unknown option", "Load key", "unix_listener", "Could not request local forwarding", "Unable to negotiate"];
        if let Some(line) = said.lines().find(|line| HERE.iter().any(|word| line.contains(word))) {
            return Trouble::Here(format!("{SSH} on this Mac cannot make the tunnel: {}", clean(line)));
        }
        if said.contains("Permission denied (") || said.contains("Too many authentication failures") {
            return Trouble::Refused;
        }
        Trouble::Silent(clean(said.lines().rfind(|line| !line.trim().is_empty()).unwrap_or("ssh ended without a word")))
    }

    /// For a person; `next`: seconds until the next try.
    fn text(&self, next: Option<u64>) -> String {
        match self {
            Trouble::Silent(_) => {
                let next = next.filter(|s| *s > 0).map_or_else(String::new, |s| format!(" Next try in {s} seconds."));
                format!("The bastion does not answer from this network. At home: does it run? Elsewhere: open it with your passkey, for 1 to 4 hours.{next}")
            }
            Trouble::Refused => "The bastion refuses this Mac's key. Either its release with this key does not run yet, or this network is not the one listed for the Mac.".to_string(),
            Trouble::NoRelay => "The bastion is there, the relay is not, or its messenger is off: ai-env relay status.".to_string(),
            Trouble::Here(text) => text.clone(),
        }
    }
}

// ---- the program --------------------------------------------------------------------------------

/// The two clocks: the steady one stops while the Mac sleeps, the wall clock does not.
trait Clock: Send + Sync {
    fn steady(&self) -> Duration;
    fn wall(&self) -> Duration;
}

struct RealClock(Instant);

impl Clock for RealClock {
    fn steady(&self) -> Duration {
        self.0.elapsed()
    }

    fn wall(&self) -> Duration {
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default()
    }
}

/// What a test has of its own.
#[derive(Clone)]
struct Kit {
    ssh: PathBuf,
    clock: Arc<dyn Clock>,
    /// How often the program looks at the clocks.
    tick: Duration,
}

/// `AI_ENV_BRIDGE_LAB_WAY="SSH PORT PORT"`: a stand-in for ssh and other ports, since two tests cannot have the same.
#[cfg(debug_assertions)]
fn lab() -> Option<(PathBuf, [u16; 2])> {
    let text = std::env::var("AI_ENV_BRIDGE_LAB_WAY").ok()?;
    let mut words = text.split(' ');
    Some((words.next()?.into(), [words.next()?.parse().ok()?, words.next()?.parse().ok()?]))
}

/// Release builds: no knob.
#[cfg(not(debug_assertions))]
fn lab() -> Option<(PathBuf, [u16; 2])> {
    None
}

fn ports() -> [u16; 2] {
    lab().map_or([PORT, WORKER_PORT], |(_, ports)| ports)
}

/// How long to wait for the program; a test's Mac may be busy.
fn start_wait() -> Duration {
    if lab().is_some() { START_WAIT * 30 } else { START_WAIT }
}

/// What ssh writes on stderr: its first 4 KiB, while everything is read.
struct Said {
    text: Arc<Mutex<Vec<u8>>>,
    reader: JoinHandle<()>,
}

impl Said {
    fn by(mut stderr: ChildStderr) -> Said {
        let text = Arc::new(Mutex::new(Vec::new()));
        let reader = tokio::spawn({
            let text = text.clone();
            async move {
                let mut piece = [0u8; 1024];
                while let Ok(n @ 1..) = stderr.read(&mut piece).await {
                    let mut text = text.lock().unwrap_or_else(PoisonError::into_inner);
                    let room = 4096usize.saturating_sub(text.len());
                    text.extend_from_slice(&piece[..n.min(room)]);
                }
            }
        });
        Said { text, reader }
    }

    /// All of it, once ssh has ended.
    async fn whole(mut self) -> String {
        let _ = timeout(Duration::from_secs(1), &mut self.reader).await;
        String::from_utf8_lossy(&self.text.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

/// An SSH connection that stands. It ends when this is dropped.
struct Ssh {
    child: Child,
    said: Option<Said>,
    at: SocketAddr,
    since: Duration,
}

/// Starts ssh and waits until it has made its two sockets, which it does once the bastion has let it in.
async fn connect(way: &Way, kit: &Kit) -> std::result::Result<Ssh, Trouble> {
    for socket in &way.sockets {
        remove_if_present(socket).map_err(|e| Trouble::Here(e.to_string()))?;
    }
    let mut ssh = Command::new(&kit.ssh);
    ssh.args(ssh_args(way)).env_clear().env("PATH", "/usr/bin:/bin").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = ssh.spawn().map_err(|e| Trouble::Here(format!("cannot start {}: {e}", kit.ssh.display())))?;
    let mut said = child.stderr.take().map(Said::by);
    let began = kit.clock.steady();
    loop {
        tokio::select! {
            _ = child.wait() => {
                let said = match said.take() { Some(said) => said.whole().await, None => String::new() };
                return Err(Trouble::of(&said));
            }
            () = sleep(LOOK) => {
                if way.sockets.iter().all(|s| std::fs::symlink_metadata(s).is_ok_and(|m| m.file_type().is_socket())) {
                    return Ok(Ssh { child, said, at: way.at, since: kit.clock.steady() });
                }
                if kit.clock.steady().saturating_sub(began) >= SIGN_IN {
                    return Err(Trouble::Silent(format!("{} did not finish the sign-in within {} s", way.at, SIGN_IN.as_secs())));
                }
            }
        }
    }
}

/// A round: one try at each place, the one that answered last (`first`) before the others. A refused key ends it: the others
/// lead to the same sshd, which counts refusals.
async fn round(files: Files, kit: Kit, first: Option<SocketAddr>) -> std::result::Result<Ssh, (Trouble, Option<SocketAddr>)> {
    let mut ways = Way::all(&files).map_err(|why| (Trouble::Here(why), None))?;
    ways.sort_by_key(|way| Some(way.at) != first);
    let mut why = Trouble::Silent(String::new());
    for way in &ways {
        match connect(way, &kit).await {
            Ok(ssh) => return Ok(ssh),
            Err(silent @ Trouble::Silent(_)) => why = silent,
            Err(Trouble::Refused) => return Err((Trouble::Refused, Some(way.at))),
            Err(trouble) => return Err((trouble, None)),
        }
    }
    Err((why, None))
}

type Round = Pin<Box<dyn Future<Output = std::result::Result<Ssh, (Trouble, Option<SocketAddr>)>> + Send>>;

enum Phase {
    /// The next connection starts SSH.
    Down,
    Trying(Round),
    Up(Box<Ssh>),
    /// No SSH before this time of the steady clock.
    Paused(Duration),
}

/// What the waiting connections see of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Down,
    Trying,
    /// With the number of this SSH connection.
    Up(u64),
}

/// What a connection learned.
enum Heard {
    /// It waited in vain.
    Late,
    /// The relay said something, through this SSH connection.
    Relay(u64),
    /// Nothing came back from there.
    Nothing(u64),
}

enum Event {
    Came(TcpStream, usize),
    Tried(std::result::Result<Ssh, (Trouble, Option<SocketAddr>)>),
    /// SSH ended by itself.
    Ended,
    Heard(Heard),
    Tick,
}

impl Phase {
    async fn next(&mut self) -> Event {
        match self {
            Phase::Trying(round) => Event::Tried(round.as_mut().await),
            Phase::Up(ssh) => {
                let _ = ssh.child.wait().await;
                Event::Ended
            }
            Phase::Down | Phase::Paused(_) => std::future::pending().await,
        }
    }
}

/// `state/relay-way.json`, for [`ready`], [`reason`] and [`rows`].
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct State {
    v: u32,
    pid: u32,
    version: String,
    /// The program's file and which build it is ([`build_of`]).
    program: PathBuf,
    build: String,
    /// `down`, `trying`, `up` or `paused`.
    ssh: String,
    /// Since when, unix seconds.
    since: u64,
    /// Where the bastion answered.
    at: Option<SocketAddr>,
    /// Unix seconds.
    next_try: Option<u64>,
    /// The last trouble, when it began, and whether it is over.
    trouble: Option<Trouble>,
    trouble_at: u64,
    over: bool,
}

impl State {
    /// None when there is none, or none that this ai-env can read.
    fn load(files: &Files) -> Option<State> {
        serde_json::from_str(&read_regular_file(&files.state()).ok()??).ok()
    }

    /// Why nothing passes now.
    fn reason(&self, now: u64) -> Option<String> {
        self.trouble.as_ref().filter(|_| !self.over).map(|trouble| trouble.text(self.next_try.map(|at| at.saturating_sub(now))))
    }
}

/// How the program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Stopped,
    /// Nobody needed it any more.
    Quiet,
}

/// The program's one SSH connection and what it knows of it.
struct Line {
    files: Files,
    kit: Kit,
    phase: Phase,
    step: watch::Sender<Step>,
    /// How many SSH connections stood so far.
    ups: u64,
    /// Rounds in a row without an answer, and with a refused key.
    silent: usize,
    refused: usize,
    /// The last moment with a connection.
    used: Duration,
    /// Both clocks, when this last looked.
    seen: (Duration, Duration),
    told: State,
}

impl Line {
    fn new(files: Files, kit: Kit) -> Line {
        let (step, _) = watch::channel(Step::Down);
        let program = std::env::current_exe().unwrap_or_default();
        let told = State { v: 1, pid: std::process::id(), version: env!("CARGO_PKG_VERSION").to_string(), build: build_of(&program).unwrap_or_default(), program, ..State::default() };
        let (used, seen) = (kit.clock.steady(), (kit.clock.steady(), kit.clock.wall()));
        Line { files, kit, phase: Phase::Down, step, ups: 0, silent: 0, refused: 0, used, seen, told }
    }

    /// After every change: the waiting connections and the file.
    fn tell(&mut self, change: impl FnOnce(&mut State)) {
        let now = self.kit.clock.wall().as_secs();
        let (step, word, next_try) = match &self.phase {
            Phase::Down => (Step::Down, "down", None),
            Phase::Trying(_) => (Step::Trying, "trying", None),
            Phase::Up(_) => (Step::Up(self.ups), "up", None),
            Phase::Paused(until) => (Step::Down, "paused", Some(now + until.saturating_sub(self.kit.clock.steady()).as_secs())),
        };
        self.step.send_replace(step);
        let mut state = self.told.clone();
        if state.ssh != word {
            (state.ssh, state.since) = (word.to_string(), now);
        }
        state.next_try = next_try;
        change(&mut state);
        if state != self.told {
            self.told = state;
            // A file that cannot be written stops nobody's connection.
            if let Ok(text) = serde_json::to_string(&self.told) {
                let _ = write_atomic_mode(&self.files.state(), text.as_bytes(), 0o600);
            }
        }
    }

    fn begin(&mut self) {
        self.phase = Phase::Trying(Box::pin(round(self.files.clone(), self.kit.clone(), self.told.at)));
        self.tell(|_| {});
    }

    fn pause(&mut self, trouble: Trouble, seconds: u64) {
        self.phase = Phase::Paused(self.kit.clock.steady() + Duration::from_secs(seconds));
        self.trouble(trouble);
    }

    fn trouble(&mut self, trouble: Trouble) {
        let now = self.kit.clock.wall().as_secs();
        self.tell(|state| {
            if state.over || state.trouble.as_ref() != Some(&trouble) {
                state.trouble_at = now;
            }
            (state.trouble, state.over) = (Some(trouble), false);
        });
    }

    /// A round without an answer, or an SSH connection that is gone.
    fn silent(&mut self, trouble: Trouble) {
        let seconds = SILENT[self.silent.min(SILENT.len() - 1)];
        self.silent += 1;
        self.pause(trouble, seconds);
    }

    /// Before anything else: whether the Mac slept. Its SSH connection is dead then, and no pause of before counts. True when
    /// SSH starts anew for it.
    fn look(&mut self) -> bool {
        let now = (self.kit.clock.steady(), self.kit.clock.wall());
        let (steady, wall) = (now.0.saturating_sub(self.seen.0), now.1.saturating_sub(self.seen.1));
        self.seen = now;
        if wall < steady + SLEPT {
            return false;
        }
        (self.silent, self.refused) = (0, 0);
        match self.phase {
            Phase::Trying(_) | Phase::Up(_) => {
                self.begin();
                return true;
            }
            Phase::Paused(_) => {
                self.phase = Phase::Down;
                self.tell(|_| {});
            }
            Phase::Down => {}
        }
        false
    }

    /// Whether a connection that came now may wait; with it SSH starts.
    fn takes(&mut self) -> bool {
        let now = self.kit.clock.steady();
        self.used = now;
        match self.phase {
            Phase::Paused(until) if now < until => return false,
            Phase::Paused(_) | Phase::Down => self.begin(),
            Phase::Trying(_) | Phase::Up(_) => {}
        }
        true
    }

    fn tried(&mut self, tried: std::result::Result<Ssh, (Trouble, Option<SocketAddr>)>) {
        match tried {
            Ok(ssh) => {
                let at = ssh.at;
                self.phase = Phase::Up(Box::new(ssh));
                self.ups += 1;
                self.refused = 0;
                self.tell(|state| (state.at, state.over) = (Some(at), true));
            }
            Err((Trouble::Refused, at)) => {
                let seconds = REFUSED[self.refused.min(REFUSED.len() - 1)];
                (self.refused, self.silent) = (self.refused + 1, 0);
                self.told.at = at;
                self.pause(Trouble::Refused, seconds);
            }
            Err((trouble, _)) => self.silent(trouble),
        }
    }

    async fn ended(&mut self) {
        let Phase::Up(ssh) = &mut self.phase else { return };
        if self.kit.clock.steady().saturating_sub(ssh.since) >= STOOD {
            self.silent = 0;
        }
        let said = match ssh.said.take() { Some(said) => said.whole().await, None => String::new() };
        self.silent(Trouble::Silent(match Trouble::of(&said) { Trouble::Silent(line) => line, _ => "SSH ended".to_string() }));
    }

    fn heard(&mut self, heard: Heard) {
        match (heard, &self.phase) {
            (Heard::Late, Phase::Trying(_)) if self.told.trouble.is_none() || self.told.over => self.trouble(Trouble::Silent(String::new())),
            (Heard::Nothing(n), Phase::Up(_)) if n == self.ups => self.trouble(Trouble::NoRelay),
            (Heard::Relay(n), Phase::Up(_)) if n == self.ups => self.tell(|state| state.over = true),
            _ => {}
        }
    }

    /// With no connection open: SSH ends after [`IDLE`], and after [`QUIET`] so does the program, which this answers.
    fn rests(&mut self) -> bool {
        let unused = self.kit.clock.steady().saturating_sub(self.used);
        if unused >= IDLE && matches!(self.phase, Phase::Up(_)) {
            self.phase = Phase::Down;
            self.tell(|_| {});
        }
        unused >= QUIET
    }
}

/// The program between its start and its end.
async fn run(files: Files, kit: Kit, listeners: [TcpListener; 2], stop: impl Future<Output = ()>) -> End {
    let sockets = files.sockets();
    let mut line = Line::new(files, kit.clone());
    let (heard_tx, mut heard) = mpsc::unbounded_channel();
    let mut open = JoinSet::new();
    line.tell(|_| {});
    tokio::pin!(stop);
    let [messenger, workers] = &listeners;
    loop {
        let event = tokio::select! {
            stream = accept(messenger) => Event::Came(stream, 0),
            stream = accept(workers) => Event::Came(stream, 1),
            event = line.phase.next() => event,
            Some(heard) = heard.recv() => Event::Heard(heard),
            Some(_) = open.join_next() => {
                line.used = kit.clock.steady();
                continue;
            }
            () = sleep(kit.tick) => Event::Tick,
            () = &mut stop => return End::Stopped,
        };
        let anew = line.look();
        match event {
            Event::Came(stream, which) => {
                // One that is not taken is closed here.
                if line.takes() && open.len() < CONNECTIONS {
                    open.spawn(pass(stream, sockets[which].clone(), line.step.subscribe(), kit.clone(), heard_tx.clone()));
                }
            }
            // What came of an SSH connection from before the sleep.
            Event::Tried(_) | Event::Ended if anew => {}
            Event::Tried(tried) => line.tried(tried),
            Event::Ended => line.ended().await,
            Event::Heard(heard) => line.heard(heard),
            Event::Tick => {}
        }
        if open.is_empty() && line.rests() {
            return End::Quiet;
        }
    }
}

async fn accept(listener: &TcpListener) -> TcpStream {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => return stream,
            // Too many open files, say.
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Whether the caller of a connection has left.
fn left(local: &TcpStream) -> bool {
    local.ready(tokio::io::Interest::READABLE).now_or_never().is_some_and(|ready| ready.is_ok_and(|ready| ready.is_read_closed()))
}

/// One connection, from its start to its end.
async fn pass(mut local: TcpStream, socket: PathBuf, mut step: watch::Receiver<Step>, kit: Kit, heard: mpsc::UnboundedSender<Heard>) {
    let came = kit.clock.steady();
    let n = loop {
        let now = *step.borrow_and_update();
        match now {
            Step::Up(n) => break n,
            Step::Down => return,
            Step::Trying if left(&local) => return,
            Step::Trying if kit.clock.steady().saturating_sub(came) >= WAIT => {
                let _ = heard.send(Heard::Late);
                return;
            }
            Step::Trying => {}
        }
        tokio::select! {
            changed = step.changed() => if changed.is_err() { return },
            () = sleep(kit.tick) => {}
        }
    };
    if left(&local) {
        return;
    }
    let Some(mut far) = reach(&socket).await else { return };
    let _ = local.set_nodelay(true);
    let (sent, answered, began) = (AtomicBool::new(false), AtomicBool::new(false), kit.clock.steady());
    let ended_there = {
        let ((from_here, to_here), (from_there, to_there)) = (local.split(), far.split());
        let out = pump(from_here, to_there, || sent.store(true, Ordering::Relaxed));
        let back = pump(from_there, to_here, || {
            if !answered.swap(true, Ordering::Relaxed) {
                let _ = heard.send(Heard::Relay(n));
            }
        });
        tokio::pin!(out, back);
        // The end of one side reaches the other one, which may still have something to say.
        tokio::select! {
            () = &mut back => {
                let _ = timeout(LINGER, out).await;
                true
            }
            () = &mut out => {
                let _ = timeout(LINGER, back).await;
                false
            }
        }
    };
    if sent.into_inner() && !answered.into_inner() && (ended_there || kit.clock.steady().saturating_sub(began) >= MUTE) {
        let _ = heard.send(Heard::Nothing(n));
    }
}

/// SSH's socket. It has made the file a moment before it listens there.
async fn reach(socket: &Path) -> Option<UnixStream> {
    for _ in 0..40 {
        match UnixStream::connect(socket).await {
            Ok(stream) => return Some(stream),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => sleep(LOOK).await,
            Err(_) => return None,
        }
    }
    None
}

/// Passes bytes on until `from` ends, and then says so to `to`.
async fn pump(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin, moved: impl Fn()) {
    let mut piece = vec![0u8; 16_384];
    while let Ok(n @ 1..) = from.read(&mut piece).await {
        moved();
        if to.write_all(&piece[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

/// Why there is no way to the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoWay {
    pub why: String,
    /// It stays so until somebody changes something: a setting, the key, the program that has the port. To ask again is no help.
    pub lasting: bool,
}

impl NoWay {
    fn lasting(why: String) -> NoWay {
        NoWay { why, lasting: true }
    }
}

/// What may pass.
impl From<String> for NoWay {
    fn from(why: String) -> NoWay {
        NoWay { why, lasting: false }
    }
}

/// What the owner does about a port that another program has.
fn taken(port: u16) -> String {
    format!("another program has port {port} of 127.0.0.1, which the tunnel to the relay needs. This shows which one: lsof -nP -iTCP:{port} -sTCP:LISTEN")
}

/// `ai-env relay way serve`: the program itself.
fn cmd_serve() -> Result<()> {
    let files = Files::here().map_err(CliError::Msg)?;
    signals::note_dispositions();
    let Some(held) = files.hold().map_err(CliError::Msg)? else {
        note("the tunnel's program runs already");
        return Ok(());
    };
    // What another one left: from here on its pid may be anybody's.
    remove_if_present(&files.state())?;
    let ended = runtime()?.block_on(async {
        let mut stops = Stops::take()?;
        let [messenger, workers] = ports();
        let listen = async |port: u16| TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.map_err(|e| CliError::Msg(if e.kind() == std::io::ErrorKind::AddrInUse { taken(port) } else { format!("cannot listen on port {port} of 127.0.0.1: {e}") }));
        let listeners = [listen(messenger).await?, listen(workers).await?];
        let kit = Kit { ssh: lab().map_or_else(|| SSH.into(), |(ssh, _)| ssh), clock: Arc::new(RealClock(Instant::now())), tick: Duration::from_secs(1) };
        Ok(run(files.clone(), kit, listeners, async move {
            stops.next().await;
        })
        .await)
    });
    // ssh goes with the runtime, its sockets and the file before the lock.
    for path in files.sockets().iter().chain([&files.state()]) {
        remove_if_present(path)?;
    }
    drop(held);
    ended.map(|end| note(match end { End::Stopped => "the tunnel's program was stopped", End::Quiet => "the tunnel's program ended: nobody needed it for 10 minutes" }))
}

// ---- its start and its end ----------------------------------------------------------------------

/// The `ai-env` that runs the program: this one, or the one beside the wrapper that this is.
fn program() -> std::result::Result<PathBuf, String> {
    let here = std::env::current_exe().map_err(|e| format!("cannot find this program's own path: {e}"))?;
    if here.file_name().is_some_and(|name| name == "ai-env") {
        return Ok(here);
    }
    match find_sibling("ai-env") {
        Sibling::Next(path) | Sibling::PathOnly(path) => std::path::absolute(path).map_err(|e| e.to_string()),
        Sibling::Missing => Err(format!("there is no ai-env beside this program: {INSTALL_HINT}")),
    }
}

/// Which build a program's file is: another one at the same place differs, also when its version does not.
fn build_of(program: &Path) -> Option<String> {
    let meta = std::fs::metadata(program).ok()?;
    Some(format!("{}-{}.{:09}", meta.len(), meta.mtime(), meta.mtime_nsec()))
}

/// Whether the running program is to make room for this ai-env: its version is older, or its file is another build now. A newer
/// one stays, so that two versions never take turns.
fn outdated(running: &State, program: &Path, version: &str) -> bool {
    let numbers = |version: &str| version.split('.').map(|part| part.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    numbers(&running.version) < numbers(version) || (running.program == program && build_of(program).is_some_and(|build| build != running.build))
}

fn answers(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), Duration::from_secs(1)).is_ok()
}

/// The program runs, started now if need be; what it says of itself.
fn start(files: &Files) -> std::result::Result<State, NoWay> {
    let program = program().map_err(NoWay::lasting)?;
    let (mut began, wait) = (Instant::now(), start_wait());
    let mut started = false;
    loop {
        if files.held()? {
            match State::load(files) {
                Some(running) if !outdated(&running, &program, env!("CARGO_PKG_VERSION")) => return Ok(running),
                Some(running) => {
                    end(files, running.pid)?;
                    // The next one has the whole time for its own start.
                    (started, began) = (false, Instant::now());
                    continue;
                }
                // It starts just now.
                None => {}
            }
        } else if !started {
            Way::all(files).map_err(NoWay::lasting)?;
            for port in ports() {
                // Not ours if nobody has the lock, also not since a moment ago.
                if answers(port) && !files.held()? {
                    return Err(NoWay::lasting(taken(port)));
                }
            }
            let mut env = detach::env();
            detach::set_var(&mut env, "AI_ENV_BRIDGE_DIR", files.0.as_os_str()).map_err(|e| e.to_string())?;
            detach::spawn(&program, &["relay".as_ref(), "way".as_ref(), "serve".as_ref()], &env, detach::Out::Null, true).map_err(|e| format!("cannot start the tunnel's program: {e}"))?;
            started = true;
        }
        if began.elapsed() >= wait {
            return Err(format!("the tunnel's program did not start within {} s. This shows why: ai-env relay way serve", wait.as_secs()).into());
        }
        std::thread::sleep(LOOK);
    }
}

/// Ends the program with this pid, which has the lock now.
fn end(files: &Files, pid: u32) -> std::result::Result<(), String> {
    let began = Instant::now();
    if let Some(pid) = libc::pid_t::try_from(pid).ok().filter(|pid| *pid > 1) {
        // SAFETY: kill(2) of the program that holds the lock and wrote this pid.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    while files.held()? && State::load(files).is_none_or(|now| now.pid == pid) {
        if began.elapsed() >= STOP_WAIT {
            return Err(format!("the tunnel's program (pid {pid}) did not end within {} s", STOP_WAIT.as_secs()));
        }
        std::thread::sleep(LOOK);
    }
    Ok(())
}

/// Before a connection to 127.0.0.1:[`PORT`]: the program runs, started now if need be, or why it cannot. It blocks for some
/// microseconds when the program runs and for 3 s at most when it starts, after up to 10 s in which an older one ends, so async
/// code calls it in `spawn_blocking`. It is for a `relay.json` that names this port: a relay with an address of its own needs
/// no tunnel.
pub fn ready() -> std::result::Result<(), NoWay> {
    start(&Files::here()?).map(|_| ())
}

/// Why connections through the tunnel fail now, in place of "connection refused": none when the program knows of nothing.
#[must_use]
pub fn reason() -> Option<String> {
    let files = Files::here().ok()?;
    files.held().ok().filter(|held| *held).and_then(|_| State::load(&files))?.reason(unix_now())
}

// ---- the commands -------------------------------------------------------------------------------

/// `ai-env relay way …`.
#[derive(Debug, clap::Subcommand)]
pub enum WayCmd {
    /// Make this Mac's key for the bastion, once, and print its public line for the bastion's configuration (no Touch ID, no AWS call)
    Key,
    /// Start the tunnel's program unless it runs: 127.0.0.1:28443 leads to the messenger, 127.0.0.1:28444 to the relay's port for workers. The messenger starts it by itself; a worker on this Mac needs this once
    Start,
    /// Stop the tunnel's program: the connections through it end
    Stop,
    /// The tunnel: its key, the bastion's settings, SSH and the last trouble (no AWS call)
    Status,
    /// The program that `start` starts
    #[command(hide = true)]
    Serve,
}

pub fn main(cmd: &WayCmd) -> Result<()> {
    let files = Files::here().map_err(CliError::Msg)?;
    match cmd {
        WayCmd::Key => {
            let line = make_key(&files)?;
            note("this Mac's key for the bastion: it belongs into the group of the relay's servers there, with this Mac's network");
            say(&line);
            Ok(())
        }
        WayCmd::Start => {
            let running = start(&files).map_err(|no| CliError::Msg(no.why))?;
            let [messenger, workers] = ports();
            say(&format!("the tunnel's program runs (pid {}): 127.0.0.1:{messenger} leads to the messenger, 127.0.0.1:{workers} to the relay's port for workers (server name {}). It ends 10 minutes after the last connection", running.pid, ai_env_worker::certs::RELAY_DNS));
            Ok(())
        }
        WayCmd::Stop => {
            match State::load(&files).filter(|_| files.held().unwrap_or(false)) {
                Some(running) => {
                    end(&files, running.pid).map_err(CliError::Msg)?;
                    say(&format!("the tunnel's program was stopped (pid {})", running.pid));
                }
                None => say("the tunnel's program does not run"),
            }
            Ok(())
        }
        WayCmd::Status => {
            let rows = status(&files, unix_now());
            print_doctor("tunnel to the relay:", &rows)?;
            if rows.iter().any(DoctorLine::is_no) { Err(CliError::Exit(1)) } else { Ok(()) }
        }
        WayCmd::Serve => cmd_serve(),
    }
}

fn ssh_keygen(args: &[&str], key: &Path) -> Result<String> {
    let out = std::process::Command::new(SSH_KEYGEN).args(args).arg("-f").arg(key).env_clear().stdin(Stdio::null()).output().map_err(|e| CliError::Msg(format!("cannot run {SSH_KEYGEN}: {e}")))?;
    if !out.status.success() {
        return Err(CliError::Msg(format!("{SSH_KEYGEN} on {}: {}", key.display(), String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The key's public line; the key is made when there is none and never written over. Nobody is asked for a touch, because the
/// listeners connect again at night: it opens two ports of the relay, from the networks that the bastion lists or lets in.
fn make_key(files: &Files) -> Result<String> {
    let key = files.key();
    if std::fs::symlink_metadata(&key).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        ensure_private_dir(&files.0.join("way"))?;
        let new = key.with_file_name(format!("id.{}.new", std::process::id()));
        let made = [new.clone(), new.with_extension("new.pub")];
        for file in &made {
            remove_if_present(file)?;
        }
        ssh_keygen(&["-q", "-t", "ed25519", "-N", "", "-C", "ai-env-way"], &new)?;
        // A link and no rename: that would take the place of a key that another run made meanwhile.
        if let Err(e) = std::fs::hard_link(&new, &key) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(CliError::Msg(format!("cannot write {}: {e}", key.display())));
            }
        }
        for file in &made {
            remove_if_present(file)?;
        }
    }
    let line = ssh_keygen(&["-y"], &key)?;
    if !line.starts_with("ssh-ed25519 ") || line.lines().count() != 1 {
        return Err(CliError::Msg(format!("{} is no ed25519 key: move it away, then {KEY_CURE}", key.display())));
    }
    write_atomic_mode(&key.with_extension("pub"), format!("{line}\n").as_bytes(), 0o600)?;
    Ok(line)
}

/// The tunnel's rows for the doctor and `ai-env relay status`; none on a Mac that has no tunnel and needs none.
#[must_use]
pub fn rows() -> Vec<DoctorLine> {
    let Ok(files) = Files::here() else { return Vec::new() };
    let state = read_infra_state(&Paths::from_root_and_env(files.0.clone(), None)).ok().flatten().unwrap_or_default();
    if state.bastion_ipv4.is_none() && !files.key().exists() {
        return Vec::new();
    }
    status(&files, unix_now())
}

/// One row for each of the key, the settings, SSH and the last trouble.
fn status(files: &Files, now: u64) -> Vec<DoctorLine> {
    let row = |tag: Tag, text: String| DoctorLine::row(tag, format!("tunnel: {text}"));
    // Before the new relay is there, nothing needs the tunnel.
    let needed = read_infra_state(&Paths::from_root_and_env(files.0.clone(), None)).ok().flatten().and_then(|state| state.relay_entrances).is_some_and(|entrances| is_private(&entrances));
    let missing = if needed { Tag::No } else { Tag::Skip };
    let key = files.key();
    let mut rows = vec![if key.is_file() { row(Tag::Ok, format!("this Mac's key for the bastion is {}", key.display())) } else { row(missing, format!("this Mac has no key for the bastion  <- {KEY_CURE}")) }];
    rows.push(match Bastion::read(files) {
        Ok(bastion) => row(Tag::Ok, format!("the bastion is at {} as {}, the relay at {}", bastion.places().iter().map(ToString::to_string).collect::<Vec<_>>().join(", "), bastion.user, bastion.relay)),
        Err(why) => row(missing, why),
    });
    let state = State::load(files).filter(|_| files.held().unwrap_or(false));
    let Some(state) = state else {
        rows.push(row(Tag::Skip, "its program does not run: the messenger starts it, and for a worker on this Mac you do: ai-env relay way start".to_string()));
        rows.push(row(Tag::Skip, "no last trouble is known".to_string()));
        return rows;
    };
    let (since, at) = (rfc3339_utc(state.since), state.at.map_or_else(|| "the bastion".to_string(), |at| at.to_string()));
    rows.push(match (state.ssh.as_str(), state.next_try) {
        ("up", _) => row(Tag::Ok, format!("SSH is connected to {at} since {since} (pid {})", state.pid)),
        ("trying", _) => row(Tag::Skip, format!("SSH connects since {since} (pid {})", state.pid)),
        ("paused", Some(next)) if next > now => row(Tag::Warn, format!("SSH is not connected; next try in {} seconds at the earliest (pid {}). At once: ai-env relay way stop, then start", next - now, state.pid)),
        _ => row(Tag::Ok, format!("SSH is not connected: the next connection starts it (pid {})", state.pid)),
    });
    let detail = |trouble: &Trouble| match trouble {
        Trouble::Silent(said) if !said.is_empty() => format!(" (ssh: {said})"),
        _ => String::new(),
    };
    rows.push(match &state.trouble {
        None => row(Tag::Ok, "no trouble since its program started".to_string()),
        Some(trouble) if state.over => row(Tag::Ok, format!("the last trouble is over. It began {}: {}{}", rfc3339_utc(state.trouble_at), trouble.text(None), detail(trouble))),
        Some(trouble) => row(Tag::Warn, format!("since {}: {}{}", rfc3339_utc(state.trouble_at), trouble.text(None), detail(trouble))),
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::stand_in::ssh::{act, FakeSsh};
    use super::*;
    use crate::bridge::MUST_HAPPEN;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::AtomicU64;
    use tokio::sync::oneshot;

    const V4: &str = "192.0.2.1:8022";
    const V6: &str = "[2001:db8::1]:8022";
    const V4_443: &str = "192.0.2.1:443";
    const V6_443: &str = "[2001:db8::1]:443";
    const INFRA: &str = "relay_entrances = \"both\"\nrelay_address = \"2001:db8:1:2::20\"\nbastion_ipv4 = \"192.0.2.1\"\nbastion_ipv6 = \"2001:db8::1\"\nbastion_user = \"jump-relay\"\nbastion_port = \"8022\"\n";

    /// The stand-in itself, when `FakeSsh`'s script starts this program.
    #[test]
    fn stand_in_ssh() {
        act();
    }

    /// Two clocks that stand still until a test moves them, so that no test depends on how busy the Mac is.
    #[derive(Default)]
    struct TestClock {
        steady: AtomicU64,
        wall: AtomicU64,
    }

    impl TestClock {
        fn go(&self, seconds: u64) {
            self.steady.fetch_add(seconds, Ordering::SeqCst);
            self.wall.fetch_add(seconds, Ordering::SeqCst);
        }

        /// The Mac sleeps: the steady clock stops.
        fn sleep(&self, seconds: u64) {
            self.wall.fetch_add(seconds, Ordering::SeqCst);
        }
    }

    impl Clock for TestClock {
        fn steady(&self) -> Duration {
            Duration::from_secs(1_000 + self.steady.load(Ordering::SeqCst))
        }

        fn wall(&self) -> Duration {
            Duration::from_secs(1_800_000_000 + self.wall.load(Ordering::SeqCst))
        }
    }

    /// A Mac with its settings, a key's file and a stand-in for ssh.
    struct Mac {
        _dir: tempfile::TempDir,
        files: Files,
        ssh: FakeSsh,
        clock: Arc<TestClock>,
        kit: Kit,
    }

    impl Mac {
        fn new(plan: &[(&str, &str)]) -> Mac {
            // The path of a socket has to stay short.
            let dir = tempfile::Builder::new().prefix("aew").tempdir_in("/tmp").unwrap();
            let files = Files(dir.path().join("bridge"));
            for folder in [files.state_dir(), files.0.join("way")] {
                ensure_private_dir(&folder).unwrap();
            }
            std::fs::write(files.0.join("state/infra.toml"), INFRA).unwrap();
            std::fs::write(files.key(), "the stand-in reads none").unwrap();
            let ssh = FakeSsh::new(&dir.path().join("ssh"), "bridge::relay::way::tests::stand_in_ssh");
            ssh.plan(plan);
            let clock = Arc::new(TestClock::default());
            let kit = Kit { ssh: ssh.program(), clock: clock.clone(), tick: Duration::from_millis(5) };
            Mac { _dir: dir, files, ssh, clock, kit }
        }

        fn line(&self) -> Line {
            Line::new(self.files.clone(), self.kit.clone())
        }

        async fn serve(plan: &[(&str, &str)]) -> Served {
            let mac = Mac::new(plan);
            let listeners = [TcpListener::bind("127.0.0.1:0").await.unwrap(), TcpListener::bind("127.0.0.1:0").await.unwrap()];
            let ports = [listeners[0].local_addr().unwrap(), listeners[1].local_addr().unwrap()];
            let (stop, stopped) = oneshot::channel::<()>();
            let program = tokio::spawn(run(mac.files.clone(), mac.kit.clone(), listeners, async move {
                let _ = stopped.await;
            }));
            Served { mac, ports, program, _stop: stop }
        }
    }

    /// The program, in this one.
    struct Served {
        mac: Mac,
        ports: [SocketAddr; 2],
        program: JoinHandle<End>,
        _stop: oneshot::Sender<()>,
    }

    impl Served {
        /// A connection, of the messenger (0) or a worker (1), that has said `hello`.
        async fn dial(&self, which: usize) -> TcpStream {
            let mut stream = TcpStream::connect(self.ports[which]).await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            stream
        }

        /// What a connection hears: everything until its end, or until the relay has repeated the `hello`.
        async fn hears(stream: &mut TcpStream) -> String {
            let mut all = Vec::new();
            while !all.ends_with(b"hello") {
                if !matches!(timeout(MUST_HAPPEN, stream.read_buf(&mut all)).await.expect("neither an answer nor an end"), Ok(1..)) {
                    break;
                }
            }
            String::from_utf8(all).unwrap()
        }

        async fn call(&self, which: usize) -> String {
            Served::hears(&mut self.dial(which).await).await
        }

        async fn until(&self, what: &str, good: impl Fn(&State) -> bool) -> State {
            let began = Instant::now();
            loop {
                if let Some(state) = State::load(&self.mac.files).filter(|state| good(state)) {
                    return state;
                }
                assert!(began.elapsed() < MUST_HAPPEN, "{what}: {:?}", State::load(&self.mac.files));
                sleep(Duration::from_millis(5)).await;
            }
        }

        /// Moves the clock on, second by second, until `done`; how many it took.
        async fn seconds_until(&self, done: impl Fn() -> bool) -> u64 {
            let (began, mut seconds) = (Instant::now(), 0);
            while !done() {
                assert!(began.elapsed() < MUST_HAPPEN, "nothing after {seconds} s of the clock");
                self.mac.clock.go(1);
                seconds += 1;
                sleep(Duration::from_millis(5)).await;
            }
            seconds
        }

        fn starts(&self) -> Vec<String> {
            self.mac.ssh.starts()
        }
    }

    /// Word for word: whoever changes it reads why it may leave out the host key's check.
    #[test]
    fn ssh_is_told_exactly_this() {
        let mac = Mac::new(&[]);
        let root = mac.files.0.display().to_string();
        let ways = Way::all(&mac.files).unwrap();
        assert_eq!(ways.iter().map(|way| way.at.to_string()).collect::<Vec<_>>(), [V4, V6, V4_443, V6_443]);
        let told = format!(
            "-F /dev/null -N -T -p 8022 -l jump-relay -o IdentityFile={root}/way/id \
             -L {root}/state/relay-way.sock:[2001:db8:1:2::20]:8443 -L {root}/state/relay-way-worker.sock:[2001:db8:1:2::20]:443 \
             -o KexAlgorithms=mlkem768x25519-sha256 -o HostKeyAlgorithms=ssh-ed25519 -o PubkeyAcceptedAlgorithms=ssh-ed25519 \
             -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no \
             -o IdentitiesOnly=yes -o IdentityAgent=none -o PreferredAuthentications=publickey -o BatchMode=yes -o ForwardAgent=no \
             -o ExitOnForwardFailure=yes -o StreamLocalBindUnlink=yes -o StreamLocalBindMask=0177 -o ControlMaster=no -o ControlPath=none \
             -o ConnectTimeout=4 -o ConnectionAttempts=1 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o LogLevel=ERROR 192.0.2.1"
        );
        assert_eq!(ssh_args(&ways[0]), told.split(' ').collect::<Vec<_>>());
        assert_eq!(ssh_args(&ways[3]), told.replace("8022", "443").replace("LogLevel=ERROR 192.0.2.1", "LogLevel=ERROR 2001:db8::1").split(' ').collect::<Vec<_>>());
    }

    /// The real ssh reads the list as it is meant, also when the key's file is gone: no key of the owner takes its place.
    #[test]
    fn the_real_ssh_takes_the_list_and_no_other_key() {
        let known = std::process::Command::new(SSH).args(["-Q", "kex"]).output().is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains("mlkem768x25519-sha256"));
        if !known {
            eprintln!("skipped: {SSH} here is missing or older than OpenSSH 9.9");
            return;
        }
        let mac = Mac::new(&[]);
        let way = Way::all(&mac.files).unwrap().remove(0);
        std::fs::remove_file(&way.key).unwrap();
        let out = std::process::Command::new(SSH).arg("-G").args(ssh_args(&way)).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success() && out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
        let all = |name: &str| text.lines().filter_map(|line| line.strip_prefix(name)?.strip_prefix(' ')).collect::<Vec<_>>();
        assert_eq!(all("identityfile"), [way.key.to_str().unwrap()]);
        let [messenger, workers] = &way.sockets;
        assert_eq!(all("localforward"), [format!("{} [2001:db8:1:2::20]:8443", messenger.display()), format!("{} [2001:db8:1:2::20]:443", workers.display())]);
        for (name, value) in [("hostname", "192.0.2.1"), ("port", "8022"), ("user", "jump-relay"), ("identityagent", "none"), ("identitiesonly", "yes"), ("batchmode", "yes"), ("connecttimeout", "4"), ("forwardagent", "no"), ("controlmaster", "false"), ("kexalgorithms", "mlkem768x25519-sha256")] {
            assert_eq!(all(name), [value], "{name}");
        }
    }

    #[test]
    fn a_way_is_made_from_the_bastion_of_the_stack_alone() {
        let mac = Mac::new(&[]);
        let file = mac.files.0.join("state/infra.toml");
        for (change, says) in [
            (("\"both\"", "\"public\""), "still the one with a public address"),
            (("relay_entrances = \"both\"\n", ""), "still the one with a public address"),
            (("\"both\"", "\"soon\""), "still the one with a public address"),
            (("bastion_ipv4 = \"192.0.2.1\"\n", ""), "has no bastion_ipv4"),
            (("\"192.0.2.1\"", "\"example.org\""), "bastion_ipv4 is \"example.org\""),
            (("\"2001:db8::1\"", "\"192.0.2.2\""), "bastion_ipv6 is"),
            (("\"2001:db8:1:2::20\"", "\"\""), "has no relay_address"),
            (("\"8022\"", "\"0\""), "bastion_port 0"),
            (("\"jump-relay\"", "\"-oProxyCommand=x\""), "bastion_user"),
            (("\"jump-relay\"", "\"a b\""), "bastion_user"),
        ] {
            let text = INFRA.replace(change.0, change.1);
            assert_ne!(text, INFRA);
            std::fs::write(&file, text).unwrap();
            let why = Way::all(&mac.files).err().unwrap_or_default();
            assert!(why.contains(says), "{change:?}: {why}");
        }
        for entrances in ["both", "moved", "private", "done"] {
            std::fs::write(&file, INFRA.replace("both", entrances)).unwrap();
            assert_eq!(Way::all(&mac.files).unwrap().len(), 4, "{entrances}");
        }
        std::fs::write(&file, INFRA.replace("8022", "443")).unwrap();
        assert_eq!(Way::all(&mac.files).unwrap().iter().map(|way| way.at.to_string()).collect::<Vec<_>>(), [V4_443, V6_443]);
        std::fs::remove_file(mac.files.key()).unwrap();
        assert!(Way::all(&mac.files).err().unwrap().contains("ai-env relay way key"));
        // A path that ssh would read as something else, and one that is too long for a socket.
        for (folder, says) in [("a b", "ssh cannot take this path"), ("a%h", "ssh cannot take this path"), (&"x".repeat(90), "that the path of a socket may have")] {
            let files = Files(mac.files.0.join(folder));
            std::fs::create_dir_all(files.state_dir()).unwrap();
            std::fs::write(files.0.join("state/infra.toml"), INFRA).unwrap();
            let why = Way::all(&files).err().unwrap();
            assert!(why.contains(says), "{why}");
        }
    }

    #[tokio::test]
    async fn both_ports_lead_to_their_own_port_of_the_relay_through_one_ssh() {
        let served = Mac::serve(&[(V4, "open")]).await;
        // At once, while SSH is still to come.
        let (messenger, worker) = tokio::join!(served.call(0), served.call(1));
        assert_eq!((messenger.as_str(), worker.as_str()), ("relay 8443\nhello", "relay 443\nhello"));
        assert_eq!(served.call(0).await, "relay 8443\nhello");
        assert_eq!(served.starts(), [V4]);
        let state = served.until("up", |state| state.ssh == "up").await;
        assert_eq!((state.at.unwrap().to_string().as_str(), state.reason(0), state.pid), (V4, None, std::process::id()));
        for file in served.mac.files.sockets().iter().chain([&served.mac.files.state()]) {
            assert!(file.exists(), "{}", file.display());
        }
        assert_eq!(std::fs::metadata(served.mac.files.state()).unwrap().permissions().mode() & 0o777, 0o600);
    }

    /// The first try succeeds although some places do not answer, and the one that did is the first one next time.
    #[tokio::test]
    async fn a_place_that_does_not_answer_costs_no_try() {
        for (plan, starts) in [([(V6, "open")], vec![V4, V6]), ([(V4_443, "open")], vec![V4, V6, V4_443]), ([(V6_443, "open")], vec![V4, V6, V4_443, V6_443])] {
            let served = Mac::serve(&plan).await;
            assert_eq!(served.call(0).await, "relay 8443\nhello");
            assert_eq!(served.starts(), starts);
            served.mac.ssh.end();
            served.until("gone", |state| state.ssh == "paused").await;
            served.mac.clock.go(2);
            assert_eq!(served.call(1).await, "relay 443\nhello");
            assert_eq!(served.starts().last(), starts.last().map(|at| at.to_string()).as_ref());
            assert_eq!(served.starts().len(), starts.len() + 1);
        }
    }

    /// One that connects and then says nothing more.
    #[tokio::test]
    async fn an_ssh_that_does_not_come_up_is_given_up_for_the_next_place() {
        let served = Mac::serve(&[(V4, "hang"), (V6, "open")]).await;
        let mut stream = served.dial(0).await;
        while served.starts().is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
        served.until("trying", |state| state.ssh == "trying").await;
        sleep(Duration::from_millis(100)).await;
        assert_eq!(served.starts(), [V4]);
        served.mac.clock.go(SIGN_IN.as_secs());
        assert_eq!(Served::hears(&mut stream).await, "relay 8443\nhello");
        assert_eq!(served.starts(), [V4, V6]);
    }

    /// 18 s, then its end; SSH's start goes on for the next one.
    #[tokio::test]
    async fn a_connection_waits_for_18_s_and_not_longer() {
        let served = Mac::serve(&[(V4, "hang"), (V6, "hang"), (V4_443, "hang"), (V6_443, "hang")]).await;
        let mut stream = served.dial(0).await;
        while served.starts().is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
        // In steps that no place's own limit ends. The clock then stands at 18 s, where the second place still hangs.
        served.mac.clock.go(9);
        sleep(Duration::from_millis(50)).await;
        let mut one = [0u8; 1];
        assert!(timeout(Duration::from_millis(100), stream.read(&mut one)).await.is_err(), "closed too early");
        served.mac.clock.go(9);
        assert_eq!(Served::hears(&mut stream).await, "");
        let state = served.until("why", |state| state.trouble.is_some()).await;
        assert!(state.reason(0).unwrap().starts_with("The bastion does not answer from this network."), "{state:?}");
        assert_eq!(state.ssh, "trying");
        // The round goes on without anybody, to its end.
        served.seconds_until(|| State::load(&served.mac.files).unwrap().ssh == "paused").await;
        assert_eq!(served.starts(), [V4, V6, V4_443, V6_443]);
    }

    #[tokio::test]
    async fn ssh_goes_on_when_the_caller_leaves() {
        let served = Mac::serve(&[(V4, "hang"), (V6, "open")]).await;
        drop(served.dial(0).await);
        while served.starts().is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
        served.mac.clock.go(SIGN_IN.as_secs());
        served.until("up", |state| state.ssh == "up").await;
        assert_eq!(served.call(0).await, "relay 8443\nhello");
        assert_eq!(served.starts(), [V4, V6]);
    }

    /// Closed at once in a pause, without another start of ssh, and with the reason in the file.
    #[tokio::test]
    async fn a_refused_key_ends_the_round_and_pauses() {
        let served = Mac::serve(&[(V4, "refused"), (V6, "open")]).await;
        assert_eq!(served.call(0).await, "");
        assert_eq!(served.starts(), [V4], "the other places lead to the same sshd");
        let state = served.until("paused", |state| state.ssh == "paused").await;
        assert_eq!(state.next_try, Some(1_800_000_060));
        assert_eq!(state.reason(0).unwrap(), "The bastion refuses this Mac's key. Either its release with this key does not run yet, or this network is not the one listed for the Mac.");
        served.mac.clock.go(59);
        assert_eq!((served.call(0).await, served.call(1).await), (String::new(), String::new()));
        assert_eq!(served.starts().len(), 1);
        served.mac.ssh.plan(&[(V4, "open")]);
        served.mac.clock.go(1);
        assert_eq!(served.call(0).await, "relay 8443\nhello");
        assert!(served.until("over", |state| state.over).await.reason(0).is_none());
    }

    #[tokio::test]
    async fn when_ssh_ends_every_connection_ends_and_the_next_one_waits_2_s() {
        let served = Mac::serve(&[(V4, "open")]).await;
        let (mut messenger, mut worker) = (served.dial(0).await, served.dial(1).await);
        assert_eq!((Served::hears(&mut messenger).await.as_str(), Served::hears(&mut worker).await.as_str()), ("relay 8443\nhello", "relay 443\nhello"));
        served.mac.ssh.end();
        assert_eq!((Served::hears(&mut messenger).await, Served::hears(&mut worker).await), (String::new(), String::new()));
        let state = served.until("paused", |state| state.ssh == "paused").await;
        assert_eq!(state.next_try, Some(1_800_000_002));
        assert_eq!(state.reason(1_800_000_000).unwrap(), "The bastion does not answer from this network. At home: does it run? Elsewhere: open it with your passkey, for 1 to 4 hours. Next try in 2 seconds.");
        assert_eq!(state.trouble, Some(Trouble::Silent("Connection to 192.0.2.1 closed by remote host.".to_string())));
        assert_eq!(served.call(0).await, "");
        served.mac.clock.go(2);
        assert_eq!(served.call(0).await, "relay 8443\nhello");
        assert_eq!(served.starts(), [V4, V4]);
    }

    #[tokio::test]
    async fn after_a_sleep_ssh_starts_anew_at_once() {
        let served = Mac::serve(&[(V4, "open")]).await;
        let mut stream = served.dial(0).await;
        assert_eq!(Served::hears(&mut stream).await, "relay 8443\nhello");
        // A clock that is set by a little is no sleep.
        served.mac.clock.sleep(SLEPT.as_secs() - 1);
        sleep(Duration::from_millis(100)).await;
        assert_eq!(served.starts().len(), 1);
        served.mac.clock.sleep(SLEPT.as_secs());
        assert_eq!(Served::hears(&mut stream).await, "", "the old connection is dead");
        let began = Instant::now();
        while served.starts().len() < 2 {
            assert!(began.elapsed() < MUST_HAPPEN, "nobody has to ask for it");
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(served.call(0).await, "relay 8443\nhello");
        assert_eq!(served.starts(), [V4, V4]);
    }

    #[tokio::test]
    async fn after_a_sleep_no_pause_counts() {
        let served = Mac::serve(&[(V4, "refused")]).await;
        assert_eq!(served.call(0).await, "");
        served.until("paused", |state| state.ssh == "paused").await;
        served.mac.ssh.plan(&[(V4, "open")]);
        served.mac.clock.sleep(3_600);
        served.until("down", |state| state.ssh == "down" && state.next_try.is_none()).await;
        assert_eq!(served.call(0).await, "relay 8443\nhello");
        assert_eq!(served.starts(), [V4, V4]);
    }

    #[tokio::test]
    async fn without_a_connection_ssh_ends_after_4_minutes_and_the_program_after_10() {
        let served = Mac::serve(&[(V4, "open")]).await;
        let mut stream = served.dial(0).await;
        assert_eq!(Served::hears(&mut stream).await, "relay 8443\nhello");
        served.mac.clock.go(3_600);
        sleep(Duration::from_millis(100)).await;
        assert_eq!((State::load(&served.mac.files).unwrap().ssh.as_str(), served.program.is_finished()), ("up", false), "a quiet connection is one");
        drop(stream);
        // Its end counts, not its start. The clock goes in small steps, because nobody says when that end is seen.
        let seconds = served.seconds_until(|| State::load(&served.mac.files).unwrap().ssh == "down").await;
        assert!(seconds >= IDLE.as_secs(), "after {seconds} s");
        assert_eq!((served.starts().len(), served.program.is_finished()), (1, false));
        assert_eq!(served.call(1).await, "relay 443\nhello");
        assert_eq!(served.starts().len(), 2);
        let seconds = served.seconds_until(|| served.program.is_finished()).await;
        assert!(seconds >= QUIET.as_secs(), "after {seconds} s");
        assert_eq!(served.program.await.unwrap(), End::Quiet);
    }

    #[tokio::test]
    async fn a_bastion_without_the_relay_behind_it_is_told() {
        let served = Mac::serve(&[(V4, "no relay")]).await;
        assert_eq!(served.call(0).await, "");
        let state = served.until("why", |state| state.trouble.is_some()).await;
        assert_eq!((state.ssh.as_str(), state.reason(0).unwrap().as_str()), ("up", "The bastion is there, the relay is not, or its messenger is off: ai-env relay status."));
        // One that asked nothing learned nothing.
        served.mac.ssh.plan(&[(V4, "open")]);
        served.mac.ssh.end();
        served.until("gone", |state| state.ssh == "paused").await;
        served.mac.clock.go(2);
        let mut stream = served.dial(0).await;
        assert_eq!(Served::hears(&mut stream).await, "relay 8443\nhello");
        assert!(served.until("over", |state| state.over).await.reason(0).is_none(), "while the connection is open");
        drop(TcpStream::connect(served.ports[0]).await.unwrap());
        sleep(Duration::from_millis(100)).await;
        assert!(State::load(&served.mac.files).unwrap().over);
    }

    /// Every pause, without an ssh: what a round came to is told to the line.
    #[test]
    fn the_pauses_grow_and_start_again() {
        let mac = Mac::new(&[]);
        let mut line = mac.line();
        let silent = || Err((Trouble::Silent("x".to_string()), None));
        let refused = || Err((Trouble::Refused, Some(V4.parse().unwrap())));
        let check = |line: &mut Line, result, seconds: u64| {
            assert!(line.takes() && matches!(line.phase, Phase::Trying(_)));
            line.tried(result);
            mac.clock.go(seconds - 1);
            assert!(!line.look() && !line.takes(), "{seconds}");
            mac.clock.go(1);
        };
        for seconds in [2, 5, 10, 30, 60, 60] {
            check(&mut line, silent(), seconds);
        }
        for seconds in [60, 300, 900, 900] {
            check(&mut line, refused(), seconds);
        }
        // An answer, though a refusal, ends the other row.
        for seconds in [2, 5] {
            check(&mut line, silent(), seconds);
        }
        check(&mut line, refused(), 900);
        // After a sleep both begin again.
        line.tried(silent());
        mac.clock.sleep(60);
        assert!(!line.look() && matches!(line.phase, Phase::Down));
        check(&mut line, silent(), 2);
        check(&mut line, refused(), 60);
    }

    /// A bastion that lets SSH in and ends it soon after is not asked every 2 s.
    #[tokio::test]
    async fn an_ssh_that_stood_only_for_a_moment_does_not_end_the_row_of_pauses() {
        let mac = Mac::new(&[(V4, "open")]);
        let mut line = mac.line();
        for (stood, seconds) in [(0, 2), (1, 5), (STOOD.as_secs() - 1, 10), (STOOD.as_secs(), 2), (0, 5)] {
            assert!(line.takes());
            let Phase::Trying(round) = &mut line.phase else { unreachable!() };
            let tried = timeout(MUST_HAPPEN, round.as_mut()).await.unwrap();
            line.tried(tried);
            mac.clock.go(stood);
            mac.ssh.end();
            assert!(matches!(timeout(MUST_HAPPEN, line.phase.next()).await.unwrap(), Event::Ended));
            line.ended().await;
            let Phase::Paused(until) = line.phase else { panic!("{stood}") };
            assert_eq!(until - mac.clock.steady(), Duration::from_secs(seconds), "{stood}");
            mac.clock.go(seconds);
        }
    }

    #[test]
    fn what_ssh_says_becomes_a_reason() {
        for (said, trouble) in [
            ("ssh: connect to host 192.0.2.1 port 8022: Operation timed out\n", Trouble::Silent("ssh: connect to host 192.0.2.1 port 8022: Operation timed out".to_string())),
            ("kex_exchange_identification: Connection closed by remote host\nConnection closed by 192.0.2.1 port 8022\n", Trouble::Silent("Connection closed by 192.0.2.1 port 8022".to_string())),
            ("", Trouble::Silent("ssh ended without a word".to_string())),
            ("a\u{1b}[2Jb\n\n", Trouble::Silent("a [2Jb".to_string())),
            ("jump-relay@192.0.2.1: Permission denied (publickey).\n", Trouble::Refused),
            ("Received disconnect from 192.0.2.1 port 8022:2: Too many authentication failures\n", Trouble::Refused),
            ("ssh: connect to host 192.0.2.1 port 8022: Permission denied\n", Trouble::Silent("ssh: connect to host 192.0.2.1 port 8022: Permission denied".to_string())),
        ] {
            assert_eq!(Trouble::of(said), trouble, "{said:?}");
        }
        for here in ["command-line line 0: Bad SSH2 KexAlgorithms 'mlkem768x25519-sha256'.", "Load key \"/x/way/id\": invalid format\nPermission denied (publickey).", "unix_listener: cannot bind to path /x: Permission denied\nCould not request local forwarding.", "Unable to negotiate with 192.0.2.1 port 8022: no matching key exchange method found. Their offer: x"] {
            let Trouble::Here(text) = Trouble::of(here) else { panic!("{here}") };
            assert_eq!(text, format!("/usr/bin/ssh on this Mac cannot make the tunnel: {}", here.lines().next().unwrap()));
        }
        assert!(Trouble::Silent("x".repeat(9)).text(Some(0)).ends_with("for 1 to 4 hours."));
    }

    /// A Mac without a key or with other settings: the text says so, and no ssh runs.
    #[tokio::test]
    async fn without_a_key_or_a_bastion_no_ssh_starts() {
        let served = Mac::serve(&[(V4, "open")]).await;
        std::fs::remove_file(served.mac.files.key()).unwrap();
        assert_eq!(served.call(0).await, "");
        let state = served.until("why", |state| state.trouble.is_some()).await;
        assert!(state.reason(0).unwrap().ends_with("ai-env relay way key") && served.starts().is_empty(), "{state:?}");
        // The settings are read again at each start.
        std::fs::write(served.mac.files.key(), "x").unwrap();
        std::fs::write(served.mac.files.0.join("state/infra.toml"), INFRA.replace("\"192.0.2.1\"", "\"192.0.2.9\"")).unwrap();
        served.mac.ssh.plan(&[("192.0.2.9:8022", "open")]);
        served.mac.clock.go(2);
        assert_eq!(served.call(0).await, "relay 8443\nhello");
    }

    #[test]
    fn a_program_makes_room_for_a_newer_one_only() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("ai-env");
        std::fs::write(&program, "one").unwrap();
        let running = |version: &str| State { version: version.to_string(), program: program.clone(), build: build_of(&program).unwrap(), ..State::default() };
        for (theirs, ours, room) in [("0.12.0", "0.12.0", false), ("0.12.0", "0.12.1", true), ("0.9.9", "0.12.0", true), ("0.13.0", "0.12.9", false), ("", "0.12.0", true)] {
            assert_eq!(outdated(&running(theirs), &program, ours), room, "{theirs} {ours}");
        }
        // The same version, built anew at the same place, and at another one.
        let old = running("0.12.0");
        std::fs::write(&program, "another").unwrap();
        assert!(outdated(&old, &program, "0.12.0") && !outdated(&old, &dir.path().join("other"), "0.12.0") && !outdated(&running("0.12.0"), &program, "0.12.0"));
    }

    #[test]
    fn the_key_is_made_once_and_only_its_public_line_is_shown() {
        let dir = tempfile::Builder::new().prefix("aew").tempdir_in("/tmp").unwrap();
        let files = Files(dir.path().join("bridge"));
        let line = make_key(&files).unwrap();
        assert!(line.starts_with("ssh-ed25519 ") && line.split(' ').count() == 3 && line.ends_with(" ai-env-way"), "{line}");
        let (key, folder) = (files.key(), files.0.join("way"));
        let bytes = std::fs::read(&key).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!((mode(&folder), mode(&key)), (0o700, 0o600));
        assert_eq!(std::fs::read_to_string(key.with_extension("pub")).unwrap(), format!("{line}\n"));
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2, "nothing is left of its making");
        // Again, also without the public file: the same key.
        std::fs::remove_file(key.with_extension("pub")).unwrap();
        assert_eq!(make_key(&files).unwrap(), line);
        assert_eq!(std::fs::read(&key).unwrap(), bytes);
        // What is there and is no key stays as it is.
        std::fs::write(&key, "something").unwrap();
        make_key(&files).unwrap_err();
        assert_eq!(std::fs::read_to_string(&key).unwrap(), "something");
    }

    #[test]
    fn the_rows_say_what_is_missing_and_what_to_do() {
        let mac = Mac::new(&[]);
        let now = 1_800_000_000;
        let text = |mac: &Mac| status(&mac.files, now).into_iter().map(|line| match line { DoctorLine::Row { tag, text } => format!("{} {text}", tag.bracket()), DoctorLine::Plain(text) => text }).collect::<Vec<_>>();
        let rows = text(&mac);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[1], format!("[ok ] tunnel: the bastion is at {V4}, {V6}, {V4_443}, {V6_443} as jump-relay, the relay at 2001:db8:1:2::20"));
        assert!(rows[0].starts_with("[ok ] tunnel: this Mac's key") && rows[2].starts_with("[-  ] tunnel: its program does not run") && rows[3].starts_with("[-  ]"), "{rows:?}");
        // While it runs, what its file says.
        let held = mac.files.hold().unwrap().unwrap();
        let write = |state: &State| std::fs::write(mac.files.state(), serde_json::to_string(state).unwrap()).unwrap();
        let up = State { v: 1, pid: 7, ssh: "up".to_string(), since: now, at: Some(V6.parse().unwrap()), ..State::default() };
        write(&up);
        assert_eq!(text(&mac)[2..], [format!("[ok ] tunnel: SSH is connected to {V6} since {} (pid 7)", rfc3339_utc(now)), "[ok ] tunnel: no trouble since its program started".to_string()]);
        write(&State { ssh: "paused".to_string(), next_try: Some(now + 5), trouble: Some(Trouble::Silent("line".to_string())), trouble_at: now, ..up.clone() });
        let rows = text(&mac);
        assert!(rows[2].starts_with("[!! ] tunnel: SSH is not connected; next try in 5 seconds") && rows[3].starts_with("[!! ] tunnel: since ") && rows[3].ends_with("(ssh: line)"), "{rows:?}");
        write(&State { trouble: Some(Trouble::Refused), over: true, ..up });
        assert!(text(&mac)[3].starts_with("[ok ] tunnel: the last trouble is over."));
        drop(held);
        // Missing things are a fault only once the new relay is there.
        std::fs::remove_file(mac.files.key()).unwrap();
        assert!(text(&mac)[0].starts_with("[NO ]") && text(&mac)[0].ends_with("<- ai-env relay way key"));
        std::fs::write(mac.files.0.join("state/infra.toml"), INFRA.replace("both", "public")).unwrap();
        assert!(text(&mac)[0].starts_with("[-  ]") && text(&mac)[1].starts_with("[-  ]"));
    }
}
