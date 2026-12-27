//! S13 (plans/s13-contracts.md §V-vm): a spawn's relay session in the VM. The shim starts the spawn's relay client
//! (`ai-env-relay-client serve …`) as `ai-env-net` right after the spawn's leader, its session JSON on fd 3 alone
//! (`childproc::spawn_relay_client`), and ends it with its leader. The client serves `<SOCKET_DIR>/<leader>.sock` to
//! that spawn's processes. Not S11's claude relay (`claudebin::relay`).
//!
//! The shim keeps no copy of the session (VC-2): the request's `RelaySpawn` and the payload are dropped (zeroized)
//! before `spawned` goes out, and a client is never restarted (V-R9). Its lines are §V-vm.3.8's: never the token,
//! `ca_der_b64` or the session JSON.
//!
//! An open call counts as work: the busy check (`spawn`) refuses a park while one is open, or was a short while ago
//! ([`see_open_calls`], [`RelayClient::last_call`]).
use crate::shim::health::ShimOpts;
use crate::shim::spawn::log;
use crate::wire::frame::SpawnId;
use crate::wire::relay::{socket_path, RelaySpawn, RUN_DIR, SOCKET_DIR};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::time::Instant;

/// The relay is built (S13): `relay_v1` can be named (the S9-to-S11 served-flag pattern; `true` from V's wave 1).
pub const SERVED: bool = true;

/// The kernel's list of its unix sockets (Linux; macOS has none).
const UNIX_SOCKETS: &str = "/proc/net/unix";

/// A client's stderr line is cut at this many characters in the shim's log.
const LINE_CHARS: usize = 300;
/// A client's stderr line is read up to this many bytes; the rest of it is dropped.
const LINE_BYTES: usize = 4096;

/// What the spawn manager needs to start relay clients: `SpawnOpts.relay`, set exactly when the shim names `relay_v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayOpts {
    /// The client program (`ShimOpts.relay_client`).
    pub client: PathBuf,
    /// The MCP config claude is given (`ShimOpts.relay_mcp_config`).
    pub mcp_config: PathBuf,
    /// `wire::relay::RUN_DIR` and `SOCKET_DIR`, under `--fs-root` when set.
    pub run_dir: PathBuf,
    pub socket_dir: PathBuf,
    /// [`UNIX_SOCKETS`], under `--fs-root` when set (a file a native test plants).
    pub unix_sockets: PathBuf,
    /// `ai-env-net` (`NET_UID`, `NET_GID`) when the shim is root; `None` natively (the client runs as the shim's uid).
    pub net: Option<(u32, u32)>,
    /// The agent's uid and gid (`--uid`, `--gid`): the client's `--agent-uid`, the socket directory's group.
    pub agent: (u32, u32),
}

/// `Some` when [`SERVED`], the shim is root or has `--fs-root`, and both files are regular files now (V-R6: a link
/// to a file counts, which only native tests use).
#[must_use]
pub fn opts_for(opts: &ShimOpts) -> Option<RelayOpts> {
    let root = nix::unistd::geteuid().is_root();
    if !SERVED || !(root || opts.fs_root.is_some()) {
        return None;
    }
    let file = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.is_file());
    if !file(&opts.relay_client) || !file(&opts.relay_mcp_config) {
        return None;
    }
    let vm = |path: &str| match &opts.fs_root {
        Some(r) => r.join(path.trim_start_matches('/')),
        None => PathBuf::from(path),
    };
    Some(RelayOpts {
        client: opts.relay_client.clone(),
        mcp_config: opts.relay_mcp_config.clone(),
        run_dir: vm(RUN_DIR),
        socket_dir: vm(SOCKET_DIR),
        unix_sockets: vm(UNIX_SOCKETS),
        net: root.then_some((opts.net_uid, opts.net_gid)),
        agent: (opts.uid, opts.gid),
    })
}

/// One directory as the relay wants it: made when missing; reset (one log line) when it has another mode or owner;
/// refused when a symlink or a non-directory stands there. `owner` `None`: the shim's own (natively; no chown).
fn ensure_dir(path: &Path, mode: u32, owner: Option<(u32, u32)>) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(format!("{} is a symlink", path.display())),
        Ok(m) if !m.is_dir() => Err(format!("{} is not a directory", path.display())),
        Ok(m) => {
            let (was_mode, was_owner) = (m.mode() & 0o7777, (m.uid(), m.gid()));
            let wrong_owner = owner.filter(|o| *o != was_owner);
            if was_mode == mode && wrong_owner.is_none() {
                return Ok(());
            }
            if let Some((uid, gid)) = wrong_owner {
                std::os::unix::fs::lchown(path, Some(uid), Some(gid)).map_err(|e| format!("{}: chown: {e}", path.display()))?;
            }
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| format!("{}: chmod: {e}", path.display()))?;
            let owner_text = owner.map_or_else(String::new, |(u, g)| format!(" {u}:{g}"));
            log(&format!("ai-env: relay dir {} reset to {mode:04o}{owner_text} (it was {was_mode:04o} {}:{})", path.display(), was_owner.0, was_owner.1));
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(path).map_err(|e| format!("{}: mkdir: {e}", path.display()))?;
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::lchown(path, Some(uid), Some(gid)).map_err(|e| format!("{}: chown: {e}", path.display()))?;
            }
            // The umask may have taken bits off: the mode is set, not asked for.
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| format!("{}: chmod: {e}", path.display()))
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// [`RelayOpts::run_dir`] and [`RelayOpts::socket_dir`] with their owners and modes (V-R10): the run dir 0755 (root's
/// when root), the socket dir 0750 `NET_UID:<agent gid>` when root (natively the shim's own). The shim never writes
/// inside the socket dir but to unlink a client's socket.
pub(crate) fn prepare_dir(o: &RelayOpts) -> Result<(), String> {
    // The VM's `/run` is always there; under `--fs-root` (native tests) it may not be yet.
    if let Some(parent) = o.run_dir.parent().filter(|p| !p.exists()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: mkdir: {e}", parent.display()))?;
    }
    ensure_dir(&o.run_dir, 0o755, o.net.map(|_| (0, 0)))?;
    ensure_dir(&o.socket_dir, 0o750, o.net.map(|(uid, _)| (uid, o.agent.1)))
}

/// `["serve", "--leader", "<leader>", "--socket", "<socket_dir>/<leader>.sock", "--agent-uid", "<uid>"]`.
pub(crate) fn client_args(o: &RelayOpts, leader: u32) -> Vec<String> {
    vec![
        "serve".to_string(),
        "--leader".to_string(),
        leader.to_string(),
        "--socket".to_string(),
        socket_path(&o.socket_dir, leader).to_string_lossy().into_owned(),
        "--agent-uid".to_string(),
        o.agent.0.to_string(),
    ]
}

/// A started client: its pid (it leads its own group), its socket, whether its watcher reaped it, and when a call of
/// its spawn was last seen.
#[derive(Debug, Clone)]
pub(crate) struct RelayClient {
    pub(crate) pid: u32,
    socket: PathBuf,
    ended: Arc<AtomicBool>,
    last_call: Arc<Mutex<Option<Instant>>>,
}

impl RelayClient {
    pub(crate) fn new(pid: u32, socket: PathBuf) -> RelayClient {
        RelayClient { pid, socket, ended: Arc::default(), last_call: Arc::default() }
    }

    /// A call was seen at `at`: open, at a look of the busy check ([`see_open_calls`]), or ended, by the client's own
    /// line ([`tells_a_call`]). A call has no line while it is open, and the looks miss the short ones: a build that
    /// prints much, or a server with many waits, which answers at once and has the caller ask again 5 s later. A call the
    /// sampler saw is, at the park, still open or told of by its line: the sampler's looks are a second safeguard.
    pub(crate) fn saw_call(&self, at: Instant) {
        let mut last = self.last_call.lock().unwrap_or_else(PoisonError::into_inner);
        *last = (*last).max(Some(at));
    }

    /// When a call was last seen, `None` before the first.
    pub(crate) fn last_call(&self) -> Option<Instant> {
        *self.last_call.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `killpg(pid, sig)`, only while the watcher has not reaped it.
    pub(crate) fn signal(&self, sig: i32) {
        if !self.ended.load(Ordering::SeqCst) {
            crate::shim::spawn::killpg(self.pid, sig);
        }
    }

    /// Whether its watcher saw it end (the shim's stops wait for it).
    pub(crate) fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }
}

/// [`prepare_dir`], then the client (V-R8) and its watcher (V-R12); its log line. The error names the step.
pub(crate) fn start(o: &RelayOpts, id: &SpawnId, leader: u32, relay: &RelaySpawn) -> Result<RelayClient, String> {
    prepare_dir(o)?;
    let socket = socket_path(&o.socket_dir, leader);
    let mut child = {
        // The payload (the token is in it) lives only until the pipe holds it (zeroized on drop).
        let session = relay.session();
        crate::shim::childproc::spawn_relay_client(&o.client, &client_args(o, leader), o.net, &session).map_err(|e| format!("{}: {e}", o.client.display()))?
    };
    let Some(pid) = child.id() else {
        return Err(format!("{} exited before it was registered", o.client.display()));
    };
    // SAFETY: geteuid never fails.
    let uid = o.net.map_or_else(|| unsafe { libc::geteuid() }, |(u, _)| u);
    log(&format!("ai-env: relay {id} client pid={pid} uid={uid} socket={}", socket.display()));
    let client = RelayClient::new(pid, socket);
    let stderr = child.stderr.take();
    tokio::spawn(watch(id.clone(), child, client.clone(), stderr));
    Ok(client)
}

/// A look at `unix_sockets` ([`UNIX_SOCKETS`], read once): a call open on the socket of one of `clients` is seen now. A
/// list that cannot be read shows none.
pub(crate) fn see_open_calls(unix_sockets: &Path, clients: &[RelayClient]) {
    // Lossy: a socket of the agent's whose path is not UTF-8 must not hide the others.
    let table = std::fs::read(unix_sockets).unwrap_or_default();
    let table = String::from_utf8_lossy(&table);
    let now = Instant::now();
    for client in clients.iter().filter(|c| call_open(&table, &c.socket)) {
        client.saw_call(now);
    }
}

/// Whether `table` ([`UNIX_SOCKETS`]'s text) shows a call on the client's socket `socket`. The kernel lists the
/// client's end of each connection under the listener's path, from the caller's `connect` to the client's close: state
/// 02 until the client accepts it, 03 from then on. The listener itself is 01, the caller's end has no path, and a
/// closed connection has no line.
fn call_open(table: &str, socket: &Path) -> bool {
    table.split('\n').filter_map(unix_line).any(|(state, path)| matches!(state, "02" | "03") && Some(path) == socket.to_str())
}

/// The state and the path of a line of [`UNIX_SOCKETS`] (`Num: RefCount Protocol Flags Type St Inode Path`); `None`
/// for a socket without a path. The path is all that follows the one space after the inode, unescaped: a space at its
/// end is its own.
fn unix_line(line: &str) -> Option<(&str, &str)> {
    let mut fields = [""; 7];
    let mut rest = line;
    for field in &mut fields {
        (*field, rest) = rest.trim_start_matches(' ').split_once(' ')?;
    }
    Some((fields[5], rest))
}

/// Whether a line of the client's tells of a call or a listing that ended: it writes one for each, whatever came of it.
fn tells_a_call(line: &str) -> bool {
    line.strip_prefix("ai-env-relay-client: ").is_some_and(|l| l.starts_with("call ") || l.starts_with("catalog "))
}

/// One stderr line of the client for the shim's log: scrubbed (`wire::redact::scrub`), control characters dropped,
/// at most [`LINE_CHARS`] characters.
fn client_line(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    crate::wire::redact::scrub(&text).chars().filter(|c| !c.is_control()).take(LINE_CHARS).collect()
}

/// V-R12: the client's stderr to EOF, each line logged (one that tells of a call is that call seen); then it is reaped
/// (its death seen first without reaping, so no signal ever reaches a reused pid), `ended` set, `client ended` logged,
/// and its socket unlinked when it is still a socket.
async fn watch(id: SpawnId, mut child: tokio::process::Child, client: RelayClient, stderr: Option<tokio::process::ChildStderr>) {
    use tokio::io::AsyncBufReadExt as _;
    let said = |raw: &[u8]| {
        let line = client_line(raw);
        if tells_a_call(&line) {
            client.saw_call(Instant::now());
        }
        log(&format!("ai-env: relay {id} {line}"));
    };
    if let Some(err) = stderr {
        let mut r = tokio::io::BufReader::new(err);
        let mut line: Vec<u8> = Vec::new();
        while let Ok(buf) = r.fill_buf().await {
            if buf.is_empty() {
                if !line.is_empty() {
                    said(&line);
                }
                break;
            }
            let (take, done) = buf.iter().position(|b| *b == b'\n').map_or((buf.len(), false), |i| (i + 1, true));
            let room = LINE_BYTES.saturating_sub(line.len());
            line.extend_from_slice(&buf[..(if done { take - 1 } else { take }).min(room)]);
            r.consume(take);
            if done {
                said(&line);
                line.clear();
            }
        }
    }
    if let Ok(p) = libc::pid_t::try_from(client.pid) {
        let _ = tokio::task::spawn_blocking(move || crate::shim::spawn::wait_exited(p)).await;
    }
    client.ended.store(true, Ordering::SeqCst);
    let (code, signal) = match child.wait().await {
        Ok(s) => (s.code(), std::os::unix::process::ExitStatusExt::signal(&s)),
        Err(_) => (None, None),
    };
    let word = |v: Option<i32>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
    log(&format!("ai-env: relay {id} client ended code={} signal={}", word(code), word(signal)));
    if std::fs::symlink_metadata(&client.socket).is_ok_and(|m| m.file_type().is_socket()) {
        let _ = std::fs::remove_file(&client.socket);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts_in(root: &Path) -> RelayOpts {
        RelayOpts { client: root.join("client"), mcp_config: root.join("relay-mcp.json"), run_dir: root.join("run/ai-env"), socket_dir: root.join("run/ai-env/relay"), unix_sockets: root.join("proc/net/unix"), net: None, agent: (1000, 1000) }
    }

    /// The client's argv after its program: `serve`, the leader, its socket under the socket dir, the agent's uid.
    /// Control.
    #[test]
    fn the_client_args_name_the_leader_its_socket_and_the_agent() {
        let o = RelayOpts { socket_dir: PathBuf::from(SOCKET_DIR), ..opts_in(Path::new("/x")) };
        assert_eq!(client_args(&o, 4242), ["serve", "--leader", "4242", "--socket", "/run/ai-env/relay/4242.sock", "--agent-uid", "1000"]);
    }

    /// The shim's options name the kernel's list of sockets, under `--fs-root` as every VM path is: with another file no
    /// open call would ever be seen.
    #[test]
    fn the_options_name_the_kernels_list_of_sockets() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file");
        std::fs::write(&file, "").unwrap();
        let o = opts_for(&ShimOpts { fs_root: Some(root.path().to_path_buf()), relay_client: file.clone(), relay_mcp_config: file, ..ShimOpts::default() }).unwrap();
        assert_eq!(o.unix_sockets, root.path().join("proc/net/unix"));
    }

    /// A line of the client's stderr: scrubbed, one line, at most 300 characters. Control.
    #[test]
    fn a_client_line_is_scrubbed_and_cut() {
        assert_eq!(client_line(b"ai-env-relay-client: ready leader=1"), "ai-env-relay-client: ready leader=1");
        assert_eq!(client_line("x\r\u{1b}[2Ky".as_bytes()), "x[2Ky");
        assert_eq!(client_line(&[b'a'; 400]).len(), LINE_CHARS);
        let shown = client_line(format!("token={}", "Q".repeat(40)).as_bytes());
        assert!(!shown.contains(&"Q".repeat(40)), "{shown}");
    }

    /// [`UNIX_SOCKETS`] as the kernel writes it, `rows` after its head: an address (zeros or a hash), counts, flags
    /// (00010000: a listener), type, state, the inode (padded to 5), and the path when the socket has one.
    fn table(rows: &[&str]) -> String {
        let head = "Num       RefCount Protocol Flags    Type St Inode Path\n";
        rows.iter().fold(head.to_string(), |text, row| text + "0000000000000000: " + row + "\n")
    }

    /// The table of a VM whose claude, 4242, has its relay socket, among other sockets (a caller's end, a datagram
    /// socket, an abstract name): the listener alone is no call; a connection the client has not accepted yet (02) is
    /// one, as is an accepted one (03), beside others or not; one that is closing (04) is none, and a closed one has no
    /// line. Another chat's call is not this one's.
    #[test]
    fn a_connection_on_the_socket_is_an_open_call() {
        let listener = "00000002 00000000 00010000 0001 01 20466 /run/ai-env/relay/4242.sock";
        let around = ["00000003 00000000 00000000 0001 03 20471", "00000002 00000000 00000000 0002 01   812", "00000002 00000000 00010000 0001 01 15930 @/tmp/.X11-unix/X0"];
        let open = |rows: &[&str]| call_open(&table(&[&around[..], &[listener], rows].concat()), Path::new("/run/ai-env/relay/4242.sock"));
        assert!(!open(&[]), "the listener alone");
        let not_accepted = "00000002 00000000 00000000 0001 02 20470 /run/ai-env/relay/4242.sock";
        let accepted = "00000003 00000000 00000000 0001 03 20470 /run/ai-env/relay/4242.sock";
        let closing = "00000001 00000000 00000000 0001 04 20470 /run/ai-env/relay/4242.sock";
        assert!(open(&[not_accepted]));
        assert!(open(&[accepted]));
        assert!(!open(&[closing]));
        assert!(open(&[closing, not_accepted, accepted]), "one open call is enough");
        assert!(open(&["00000003 00000000 00000000 0001 03    97 /run/ai-env/relay/4242.sock"]), "a short inode is padded");
        assert!(!open(&["00000003 00000000 00000000 0001 03 20470 /run/ai-env/relay/4243.sock"]), "another chat's");
        let hashed = table(&[]) + "ffff8e0a4c1f2c00: 00000003 00000000 00000000 0001 03 20470 /run/ai-env/relay/4242.sock\n";
        assert!(call_open(&hashed, Path::new("/run/ai-env/relay/4242.sock")), "an address in the first field");
    }

    /// Only the socket's whole path counts, byte for byte (the kernel escapes nothing): not a path that starts with it
    /// or that it starts with, not one with a space or a carriage return at its end, not the same name in the abstract
    /// space, not a relative one. No text (a file that is missing) and a line cut short hold no call.
    #[test]
    fn only_the_sockets_whole_path_is_its_call() {
        let socket = Path::new("/run/ai-env/relay/4242.sock");
        let open = |path: &str| call_open(&table(&[&format!("00000003 00000000 00000000 0001 03 20470 {path}")]), socket);
        assert!(open("/run/ai-env/relay/4242.sock"));
        for other in [
            "/run/ai-env/relay/4242.sock.old",
            "/run/ai-env/relay/4242.soc",
            "/run/ai-env/relay/4242.sock ",
            " /run/ai-env/relay/4242.sock",
            "/run/ai-env/relay/4242.sock\r",
            "/run/ai-env/relay/4242.sock/",
            "@/run/ai-env/relay/4242.sock",
            "relay/4242.sock",
            "",
        ] {
            assert!(!open(other), "{other:?}");
        }
        for text in ["", "\n", "Num       RefCount Protocol Flags    Type St Inode Path", "0000000000000000: 00000003 00000000 00000000 0001 03"] {
            assert!(!call_open(text, socket), "{text:?}");
        }
    }

    /// The client writes one line for each call and each listing that ended, whatever came of it (its own tests hold
    /// the words): those tell of a call, its other lines do not.
    #[test]
    fn the_clients_line_of_an_ended_call_tells_of_it() {
        for line in ["call - outcome=unavailable bytes=0 truncated=false ms=3 jti=-", "call - outcome=cancelled bytes=0 truncated=false ms=3 jti=-", "catalog outcome=ok sources=1 truncated=false ms=5 tokens=1"] {
            assert!(tells_a_call(&format!("ai-env-relay-client: {line}")), "{line}");
            assert!(!tells_a_call(line), "the client's own lines alone: {line}");
        }
        for line in ["ready leader=1 socket=/run/ai-env/relay/1.sock", "refused peer pid=7 uid=0 (uid)", "busy (8 connections)", "exit (term)", ""] {
            assert!(!tells_a_call(&format!("ai-env-relay-client: {line}")), "{line}");
        }
    }

    /// A missing directory is made with its mode; one with another mode is reset; a symlink or a file is refused,
    /// naming the path. Control (the spawn's test proves it through `start`).
    #[test]
    fn ensure_dir_makes_resets_or_refuses() {
        let t = tempfile::tempdir().unwrap();
        let o = opts_in(t.path());
        prepare_dir(&o).unwrap();
        let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().mode() & 0o7777;
        assert_eq!((mode(&o.run_dir), mode(&o.socket_dir)), (0o755, 0o750));
        std::fs::set_permissions(&o.socket_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        prepare_dir(&o).unwrap();
        assert_eq!(mode(&o.socket_dir), 0o750);
        std::fs::remove_dir(&o.socket_dir).unwrap();
        std::fs::write(&o.socket_dir, "").unwrap();
        assert!(prepare_dir(&o).unwrap_err().contains("is not a directory"));
    }
}
