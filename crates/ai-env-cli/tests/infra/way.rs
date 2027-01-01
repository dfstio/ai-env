//! `ai-env relay way`: this Mac's tunnel, by the real program with a stand-in for ssh (`AI_ENV_BRIDGE_LAB_WAY`). What the
//! tunnel does while it runs is tested beside its code (`src/bridge/relay/way.rs`).
use super::common::{ai_env, ai_env_at, run, stderr, stdout, RUN_LIMIT};
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

// Its `end` is for the tests beside the code alone.
#[allow(dead_code)]
#[path = "../../src/bridge/relay/way/stand_in.rs"]
mod stand_in;
use stand_in::ssh::{act, FakeSsh};

const BASTION: &str = "192.0.2.1:8022";
const INFRA: &str = "relay_entrances = \"both\"\nrelay_address = \"2001:db8:1:2::20\"\nbastion_ipv4 = \"192.0.2.1\"\nbastion_ipv6 = \"2001:db8::1\"\nbastion_user = \"jump-relay\"\nbastion_port = \"8022\"\n";

/// The stand-in itself, when `FakeSsh`'s script starts this program.
#[test]
fn stand_in_ssh() {
    act();
}

/// A free port that no program gets by chance: below the ranges that macOS and Linux give out.
fn port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = std::process::id() % 5_000 * 2;
    loop {
        let port = u16::try_from(20_000 + (first + u32::from(NEXT.fetch_add(1, Ordering::Relaxed))) % 10_000).unwrap();
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

struct Mac {
    dir: tempfile::TempDir,
    ssh: FakeSsh,
    ports: [u16; 2],
    /// Which `ai-env` is run.
    program: PathBuf,
}

impl Mac {
    fn new() -> Mac {
        // The path of a socket has to stay short.
        let dir = tempfile::Builder::new().prefix("aew").tempdir_in("/tmp").unwrap();
        std::fs::create_dir_all(dir.path().join("bridge/state")).unwrap();
        std::fs::write(dir.path().join("bridge/state/infra.toml"), INFRA).unwrap();
        let ssh = FakeSsh::new(&dir.path().join("ssh"), "way::stand_in_ssh");
        ssh.plan(&[(BASTION, "open")]);
        Mac { dir, ssh, ports: [port(), port()], program: super::common::bin().into() }
    }

    fn command(&self, word: &str) -> Command {
        let mut command = ai_env_at(&self.program, self.dir.path(), &["relay", "way", word]);
        command.env("AI_ENV_BRIDGE_LAB_WAY", format!("{} {} {}", self.ssh.program().display(), self.ports[0], self.ports[1]));
        command
    }

    fn way(&self, word: &str) -> Output {
        run(&mut self.command(word))
    }

    fn ok(&self, word: &str) -> String {
        let out = self.way(word);
        assert!(out.status.success(), "{word}: {}{}", stdout(&out), stderr(&out));
        stdout(&out)
    }

    fn refused(&self, word: &str) -> String {
        let out = self.way(word);
        assert_eq!(out.status.code(), Some(1), "{word}: {}{}", stdout(&out), stderr(&out));
        stdout(&out) + &stderr(&out)
    }

    fn state(&self, name: &str) -> PathBuf {
        self.dir.path().join("bridge/state").join(name)
    }

    /// The pid that `start` says.
    fn start(&self) -> u32 {
        pid_in(&self.ok("start"))
    }

    fn says(&self, which: usize) -> String {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.ports[which])).unwrap();
        stream.set_read_timeout(Some(RUN_LIMIT)).unwrap();
        stream.write_all(b"hello").unwrap();
        let mut said = Vec::new();
        let mut piece = [0u8; 64];
        while !said.ends_with(b"hello") {
            match stream.read(&mut piece).expect("neither an answer nor an end") {
                0 => break,
                n => said.extend_from_slice(&piece[..n]),
            }
        }
        String::from_utf8(said).unwrap()
    }
}

/// No program of a test stays, also when the test fails.
impl Drop for Mac {
    fn drop(&mut self) {
        let _ = self.command("stop").stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

fn pid_in(said: &str) -> u32 {
    said.split("(pid ").nth(1).and_then(|rest| rest.split(')').next()).and_then(|pid| pid.parse().ok()).unwrap_or_else(|| panic!("no pid in {said:?}"))
}

fn runs(pid: u32) -> bool {
    // SAFETY: signal 0 only asks whether the process is there.
    unsafe { libc::kill(libc::pid_t::try_from(pid).unwrap(), 0) == 0 }
}

fn ends(pid: u32) {
    let began = Instant::now();
    while runs(pid) {
        assert!(began.elapsed() < RUN_LIMIT, "{pid} still runs");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Two programs that need the tunnel at the same moment get one, and `stop` leaves nothing behind.
#[test]
fn starts_at_once_give_one_program_and_stop_ends_it() {
    let mac = Mac::new();
    mac.ok("key");
    let starts: Vec<_> = (0..4).map(|_| mac.command("start").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()).collect();
    let mut pids: Vec<u32> = starts
        .into_iter()
        .map(|child| {
            let out = super::common::finish(child, RUN_LIMIT, "start");
            assert!(out.status.success(), "{}", stderr(&out));
            pid_in(&stdout(&out))
        })
        .collect();
    pids.dedup();
    assert_eq!(pids.len(), 1, "{pids:?}");
    // It was started by a program that is gone, and goes on.
    assert!(runs(pids[0]) && mac.start() == pids[0]);
    assert_eq!((mac.says(0).as_str(), mac.says(1).as_str()), ("relay 8443\nhello", "relay 443\nhello"));
    assert_eq!(mac.ssh.starts(), [BASTION]);
    let status = mac.ok("status");
    for row in ["this Mac's key for the bastion is", "the bastion is at 192.0.2.1:8022,", "SSH is connected to 192.0.2.1:8022 since", "no trouble since its program started"] {
        assert!(status.contains(row), "{row}: {status}");
    }
    // Started by hand it would be a second one.
    assert!(stderr(&mac.way("serve")).contains("runs already"));
    assert!(mac.ok("stop").contains(&format!("stopped (pid {})", pids[0])));
    ends(pids[0]);
    for file in ["relay-way.json", "relay-way.sock", "relay-way-worker.sock"] {
        assert!(!mac.state(file).exists(), "{file}");
    }
    assert!(mac.ok("stop").contains("does not run"));
    assert!(mac.ok("status").contains("its program does not run"));
}

/// A port that another program has: which command shows it, and nothing is started.
#[test]
fn a_port_that_is_taken_is_named_and_nothing_starts() {
    let mac = Mac::new();
    mac.ok("key");
    for port in mac.ports {
        let other = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        for word in ["start", "serve"] {
            let said = mac.refused(word);
            assert!(said.contains(&format!("lsof -nP -iTCP:{port} -sTCP:LISTEN")), "{word}: {said}");
            assert!(!mac.state("relay-way.json").exists());
        }
        drop(other);
    }
    assert!(mac.ok("stop").contains("does not run"));
    mac.start();
}

/// What is missing is said by `start`, and no program runs in vain.
#[test]
fn without_a_key_or_the_new_relay_nothing_starts() {
    let mac = Mac::new();
    assert!(mac.refused("start").contains("ai-env relay way key"));
    assert!(mac.refused("status").contains("[NO ]"));
    mac.ok("key");
    mac.ok("status");
    std::fs::write(mac.state("infra.toml"), "relay_public_ip = \"192.0.2.10\"\n").unwrap();
    assert!(mac.refused("start").contains("still the one with a public address"));
    assert!(mac.ok("stop").contains("does not run"));
    assert_eq!(mac.ssh.starts().len(), 0);
}

/// The next `start` after an update takes the new program; the same one stays.
#[test]
fn a_new_build_at_the_same_place_replaces_the_program() {
    let mut mac = Mac::new();
    let place = mac.dir.path().join("ai-env");
    // A file of its own with a time of its own, as cargo and brew write one; by `cp`, so that no other test's child holds it
    // open for writing while it is started.
    let build = || {
        let _ = std::fs::remove_file(&place);
        assert!(Command::new("/bin/cp").arg(super::common::bin()).arg(&place).status().unwrap().success());
    };
    build();
    mac.program = place.clone();
    mac.ok("key");
    let first = mac.start();
    assert_eq!(mac.start(), first);
    build();
    let second = mac.start();
    assert_ne!(second, first);
    ends(first);
    assert_eq!((mac.start(), mac.says(0).as_str()), (second, "relay 8443\nhello"));
    // The same version at another place: they do not take turns.
    mac.program = super::common::bin().into();
    assert_eq!(mac.start(), second);
}

/// stdout has the public line and nothing else, for a pipe; the key itself is shown nowhere and never written over.
#[test]
fn the_key_is_made_once_and_its_public_line_is_all_of_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let key = || run(&mut ai_env(dir.path(), &["relay", "way", "key"]));
    let (first, again) = (key(), key());
    assert!(first.status.success(), "{}", stderr(&first));
    let line = stdout(&first);
    assert!(line.starts_with("ssh-ed25519 ") && line.lines().count() == 1, "{line}");
    assert_eq!(stdout(&again), line);
    let file = dir.path().join("bridge/way/id");
    let bytes = std::fs::read_to_string(&file).unwrap();
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777, 0o600);
    let said = stdout(&first) + &stderr(&first) + &stderr(&again);
    assert!(bytes.lines().filter(|line| !line.starts_with("---")).all(|line| !said.contains(line)));
    let help = stdout(&run(&mut ai_env(dir.path(), &["relay", "way", "--help"])));
    assert!(["key", "start", "stop", "status"].iter().all(|word| help.contains(word)) && !help.contains("serve"), "{help}");
}
