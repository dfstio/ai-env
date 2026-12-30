use super::*;
use crate::temp_values::{echoes, random_part};
use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::{symlink, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

thread_local! {
    /// The Python that a test's commands run with, in the place of `python3`.
    pub(super) static OWN_PYTHON: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// This computer's Python, 3.11 or newer: the program itself, not a version manager's script that starts it.
fn real_python() -> &'static str {
    static FOUND: OnceLock<String> = OnceLock::new();
    FOUND.get_or_init(|| {
        let out = Command::new("python3").args(["-I", "-c", "import sys; print(sys.executable); sys.exit(sys.version_info < (3, 11))"]).output().unwrap();
        assert!(out.status.success(), "these tests need python3, 3.11 or newer");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    })
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ---- vm_file.py, run by a real Python -------------------------------------------------------------

/// The home of an agent called `lead`, as it is in a VM: the project is below it.
struct Home {
    _dir: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
    /// Shell commands before the program starts.
    before: &'static str,
}

struct Ran {
    code: Option<i32>,
    out: Vec<u8>,
    err: String,
}

impl Home {
    fn new() -> Home {
        let dir = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(dir.path()).unwrap().join("home");
        let project = home.join("work/project");
        std::fs::create_dir_all(&project).unwrap();
        Home { _dir: dir, home, project, before: "" }
    }

    fn received(&self, number: u64) -> PathBuf {
        self.home.join(".ai-env-messages/lead").join(number.to_string())
    }

    /// A file of the project.
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.project.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// The program with `args`, in the folder `dir`. It may hold less memory than the largest file has bytes.
    fn start(&self, dir: &Path, args: &[&OsStr]) -> std::process::Child {
        let cap = if cfg!(target_os = "macos") { "exec taskpolicy -m 80" } else { "exec" };
        let mut command = Command::new("/bin/sh");
        command.args(["-c", &format!("{}{cap} \"$@\"", self.before), "sh", real_python(), "-I", "-c", PROGRAM]).arg(&self.project).arg("lead").args(args);
        command.env_clear().env("HOME", &self.home).env("PATH", "/usr/sbin:/usr/bin:/bin").current_dir(dir).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
    }

    /// It with `stdin`, to its end, which has to come soon.
    fn run(&self, dir: &Path, args: &[&OsStr], stdin: impl std::io::Read + Send + 'static) -> Ran {
        let mut child = self.start(dir, args);
        let (mut to, mut out, mut err, mut from) = (child.stdin.take().unwrap(), child.stdout.take().unwrap(), child.stderr.take().unwrap(), stdin);
        std::thread::spawn(move || std::io::copy(&mut from, &mut to));
        let out = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            out.read_to_end(&mut bytes).map(|_| bytes)
        });
        let err = std::thread::spawn(move || {
            let mut text = String::new();
            err.read_to_string(&mut text).map(|_| text)
        });
        let until = std::time::Instant::now() + Duration::from_secs(30);
        let code = loop {
            match child.try_wait().unwrap() {
                Some(status) => break status.code(),
                None if std::time::Instant::now() > until => {
                    child.kill().unwrap();
                    panic!("{args:?} did not end");
                }
                None => std::thread::sleep(Duration::from_millis(5)),
            }
        };
        Ran { code, out: out.join().unwrap().unwrap(), err: err.join().unwrap().unwrap() }
    }

    fn look(&self, path: impl AsRef<OsStr>) -> Ran {
        self.run(&self.project, &["look".as_ref(), path.as_ref()], std::io::empty())
    }

    fn read(&self, path: &Path, bytes: &[u8]) -> Ran {
        self.run(&self.project, &["read".as_ref(), path.as_ref(), bytes.len().to_string().as_ref(), sha256(bytes).as_ref()], std::io::empty())
    }

    fn there(&self, file: &str, bytes: &[u8]) -> Ran {
        self.run(&self.project, &["there".as_ref(), "17".as_ref(), file.as_ref(), sha256(bytes).as_ref()], std::io::empty())
    }

    /// `write` of a file that is announced as `bytes`, while `stdin` comes.
    fn write(&self, file: &str, bytes: &[u8], stdin: impl std::io::Read + Send + 'static) -> Ran {
        self.run(&self.project, &["write".as_ref(), "17".as_ref(), file.as_ref(), bytes.len().to_string().as_ref(), sha256(bytes).as_ref()], stdin)
    }

    /// The names in the folder of message 17.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.received(17)).into_iter().flatten().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }
}

impl Ran {
    /// What it answered.
    #[track_caller]
    fn answer(self) -> serde_json::Value {
        assert_eq!((self.code, self.err.as_str()), (Some(0), ""));
        serde_json::from_slice(&self.out).unwrap()
    }

    /// Its one line when it refused.
    #[track_caller]
    fn refusal(&self) -> &str {
        assert_eq!(self.code, Some(REFUSED), "{}{}", String::from_utf8_lossy(&self.out), self.err);
        assert_eq!(vm_text(self.err.trim_end()), self.err.trim_end(), "one line, which reaches the agent as it is");
        self.err.trim_end()
    }
}

/// What may be sent: an ordinary file of the project or a received one, under whatever path. The answer has its real path.
#[test]
fn a_file_of_the_project_and_a_received_one_may_be_sent() {
    let h = Home::new();
    let found = |path: &Path, bytes: &[u8]| serde_json::json!({"path": path, "size": bytes.len(), "sha256": sha256(bytes)});
    let report = h.file("docs/report.md", b"# Report\n");
    symlink("docs/report.md", h.project.join("latest.md")).unwrap();
    symlink("docs", h.project.join("d")).unwrap();
    for given in ["docs/report.md", "./docs/../docs/report.md", "latest.md", "d/report.md", report.to_str().unwrap()] {
        assert_eq!(h.look(given).answer(), found(&report, b"# Report\n"), "{given}");
    }
    // Claude may be in a folder of the project: a relative path starts in the project all the same.
    let below = h.run(&h.project.join("docs"), &["look".as_ref(), "docs/report.md".as_ref()], std::io::empty());
    assert_eq!(below.answer(), found(&report, b"# Report\n"));
    // Names that a line of text could not hold.
    for name in ["a\nb \"c\".md".to_string(), "\u{444}\u{430}\u{439}\u{43b}".to_string(), "n".repeat(255), "-".to_string(), ".env.example".to_string(), ".envrc".to_string()] {
        assert_eq!(h.look(h.file(&name, b"x")).answer(), found(&h.project.join(&name), b"x"), "{name}");
    }
    std::fs::create_dir_all(h.received(3)).unwrap();
    let got = h.received(3).join("file-1.md");
    std::fs::write(&got, "x").unwrap();
    assert_eq!(h.look(&got).answer(), found(&got, b"x"));
    // The most there may be, in less memory than it has bytes.
    let large = h.file("large", b"");
    std::fs::File::options().write(true).open(&large).unwrap().set_len(FILE_BYTES_MAX).unwrap();
    assert_eq!(h.look(&large).answer()["size"], FILE_BYTES_MAX);
    // The project itself may be known by a link.
    let real = h.home.join("elsewhere");
    std::fs::rename(&h.project, &real).unwrap();
    symlink(&real, &h.project).unwrap();
    assert_eq!(h.look("docs/report.md").answer(), found(&real.join("docs/report.md"), b"# Report\n"));
}

#[test]
fn nothing_else_may_be_sent() {
    let h = Home::new();
    let env = h.file(".env", b"A=1\n");
    let outside = h.home.join("outside.md");
    std::fs::write(&outside, "x").unwrap();
    symlink(&outside, h.project.join("out.md")).unwrap();
    symlink(&h.home, h.project.join("up")).unwrap();
    symlink("round", h.project.join("round")).unwrap();
    symlink(".env", h.project.join("link.md")).unwrap();
    symlink(".env.local", h.project.join("local.md")).unwrap();
    symlink(h.file("values.txt", b"A=1\n"), h.project.join(".env.production")).unwrap();
    std::fs::hard_link(&env, h.project.join("hard.md")).unwrap();
    std::fs::create_dir(h.project.join("folder")).unwrap();
    h.file("empty", b"");
    for name in [".env.local", ".ENV", "sub/.env"] {
        // On a disk that does not tell the cases apart, one of them is the `.env` above.
        h.file(name, b"A=1\n");
    }
    std::fs::File::create(h.project.join("too-large")).unwrap().set_len(FILE_BYTES_MAX + 1).unwrap();
    assert!(Command::new("mkfifo").arg(h.project.join("pipe")).status().unwrap().success());
    let _socket = std::os::unix::net::UnixDatagram::bind(h.project.join("s")).unwrap();
    // What another agent of this VM received, and a folder whose name only begins like the project's.
    std::fs::create_dir_all(h.home.join(".ai-env-messages/other/1")).unwrap();
    std::fs::write(h.home.join(".ai-env-messages/other/1/text.md"), "x").unwrap();
    std::fs::create_dir_all(h.home.join("work/project-2")).unwrap();
    std::fs::write(h.home.join("work/project-2/a.md"), "x").unwrap();
    let elsewhere = "it is neither in the project nor among the received files: copy it into the project first, then send the copy";
    let missing = "there is no such file (a relative path starts in the project)";
    let secrets = "it is a .env file: such a file holds secrets and is never sent";
    for (given, why) in [
        (outside.to_str().unwrap(), elsewhere),
        ("../../outside.md", elsewhere),
        ("out.md", elsewhere),
        ("up/outside.md", elsewhere),
        ("../project-2/a.md", elsewhere),
        ("../../.ai-env-messages/other/1/text.md", elsewhere),
        ("/dev/zero", elsewhere),
        (".", elsewhere),
        (".env", secrets),
        (".env.local", secrets),
        (".ENV", secrets),
        ("sub/.env", secrets),
        ("link.md", secrets),
        ("local.md", secrets),
        (".env.production", secrets),
        ("hard.md", secrets),
        ("folder", "it is a folder"),
        ("empty", "it is empty"),
        ("too-large", "it is larger than 100 MB"),
        ("pipe", "it is no ordinary file"),
        ("none.md", missing),
        ("none/none.md", missing),
        ("", elsewhere),
    ] {
        let ran = h.look(given);
        assert_eq!(ran.refusal(), why, "{given:?}");
        assert!(ran.out.is_empty(), "{given:?}");
    }
    for given in ["round".to_string(), "s".to_string(), "n".repeat(5000)] {
        h.look(&given).refusal();
    }
    // A name that is no text at all: a Mac's disk has none.
    let odd = h.project.join(OsString::from_vec(b"a\xff".to_vec()));
    if std::fs::write(&odd, "x").is_ok() {
        assert_eq!(h.look(&odd).refusal(), "its path is not UTF-8: rename it first");
    }
    // The project's `.env` may be a link itself: what it names is as secret, and so is the one where Claude is.
    std::fs::remove_file(&env).unwrap();
    symlink(h.file("secrets/dev", b"A=1\n"), &env).unwrap();
    assert_eq!(h.look("secrets/dev").refusal(), secrets);
    std::fs::hard_link(h.project.join("sub/.env"), h.project.join("other.md")).unwrap();
    let from_sub = |given: &str| h.run(&h.project.join("sub"), &["look".as_ref(), given.as_ref()], std::io::empty());
    assert_eq!(from_sub("other.md").refusal(), secrets);
    assert_eq!(from_sub("../other.md").refusal(), missing);
}

/// As on a Mac: a chat that works in the home folder, or above it, would else send whatever is kept there.
#[test]
fn the_home_folder_of_a_vm_is_no_project() {
    let mut h = Home::new();
    let kept = h.file(".claude/history.jsonl", b"{}\n");
    assert_eq!(h.look(&kept).answer()["size"], 3, "in a project below the home folder");
    let got = h.received(3).join("file-1.md");
    std::fs::create_dir_all(h.received(3)).unwrap();
    std::fs::write(&got, "x").unwrap();
    std::fs::write(h.home.join("a.md"), "x").unwrap();
    for project in [h.home.clone(), h.home.parent().unwrap().to_path_buf()] {
        h.project = project;
        for given in [kept.as_os_str(), "a.md".as_ref(), h.home.join("a.md").as_os_str()] {
            assert_eq!(h.look(given).refusal(), "this chat works in the home folder, which is no project: only a received file can be sent", "{given:?}");
        }
        assert_eq!(h.look(&got).answer()["path"], serde_json::json!(got), "a received file still can be sent");
        assert_eq!(h.read(&got, b"x").out, b"x");
    }
}

/// Between the look and the reading a file can become another one.
#[test]
fn what_changed_since_it_was_looked_at_is_not_read_to_its_end() {
    let changed = "it changed since it was looked at: send it again";
    let bytes: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let h = Home::new();
    let outside = h.home.join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("a.bin"), &bytes).unwrap();
    let path = h.file("folder/a.bin", &bytes);
    let same = h.read(&path, &bytes);
    assert_eq!((same.code, same.err.as_str()), (Some(0), ""));
    assert!(same.out == bytes);
    let mut other = bytes.clone();
    other[2_999_999] ^= 1;
    for (now, sent) in [(&other[..], bytes.len()), (&bytes[..2_999_999], 0), (&[&bytes[..], b"x"].concat(), 0)] {
        std::fs::write(&path, now).unwrap();
        let ran = h.read(&path, &bytes);
        assert_eq!((ran.refusal(), ran.out.len()), (changed, sent));
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(h.read(&path, &bytes).refusal(), "there is no such file (a relative path starts in the project)");
    symlink(outside.join("a.bin"), &path).unwrap();
    assert_eq!(h.read(&path, &bytes).refusal(), changed, "a link in its place");
    std::fs::remove_dir_all(h.project.join("folder")).unwrap();
    symlink(&outside, h.project.join("folder")).unwrap();
    assert_eq!(h.read(&path, &bytes).refusal(), changed, "a link in the place of its folder");
    assert_eq!(h.read(&h.project.join("../../outside/a.bin"), &bytes).refusal(), changed);
    let env = h.file(".env", &bytes);
    assert_eq!(h.read(&env, &bytes).refusal(), "it is a .env file: such a file holds secrets and is never sent", "read keeps the rules that look keeps");
}

/// A received file has its name only once it is whole. Its folders are the agent's alone.
#[test]
fn a_received_file_is_there_whole_or_not_at_all() {
    let h = Home::new();
    let (text, path) = (b"# Hello\n".to_vec(), h.received(17).join("text.md"));
    assert_eq!(h.there("text.md", &text).answer(), serde_json::json!({"path": null}));
    assert!(!h.home.join(".ai-env-messages").exists(), "asking makes no folder");
    // Too much, too little, something else, and more than anybody would wait for.
    let endless = std::io::repeat(b'x');
    let wrong: [Box<dyn std::io::Read + Send>; 4] = [Box::new(&b"# Hello\n\n"[..]), Box::new(&b"# Hello"[..]), Box::new(&b"# Hellp\n"[..]), Box::new(endless)];
    for stdin in wrong {
        assert_eq!(h.write("text.md", &text, stdin).refusal(), "what came is not the file that was announced");
        assert_eq!(h.names(), [""; 0]);
    }
    assert_eq!(h.write("text.md", &text, &b"# Hello\n"[..]).answer(), serde_json::json!({"path": path}));
    assert_eq!((std::fs::read(&path).unwrap(), h.names()), (text.clone(), vec!["text.md".to_string()]));
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    for folder in [h.received(17), h.home.join(".ai-env-messages/lead"), h.home.join(".ai-env-messages")] {
        assert_eq!(mode(&folder), 0o700, "{folder:?}");
    }
    assert_eq!(h.there("text.md", &text).answer(), serde_json::json!({"path": path}));
    // The same once more changes nothing, and another one takes nothing's place.
    let written = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(h.write("text.md", &text, &b"# Hello\n"[..]).answer(), serde_json::json!({"path": path}));
    let another = "another file is there under this name already: move that one away first";
    assert_eq!(h.write("text.md", b"other", &b"other"[..]).refusal(), another);
    assert_eq!(h.there("text.md", b"other").refusal(), another);
    assert_eq!((std::fs::read(&path).unwrap(), h.names(), std::fs::metadata(&path).unwrap().modified().unwrap()), (text, vec!["text.md".to_string()], written));
    // As large as a file may be, in less memory than that.
    let large = vec![7u8; usize::try_from(FILE_BYTES_MAX).unwrap()];
    h.write("file-1.bin", &large, std::io::repeat(7).take(FILE_BYTES_MAX)).answer();
    h.there("file-1.bin", &large).answer();
}

/// Nothing is written or read through a link in the download folder, whoever put it there.
#[test]
fn the_download_folder_has_no_links() {
    let h = Home::new();
    let elsewhere = h.home.join("elsewhere");
    std::fs::create_dir_all(elsewhere.join("lead/17")).unwrap();
    std::fs::write(elsewhere.join("a"), "x").unwrap();
    for link in [h.home.join(".ai-env-messages"), h.home.join(".ai-env-messages/lead"), h.received(17)] {
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(&elsewhere, &link).unwrap();
        h.write("text.md", b"x", &b"x"[..]).refusal();
        h.there("a", b"x").refusal();
        std::fs::remove_file(&link).unwrap();
    }
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 2, "nothing new there");
    std::fs::create_dir_all(h.received(17)).unwrap();
    for target in [elsewhere.join("a"), elsewhere.join("none")] {
        symlink(target, h.received(17).join("text.md")).unwrap();
        h.write("text.md", b"x", &b"x"[..]).refusal();
        h.there("text.md", b"x").refusal();
        assert_eq!(h.names(), ["text.md"]);
        std::fs::remove_file(h.received(17).join("text.md")).unwrap();
    }
    assert!(!elsewhere.join("none").exists());
    std::fs::create_dir(h.received(17).join("text.md")).unwrap();
    assert_eq!(h.write("text.md", b"x", &b"x"[..]).refusal(), "it is a folder");
    assert_eq!(h.names(), ["text.md"]);
}

/// A disk without room, and a command that is ended in the middle: nothing stays of what was written.
#[test]
fn a_file_that_does_not_get_whole_leaves_nothing() {
    let mut h = Home::new();
    let bytes = vec![7u8; 3 << 20];
    // A file may grow to 1 MiB (in blocks of 512 bytes): the nearest thing to a full disk that a test can have.
    h.before = "ulimit -f 2048; ";
    let ran = h.write("file-1.bin", &bytes, std::io::Cursor::new(bytes.clone()));
    assert_eq!((ran.refusal(), h.names()), ("File too large", vec![]));
    h.before = "";
    let mut child = h.start(&h.project, &["write".as_ref(), "17".as_ref(), "file-1.bin".as_ref(), bytes.len().to_string().as_ref(), sha256(&bytes).as_ref()]);
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&bytes[..2 << 20]).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while h.names().is_empty() {
        assert!(std::time::Instant::now() < until, "nothing is written");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(h.names()[0].starts_with(".part-"), "{:?}", h.names());
    // SAFETY: the process is this test's child, which nobody waited for yet.
    assert_eq!(unsafe { libc::kill(i32::try_from(child.id()).unwrap(), libc::SIGTERM) }, 0);
    assert_eq!(child.wait().unwrap().code(), Some(1));
    assert_eq!(h.names(), [""; 0]);
    // Two that bring the same file at once: both have it, and it is there once.
    std::thread::scope(|s| {
        let both = [0, 1].map(|_| s.spawn(|| h.write("file-1.bin", &bytes, std::io::Cursor::new(bytes.clone())).answer()));
        for one in both {
            assert_eq!(one.join().unwrap(), serde_json::json!({"path": h.received(17).join("file-1.bin")}));
        }
    });
    assert_eq!(h.names(), ["file-1.bin"]);
}

// ---- a command and this side of it, with a VM that is a script ----------------------------------------

/// `work` on a clock that jumps ahead whenever nothing else is to do.
fn paused<F: Future>(work: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
    tokio::task::LocalSet::new().block_on(&rt, work)
}

type Log = Rc<RefCell<Vec<String>>>;

/// The files of `lead` in a VM whose commands are `script`: it gets the command's own arguments. The log has what each was
/// asked, and what it was told on its way.
fn scripted<F: Future<Output = Result<SpawnOutcome, BridgeError>> + 'static>(script: impl Fn(Vec<String>, SpawnIo, Log) -> F + 'static) -> (VmPlace, Log) {
    let log = Log::default();
    let run = {
        let log = Rc::clone(&log);
        move |argv: Vec<String>, io: SpawnIo| -> Session {
            assert_eq!(argv[..6], [&python(), "-I", "-c", PROGRAM, "/work/project", "lead"]);
            log.borrow_mut().push(argv[6..].join(" "));
            Box::pin(script(argv[6..].to_vec(), io, Rc::clone(&log)))
        }
    };
    let files = VmFiles { run: Rc::new(run), image: "17.0".into(), project: "/work/project".into() };
    (VmPlace::new("lead", move || Some(files.clone())), log)
}

fn exit(io: &SpawnIo, code: i32) -> Result<SpawnOutcome, BridgeError> {
    let exit = crate::bridge::agent::RemoteExit { code: Some(code), signal: None, stderr_dropped: 0, stdout_truncated: false };
    let _ = io.events.send(SpawnEvent::Exit(exit));
    Ok(SpawnOutcome { spawn_id: crate::wire::frame::SpawnId::new_v7(), exit, parked_close: false })
}

fn started(io: &SpawnIo) {
    let _ = io.events.send(SpawnEvent::Started { spawn_id: crate::wire::frame::SpawnId::new_v7(), pid: 7, pgid: 7, claude_version: None, claude_sha256: None });
}

fn out(io: &SpawnIo, seq: u64, bytes: &[u8]) {
    let _ = io.events.send(SpawnEvent::Stdout { seq, bytes: bytes.to_vec() });
}

/// A VM's silence, until this side ends the command. What the session was told goes to the log.
async fn silence(mut io: SpawnIo, log: Log) -> Result<SpawnOutcome, BridgeError> {
    loop {
        tokio::select! {
            Some(input) = io.input.recv() => log.borrow_mut().push(format!("{input:?}")),
            Some(told) = io.control.recv() => {
                log.borrow_mut().push(format!("{told:?}"));
                return Err(BridgeError::Transport("detached".into()));
            }
        }
    }
}

fn found(bytes: &[u8]) -> Found {
    Found { file: FileToUpload { name: "a.txt".into(), size: bytes.len() as u64, sha256: sha256(bytes) }, path: "/work/project/a.txt".into(), searched: false }
}

const DETACHED: &str = "Detach(final=true)";

#[test]
fn a_command_on_which_nothing_moves_is_given_up() {
    const S: fn(u64) -> Duration = Duration::from_secs;
    paused(async {
        let silent = "nothing moved for 60 seconds";
        let (place, log) = scripted(|_, io, log| silence(io, log));
        let begun = Instant::now();
        let why = place.look("a.txt").await.unwrap_err();
        assert_eq!(why.text, format!("the file \"a.txt\" cannot be sent: the chat's VM did not answer: {silent}"));
        assert_eq!((begun.elapsed(), log.borrow().join("; ")), (S(60), format!("look a.txt; StdinEof; {DETACHED}")));
        // A session that does not end by itself is not waited for either.
        let (place, _) = scripted(|_, io, _| async move {
            let _io = io;
            std::future::pending().await
        });
        let begun = Instant::now();
        assert!(place.there(1, "text.md", &sha256(b"")).await.unwrap_err().text.ends_with(silent));
        assert_eq!(begun.elapsed(), S(70));
        // The start of a command and its work have the limit each.
        let (place, _) = scripted(|_, io, _| async move {
            tokio::time::sleep(S(50)).await;
            started(&io);
            tokio::time::sleep(S(50)).await;
            out(&io, 1, br#"{"path": null}"#);
            exit(&io, 0)
        });
        assert_eq!(place.there(1, "text.md", &sha256(b"")).await.unwrap(), None);
        // A file may take long, as long as it moves: out of the VM, and into it.
        let (place, log) = scripted(|_, io, log| async move {
            for seq in 1..=3 {
                tokio::time::sleep(S(50)).await;
                out(&io, seq, b"0123456789");
            }
            silence(io, log).await
        });
        let begun = Instant::now();
        let mut got = Vec::new();
        let why = place.open(&found(&[b'0'; 100_000])).await.unwrap().read_to_end(&mut got).await.unwrap_err();
        assert!(why.to_string().ends_with(silent), "{why}");
        assert_eq!((begun.elapsed(), log.borrow().last().unwrap().as_str()), (S(210), DETACHED));
        let (place, log) = scripted(|_, io, log| silence(io, log));
        let mut to = place.create(1, "text.md", 100, &sha256(b"")).await.unwrap();
        for _ in 0..3 {
            tokio::time::sleep(S(50)).await;
            to.write_all(b"0123456789").await.unwrap();
        }
        tokio::time::sleep(S(61)).await;
        let why = to.write_all(b"0123456789").await.unwrap_err();
        assert!(why.to_string().ends_with(silent), "{why}");
        assert!(to.write_all(b"0123456789").await.is_err(), "once more");
        let why = to.keep().await.unwrap_err();
        assert!(why.text.starts_with("text.md of message 1 was not saved: ") && why.text.ends_with(silent), "{why}");
        assert_eq!(log.borrow().last().unwrap(), DETACHED);
    });
}

/// Whoever wanted a command and lets go of it ends it: nothing of it stays in the VM, and no half of a file gets a name.
#[test]
fn a_command_ends_with_its_reader_and_its_writer() {
    paused(async {
        let settled = || tokio::time::sleep(Duration::from_secs(1));
        let (place, log) = scripted(|_, io, log| async move {
            started(&io);
            out(&io, 1, &[b'x'; 10_000]);
            silence(io, log).await
        });
        let told = async || {
            settled().await;
            std::mem::take(&mut *log.borrow_mut()).join("; ")
        };
        assert!(tokio::time::timeout(Duration::from_secs(1), place.look("a.txt")).await.is_err());
        assert_eq!(told().await, format!("look a.txt; StdinEof; {DETACHED}"));
        let file = found(&[b'x'; 100_000]);
        let reads = format!("read /work/project/a.txt 100000 {}", file.file.sha256);
        let mut readers = Vec::new();
        for _ in 0..10 {
            readers.push(place.open(&file).await.unwrap());
        }
        assert_eq!(told().await, "", "none of them reads yet");
        readers.truncate(1);
        assert_eq!(told().await, "", "nor did the others");
        assert_eq!(readers[0].read(&mut [0; 100]).await.unwrap(), 100);
        readers.clear();
        assert_eq!(told().await, format!("{reads}; StdinEof; {DETACHED}"));
        let writes = format!("write 1 text.md 10 {}", sha256(b"0123456789"));
        for bytes in [&b""[..], b"01234", b"0123456789"] {
            let mut to = place.create(1, "text.md", 10, &sha256(b"0123456789")).await.unwrap();
            to.write_all(bytes).await.unwrap();
            to.flush().await.unwrap();
            to.shutdown().await.unwrap();
            settled().await;
            drop(to);
            let given = if bytes.is_empty() { String::new() } else { format!("Stdin({} bytes); ", bytes.len()) };
            assert_eq!(told().await, format!("{writes}; {given}{DETACHED}"), "never an end of the bytes");
        }
        let mut to = place.create(1, "text.md", 10, &sha256(b"0123456789")).await.unwrap();
        to.write_all(b"0123456789").await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), to.keep()).await.is_err());
        assert_eq!(told().await, format!("{writes}; Stdin(10 bytes); StdinEof; {DETACHED}"), "all bytes are there once somebody says so");
        let nowhere = VmPlace::new("lead", || None);
        assert_eq!(nowhere.look("a.txt").await.unwrap_err().text, "the file \"a.txt\" cannot be sent: this chat runs in no VM at this moment: try again when it does");
    });
}

/// The agent's programs run in that VM, so what it says counts only as far as this side can see it.
#[test]
fn what_the_vm_says_is_not_believed() {
    paused(async {
        // Each command answers with the bytes that its first argument picks.
        let says = |answer: Vec<u8>, code: i32| {
            scripted(move |_, io, _| {
                let answer = answer.clone();
                async move {
                    for (seq, piece) in answer.chunks(CHUNK_MAX).enumerate() {
                        out(&io, seq as u64 + 1, piece);
                    }
                    exit(&io, code)
                }
            })
            .0
        };
        let looked = |path: &str, size: u64, sha256: &str| serde_json::json!({"path": path, "size": size, "sha256": sha256}).to_string().into_bytes();
        let hash = sha256(b"x");
        let good = says(looked("/work/project/a b.md", 1, &hash), 0).look("a").await.unwrap();
        assert_eq!(good, Found { file: FileToUpload { name: "a b.md".into(), size: 1, sha256: hash.clone() }, path: "/work/project/a b.md".into(), searched: false });
        let own = "the command in the chat's VM gave no answer of its own";
        for (answer, why) in [
            (Vec::new(), own),
            (b"{}".to_vec(), own),
            (looked("a.md", 1, &hash), own),
            (looked("/a\0.md", 1, &hash), own),
            (looked(&format!("/{}", "a".repeat(5000)), 1, &hash), own),
            (looked("/a.md", 0, &hash), own),
            (looked("/a.md", FILE_BYTES_MAX + 1, &hash), own),
            (looked("/a.md", 1, &hash.to_uppercase()), own),
            (vec![b' '; 1 << 20], own),
            (looked("/work/project/.env", 1, &hash), "it is a .env file: such a file holds secrets and is never sent"),
            (looked("/a\n.md", 1, &hash), "its name is too long, or has a character that is not shown: rename it first"),
            (looked(&format!("/{}", "a".repeat(201)), 1, &hash), "its name is too long, or has a character that is not shown: rename it first"),
            (looked("/", 1, &hash), "its name is too long, or has a character that is not shown: rename it first"),
        ] {
            assert_eq!(says(answer, 0).look("a").await.unwrap_err().text, format!("the file \"a\" cannot be sent: {why}"));
        }
        let (asked, log) = scripted(|_, io, _| async move { exit(&io, 0) });
        for path in ["", "a\0b", &"a".repeat(5000)] {
            assert!(asked.look(path).await.unwrap_err().text.ends_with("that is no path"));
        }
        assert_eq!(log.borrow().len(), 0, "not even asked");
        // A saved file's path.
        let saved = |path: &str| serde_json::json!({"path": path}).to_string().into_bytes();
        let path = "/home/agent/.ai-env-messages/lead/17/text.md";
        assert_eq!(says(saved(path), 0).there(17, "text.md", &hash).await.unwrap().as_deref(), Some(path));
        for bad in ["/home/agent/.ai-env-messages/other/17/text.md", "/etc/passwd", "home/.ai-env-messages/lead/17/text.md", "/a\n/.ai-env-messages/lead/17/text.md", "/\u{202e}/.ai-env-messages/lead/17/text.md"] {
            assert_eq!(says(saved(bad), 0).there(17, "text.md", &hash).await.unwrap_err().text, format!("text.md of message 17: {own}"), "{bad:?}");
            let to = says(saved(bad), 0).create(17, "text.md", 1, &hash).await.unwrap();
            assert_eq!(to.keep().await.unwrap_err().text, format!("text.md of message 17 was not saved: {own}"), "{bad:?}");
        }
        let to = says(br#"{"path": null}"#.to_vec(), 0).create(17, "text.md", 1, &hash).await.unwrap();
        assert!(to.keep().await.is_err(), "saved nowhere");
        // A file's bytes: another one, less, more, and a command that did not end well after the last byte.
        let bytes = crate::temp_values::random_bytes(200_000);
        let mut other = bytes.clone();
        other[199_999] ^= 1;
        let read = async |sent: Vec<u8>, code: i32| {
            let mut got = Vec::new();
            let end = says(sent, code).open(&found(&bytes)).await.unwrap().read_to_end(&mut got).await;
            assert!(got.len() <= bytes.len());
            end.map(|_| got).map_err(|e| e.to_string())
        };
        assert!(read(bytes.clone(), 0).await.unwrap() == bytes);
        for sent in [other, bytes[..199_999].to_vec(), Vec::new(), [&bytes[..], b"x"].concat()] {
            assert_eq!(read(sent, 0).await.unwrap_err(), "it changed since it was looked at");
        }
        assert!(read(bytes.clone(), 1).await.unwrap_err().starts_with("the command in the chat's VM ended with 1"));
    });
}

#[test]
fn an_error_is_said_twice_and_never_an_end() {
    paused(async {
        let (place, _) = scripted(|_, io, _| async move { exit(&io, 1) });
        let mut reader = place.open(&found(b"abc")).await.unwrap();
        for _ in 0..2 {
            assert!(reader.read(&mut [0; 10]).await.is_err());
        }
    });
}

/// No more of a file is on this Mac than its reader took, but for a few pieces, and no more than the VM has room for.
#[test]
fn a_file_is_never_whole_in_memory() {
    const MIB: usize = 1 << 20;
    paused(async {
        let marked = Rc::new(Cell::new(0));
        let mark = Rc::clone(&marked);
        let (place, _) = scripted(move |_, io, _| {
            let mark = Rc::clone(&mark);
            async move {
                for seq in 1..=100 {
                    out(&io, seq, &[0; CHUNK_MAX]);
                }
                loop {
                    mark.set(io.consumed.seqs().0);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        });
        let mut reader = place.open(&found(&vec![0; 100 * CHUNK_MAX])).await.unwrap();
        reader.read_exact(&mut [0; 100]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let few = (MIB / CHUNK_MAX) as u64;
        assert!(marked.get() <= few, "{}", marked.get());
        reader.read_exact(&mut vec![0; 50 * CHUNK_MAX]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!((50..=50 + few).contains(&marked.get()), "{}", marked.get());
        // The VM takes nothing.
        let (place, _) = scripted(|_, io, _| async move {
            let _io = io;
            std::future::pending().await
        });
        let (mut to, mut written) = (place.create(1, "file-1.bin", 1, &sha256(b"")).await.unwrap(), 0);
        while let Ok(n) = tokio::time::timeout(Duration::from_secs(1), to.write(&[0; CHUNK_MAX])).await {
            written += n.unwrap();
            assert!(written <= MIB, "{written}");
        }
    });
}

/// Why a command did not do it, for the agent: the program's own reason, or what the VM lacks. Nothing in it is more than one
/// line, turns a text around or is a token.
#[test]
fn an_agent_hears_what_went_wrong_in_its_vm() {
    paused(async {
        let token = crate::temp_values::anthropic_token("oat01", 90);
        let long = format!("Traceback\n  File x\nOSError: a\u{202e}b {token}\t{}\n\n", "y".repeat(5000));
        let fails = |stderr: String, code: i32| {
            scripted(move |_, io, _| {
                let stderr = stderr.clone();
                async move {
                    let _ = io.events.send(SpawnEvent::Stderr { seq: 1, bytes: stderr.into_bytes(), dropped: 0 });
                    exit(&io, code)
                }
            })
            .0
        };
        assert_eq!(fails("it is empty\n".into(), REFUSED).look("a").await.unwrap_err().text, "the file \"a\" cannot be sent: it is empty");
        let why = fails(long, 1).look("a").await.unwrap_err().text;
        assert!(why.starts_with("the file \"a\" cannot be sent: the command in the chat's VM ended with 1: ") && why.len() < 500 && !why.chars().any(char::is_control), "{why}");
        assert!(!echoes(&why, random_part(&token)) && !why.contains('\u{202e}'), "{why}");
        let given = fails("no\n".into(), REFUSED).look(&format!("a\n\u{202e} {token}")).await.unwrap_err().text;
        assert!(!echoes(&given, random_part(&token)) && !given.chars().any(|c| c.is_control() || c == '\u{202e}'), "{given}");
        for (error, says) in [
            (BridgeError::SpawnRefused { code: "not_found", message: "python3".into() }, "the image of the chat's VM (version 17.0) has no python3, which files need there: the owner has to move the chat to a VM of a newer image"),
            (BridgeError::SpawnRefused { code: "limit", message: "8 spawns are running (at most 8)".into() }, "the chat's VM did not answer: the VM could not start the command (limit): 8 spawns are running (at most 8)"),
        ] {
            let error = RefCell::new(Some(error));
            let (place, _) = scripted(move |_, _, _| std::future::ready(Err(error.take().unwrap())));
            assert_eq!(place.look("a").await.unwrap_err().text, format!("the file \"a\" cannot be sent: {says}"));
        }
    });
}

/// All of it together: the real program, run by the real shim, in the home and the folder that the chat's claude has.
#[cfg(feature = "shim")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_files_of_a_chat_go_both_ways_through_the_real_shim() {
    let real = crate::bridge::relay::vm_env::tests::RealVm::start().await;
    OWN_PYTHON.set(Some(real_python().to_string()));
    let project = real.home.join("project");
    std::fs::create_dir_all(project.join("crates/a")).unwrap();
    let files = VmFiles::new(real.ctx(), Arc::clone(&real.api), Arc::clone(&real.api), real.row.clone(), real.vm.clone(), project.display().to_string(), project.join("crates/a").display().to_string());
    let place = VmPlace::new("lead", move || Some(files.clone()));
    let received = real.home.join(".ai-env-messages/lead/17");
    let ended = async || {
        let until = Instant::now() + crate::bridge::MUST_HAPPEN;
        while real.shim.spawns.live() > 0 {
            assert!(Instant::now() < until, "a command stayed in the VM");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::task::LocalSet::new()
        .run_until(async {
            // Longer than the shim's window for what nobody took yet.
            let bytes = crate::temp_values::random_bytes(20_000_000);
            std::fs::write(project.join("crates/a/a.bin"), &bytes).unwrap();
            std::fs::write(project.join(".env"), "A=1").unwrap();
            let file = place.look("crates/a/a.bin").await.unwrap();
            assert_eq!(file, Found { file: FileToUpload { name: "a.bin".into(), size: 20_000_000, sha256: sha256(&bytes) }, path: project.join("crates/a/a.bin").display().to_string(), searched: false });
            assert_eq!(place.look(".env").await.unwrap_err().text, "the file \".env\" cannot be sent: it is a .env file: such a file holds secrets and is never sent");
            let mut got = Vec::new();
            place.open(&file).await.unwrap().read_to_end(&mut got).await.unwrap();
            assert!(got == bytes);
            // A reader that goes in the middle.
            let mut reader = place.open(&file).await.unwrap();
            reader.read_exact(&mut [0; 100]).await.unwrap();
            assert_eq!(real.shim.spawns.live(), 1);
            drop(reader);
            ended().await;

            assert_eq!(place.there(17, "file-1.bin", &file.file.sha256).await.unwrap(), None);
            // A writer that goes, in the middle or after the last byte: nothing stays of what it wrote.
            for given in [10_000_000, 20_000_000] {
                let mut to = place.create(17, "file-1.bin", 20_000_000, &file.file.sha256).await.unwrap();
                to.write_all(&bytes[..given]).await.unwrap();
                let written = || std::fs::read_dir(&received).into_iter().flatten().map(|e| e.unwrap().metadata().unwrap().len()).sum::<u64>();
                let until = Instant::now() + crate::bridge::MUST_HAPPEN;
                // The program writes a MiB at a time, the last part once it saw the end.
                while written() < given as u64 - (1 << 20) {
                    assert!(Instant::now() < until, "nothing is written");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                drop(to);
                ended().await;
                assert_eq!(std::fs::read_dir(&received).unwrap().count(), 0, "{given}");
            }
            let mut to = place.create(17, "file-1.bin", 20_000_000, &file.file.sha256).await.unwrap();
            to.write_all(&bytes).await.unwrap();
            let path = received.join("file-1.bin").display().to_string();
            assert_eq!(to.keep().await.unwrap(), path);
            assert!(std::fs::read(&path).unwrap() == bytes);
            assert_eq!(place.there(17, "file-1.bin", &file.file.sha256).await.unwrap(), Some(path));
            // What is there already is said while the bytes still come.
            let mut to = place.create(17, "file-1.bin", 5, &sha256(b"other")).await.unwrap();
            to.write_all(b"other").await.unwrap();
            assert_eq!(to.keep().await.unwrap_err().text, "file-1.bin of message 17 was not saved: another file is there under this name already: move that one away first");
            // The image has no python3.
            OWN_PYTHON.set(Some("/nonexistent/python3".into()));
            let why = place.look("a.bin").await.unwrap_err().text;
            assert!(why.contains("has no python3"), "{why}");
            ended().await;
        })
        .await;
    real.end().await;
}
