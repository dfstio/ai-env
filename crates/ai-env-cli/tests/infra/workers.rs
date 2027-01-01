//! microvm61b (plans/go-live-plan.md W2): `ai-env worker import|edit|push|status|server-config` through the real
//! `ai-env` with the fake age and the fake aws. Each test gets a [`World`]: one temp tree holding `bin/`
//! (tests/fakes/age.sh as `age`, `age-keygen` and `age-plugin-se`, tests/fakes/aws.sh as `aws`), `keys/` (the bridge
//! key with recipients made per run), `bridge/` (`bridge.toml` naming the egress connector, `state/infra.toml`
//! naming the relay and worker-a's Roles Anywhere outputs), `src/` (the map and its sources; a map's `-` is the
//! command's stdin, [`World::run_piped`]), the fake aws's Parameter Store (`ssm/`, where a put's value is what the aws
//! child read on its stdin) and the two fakes' logs.
//! Every token, key and password is made at run time: none is committed.
use super::aws_keys::{identity_env, key_id, secret, OPS_TAIL};
use super::common::*;
use super::common::age_material::{keystore_identity, keystore_meta, keystore_recipients};
use super::temp_values::{self, db_url, echoes, random_alnum, random_word, random_words};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const KEY: &str = "ai-env-bridge";
const CONNECTOR: &str = "arn:aws:lambda:eu-central-1:123456789012:network-connector:ai-env-egress";
const ANCHOR: &str = "arn:aws:rolesanywhere:eu-central-1:123456789012:trust-anchor/0199a1b2-0000-7000-8000-0000000012a3";
const PROFILE: &str = "arn:aws:rolesanywhere:eu-central-1:123456789012:profile/0199a1b2-0000-7000-8000-0000000012b4";
const ROLE_A: &str = "arn:aws:iam::123456789012:role/ai-env-worker-worker-a";
const PARAM: &str = "/ai-env/workers/worker-a/env";
const DAY: u64 = 86_400;

/// Who runs a command: what `ai-env as` would leave, or nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Who {
    Ops,
    Root,
    Ambient,
    Nobody,
}

/// One test's tree (see the module doc), and its database password: random words around characters that a URL must
/// percent-encode, as a source holds it and as the sealed config does.
struct World {
    tmp: tempfile::TempDir,
    password: String,
    encoded: String,
}

fn fake(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fakes").join(name)
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn now() -> u64 {
    ai_env_cli::wire::time::unix_now()
}

/// A JWT with `exp`: its signature is random, so two of one `exp` differ.
fn jwt(exp: u64) -> String {
    temp_values::jwt(r#"{"alg":"RS256","typ":"JWT"}"#, &format!(r#"{{"sub":"reader-of-the-test","exp":{exp}}}"#))
}

impl World {
    fn new() -> World {
        let tmp = tempfile::Builder::new().prefix("aewk").tempdir_in("/tmp").unwrap();
        let [a, b, c, d] = random_words();
        let w = World { tmp, password: format!("{a} {b}${c}'{d}"), encoded: format!("{a}%20{b}%24{c}%27{d}") };
        for dir in ["bin", "tmp", "ssm", "answers", "src", "bridge/state"] {
            fs::create_dir_all(w.root().join(dir)).unwrap();
        }
        let install = |src: &str, name: &str| {
            let dst = w.root().join("bin").join(name);
            fs::copy(fake(src), &dst).unwrap();
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
        };
        for name in ["age", "age-keygen", "age-plugin-se"] {
            install("age.sh", name);
        }
        install("aws.sh", "aws");
        let key = w.keydir();
        fs::create_dir_all(&key).unwrap();
        let (se_rec, x_rec) = keystore_recipients();
        fs::write(key.join("identity.txt"), keystore_identity(se_rec)).unwrap();
        fs::write(key.join("recipients.txt"), format!("{se_rec}\n{x_rec}\n")).unwrap();
        fs::write(key.join("meta.toml"), keystore_meta(Some(x_rec))).unwrap();
        fs::write(w.bridge().join("bridge.toml"), format!("[aws]\negress_connector_arn = \"{CONNECTOR}\"\n")).unwrap();
        w.infra(&format!(
            "worker_trust_anchor_arn = \"{ANCHOR}\"\nworker_profile_arn = \"{PROFILE}\"\nworker_parameter_prefix = \"/ai-env/workers\"\n\n[worker_role_arns]\nworker-a = \"{ROLE_A}\"\n"
        ));
        w
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn keydir(&self) -> PathBuf {
        self.root().join("keys").join("keys").join(KEY)
    }

    fn bridge(&self) -> PathBuf {
        self.root().join("bridge")
    }

    fn src(&self) -> PathBuf {
        self.root().join("src")
    }

    /// `state/infra.toml`: the stack, the relay, then `workers` (the worker outputs, or none).
    fn infra(&self, workers: &str) {
        let text = format!(
            "stack = \"dev\"\nwritten = \"2026-11-13T10:00:00Z\"\nregion = \"eu-central-1\"\nimage_arn = \"arn:aws:lambda:eu-central-1:123456789012:microvm-image:ai-env-agent\"\naccount_id = \"123456789012\"\nrelay_public_ip = \"203.0.113.10\"\nrelay_private_ip = \"10.42.0.20\"\n{workers}"
        );
        fs::write(self.bridge().join("state").join("infra.toml"), text).unwrap();
    }

    /// A plaintext source under `src/`, 0600.
    fn source(&self, name: &str, text: &str) {
        let p = self.src().join(name);
        fs::write(&p, text).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// `src/import.map`.
    fn map(&self, text: &str) -> String {
        let p = self.src().join("import.map");
        fs::write(&p, text).unwrap();
        p.display().to_string()
    }

    /// The fake age's ciphertext of `plaintext` to the bridge key.
    fn encrypt(&self, plaintext: &str) -> Vec<u8> {
        let mut child = Command::new(self.root().join("bin").join("age"))
            .args(["-e", "-R"])
            .arg(self.keydir().join("recipients.txt"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(plaintext.as_bytes()).unwrap();
        let out = finish(child, RUN_LIMIT, "fake age -e");
        assert!(out.status.success(), "fake age -e: {}", stderr(&out));
        out.stdout
    }

    /// An ai-env container of `plaintext` at `path`, 0600.
    fn seal(&self, path: &Path, plaintext: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, ai_env_cli::container::write(&self.encrypt(plaintext))).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// `credentials/ops.env`: ops' key, sealed (what `make ops-key` leaves).
    fn seal_ops(&self) {
        let plain = format!("AWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}\n", key_id(OPS_TAIL), secret("ops"));
        self.seal(&self.bridge().join("credentials").join("ops.env"), &plain);
    }

    fn age_log(&self) -> PathBuf {
        self.root().join("age.log")
    }

    fn aws_log(&self) -> PathBuf {
        self.root().join("aws.log")
    }

    /// `ai-env worker <args>` with the fakes first on PATH, run as `who`.
    fn cmd(&self, args: &[&str], who: Who) -> Command {
        let all: Vec<&str> = std::iter::once("worker").chain(args.iter().copied()).collect();
        let mut cmd = ai_env(self.root(), &all);
        cmd.env("PATH", format!("{}:/usr/bin:/bin", self.root().join("bin").display()))
            .env("TMPDIR", self.root().join("tmp"))
            .env("FAKE_AGE_LOG", self.age_log())
            .env("FAKE_AWS_LOG", self.aws_log())
            .env("FAKE_AWS_SSM_DIR", self.root().join("ssm"))
            .env("FAKE_AWS_ANSWERS", self.root().join("answers"))
            .env("FAKE_AWS_PIN_ALL", "1")
            .env("AI_ENV_AUDIT_STRICT", "1");
        match who {
            Who::Ops => {
                cmd.envs(identity_env("ops", OPS_TAIL));
            }
            Who::Root => {
                cmd.env("AI_ENV_BRIDGE_AS", "root");
            }
            Who::Ambient => {
                cmd.env("AI_ENV_BRIDGE_AS", "ambient");
            }
            Who::Nobody => {}
        }
        cmd
    }

    /// One run from clean fake logs.
    fn run(&self, args: &[&str], who: Who) -> Output {
        let _ = fs::remove_file(self.age_log());
        let _ = fs::remove_file(self.aws_log());
        run(&mut self.cmd(args, who))
    }

    /// [`World::run`] with `input` on its stdin (a map's `-`), written from a thread: a run that stops reading, or
    /// never reads, closes the pipe, and the write ends there.
    fn run_piped(&self, args: &[&str], who: Who, input: &[u8]) -> Output {
        let _ = fs::remove_file(self.age_log());
        let _ = fs::remove_file(self.aws_log());
        let mut child = self.cmd(args, who).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let input = input.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = pipe.write_all(&input);
        });
        let out = finish(child, RUN_LIMIT, "ai-env with a piped stdin");
        writer.join().unwrap();
        out
    }

    /// `age` and `aws` behind [`STDIN_KIND`], which logs to `FAKE_STDIN_LOG` what each call's stdin is, then runs the
    /// fake (moved to `real/`, so it keeps its name).
    fn record_stdin(&self) {
        let real = self.root().join("real");
        fs::create_dir_all(&real).unwrap();
        for name in ["age", "aws"] {
            let bin = self.root().join("bin").join(name);
            fs::rename(&bin, real.join(name)).unwrap();
            fs::write(&bin, STDIN_KIND).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// The log of [`World::record_stdin`]'s wrapper: one `<name> <arg1> <arg2>: <kind>` line per call.
    fn stdin_log(&self) -> PathBuf {
        self.root().join("stdin.log")
    }

    /// The aws calls of the last run, one argv per line.
    fn aws_calls(&self) -> Vec<String> {
        fs::read_to_string(self.aws_log()).unwrap_or_default().lines().map(str::to_string).collect()
    }

    /// The age calls of the last run that encrypted (`-e`) or decrypted (`-d`: a Touch ID).
    fn age_calls(&self, mode: &str) -> usize {
        fs::read_to_string(self.age_log()).unwrap_or_default().lines().filter(|l| l.starts_with("age ") && l.split_whitespace().any(|w| w == mode)).count()
    }

    fn container_path(&self) -> PathBuf {
        self.bridge().join("credentials").join("workers").join("worker-a.env")
    }

    /// The fake age's `-d` of a container's text: its plaintext.
    fn open(&self, container_text: &str) -> String {
        let c = ai_env_cli::container::read(container_text).expect("a valid ai-env container");
        let mut child = Command::new(self.root().join("bin").join("age"))
            .args(["-d", "-i"])
            .arg(self.keydir().join("identity.txt"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&c.data).unwrap();
        let out = finish(child, RUN_LIMIT, "fake age -d");
        assert!(out.status.success(), "fake age -d: {}", stderr(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    /// The sealed config's plaintext.
    fn sealed(&self) -> String {
        self.open(&fs::read_to_string(self.container_path()).unwrap())
    }

    /// Parameter `name` as the fake holds it: (value, version).
    fn param(&self, name: &str) -> Option<(String, u64)> {
        let f = self.root().join("ssm").join(name.trim_start_matches('/'));
        let value = fs::read_to_string(&f).ok()?;
        let version = fs::read_to_string(format!("{}.version", f.display())).ok()?.trim().parse().ok()?;
        Some((value, version))
    }

    /// A scripted answer of the fake aws (`answers/<name>`).
    fn answer(&self, name: &str, text: &str) {
        fs::write(self.root().join("answers").join(name), text).unwrap();
    }

    fn audit(&self, event: &str) -> Vec<serde_json::Value> {
        fs::read_to_string(self.bridge().join("audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|r| r["event"] == event)
            .collect()
    }

    fn state(&self) -> String {
        fs::read_to_string(self.bridge().join("state").join("workers").join("worker-a.toml")).unwrap_or_default()
    }

    /// Every file under the tree holding `needle` (the fakes' logs included), relative to the tree.
    fn holding(&self, needle: &str) -> Vec<String> {
        let (mut todo, mut out) = (vec![self.root().to_path_buf()], Vec::new());
        while let Some(dir) = todo.pop() {
            for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
                match e.file_type() {
                    Ok(t) if t.is_dir() => todo.push(e.path()),
                    Ok(t) if t.is_file() && fs::read(e.path()).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle.as_bytes())) => {
                        out.push(e.path().strip_prefix(self.root()).unwrap().display().to_string());
                    }
                    _ => {}
                }
            }
        }
        out.sort();
        out
    }

    /// A first import of worker-a from `map` (a map naming `src/` files), which must pass.
    fn imported(&self, map: &str) -> Output {
        let o = self.run(&["import", "worker-a", "--map", map], Who::Nobody);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        o
    }
}

/// [`World::record_stdin`]'s wrapper of a fake: with `FAKE_STDIN_LOG` set (ai-env passes it to its children), it logs
/// the call's name, its first two arguments and what its stdin is (a terminal, a pipe, a regular file, a device such as
/// /dev/null), then runs the fake of its name from `real/`.
const STDIN_KIND: &str = r#"#!/bin/sh
if [ -t 0 ]; then kind=terminal
elif [ -p /dev/stdin ]; then kind=pipe
elif [ -f /dev/stdin ]; then kind=file
elif [ -c /dev/stdin ]; then kind=device
else kind=other
fi
if [ -n "${FAKE_STDIN_LOG:-}" ]; then
  printf '%s %s %s: %s\n' "${0##*/}" "${1:-}" "${2:-}" "$kind" >> "$FAKE_STDIN_LOG"
fi
exec "${0%/*}/../real/${0##*/}" "$@"
"#;

/// An `openpty` pair (master, slave), both close-on-exec: the slave on a command's stdin is a terminal.
fn openpty() -> (OwnedFd, OwnedFd) {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: both out-pointers are valid for the call; name, termios and winsize may be null.
    let rc = unsafe { libc::openpty(&raw mut master, &raw mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
    assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
    for fd in [master, slave] {
        // SAFETY: fd is one of the two descriptors openpty just returned.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) }, 0, "FD_CLOEXEC: {}", std::io::Error::last_os_error());
    }
    // SAFETY: openpty returned two open descriptors that nothing else owns.
    unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) }
}

/// The map of the main tests: comments, a target whose first file is missing, one whose first line wins over a
/// second, an optional target with no value, and two fixed values.
const MAP: &str = "# worker-a: names only\n\nJWT_READER_DEVNET .env.missing JWT_EXTERNAL required\nJWT_READER_DEVNET .env JWT_EXTERNAL required\nDB_URL .env.db DATABASE_URL required\nDB_URL .env DATABASE_URL required\nLEDGER_URL .env LEDGER_URL optional\nSCAN_URL .env SCAN_URL optional\nAI_ENV_TIDB_ACCOUNT const:shared required\nAI_ENV_LEDGER_ACCEPT const:read,list required\n";

/// The two sources of [`MAP`]: `.env` (the token, quoted, an `export` prefix; a ledger URL in double quotes; a database
/// URL the map never reaches; an unrelated variable) and `.env.db`.
fn sources(w: &World, token: &str) {
    let other_db = db_url("mysql", "other", &random_word(), "db2.example.com/x");
    w.source(".env", &format!("# the other program's file\nexport JWT_EXTERNAL='{token}'\nLEDGER_URL=\"https://ledger.example.com/api\"\nDATABASE_URL={other_db}\nUNRELATED=unrelated-value-of-the-test\n"));
    w.source(".env.db", &format!("DATABASE_URL={}\n", db_url("mysql", "ai_user", &w.password, "db.example.com:4000/example_db?ssl-mode=VERIFY_IDENTITY")));
}

/// An import takes each target's first line that gives a value (a missing file gives none, a `const:` its value),
/// reads dotenv quoting, percent-encodes a URL's userinfo, and seals the canonical text: sorted, LF, no comment.
/// Plaintext sources cost no Touch ID; stdout names where each value came from and what it is, never a value.
#[test]
fn import_takes_each_targets_first_value_and_seals_the_canonical_text() {
    let w = World::new();
    let exp = now() + 10 * DAY + 3600;
    let token = jwt(exp);
    sources(&w, &token);
    let map = w.map(MAP);
    let o = w.imported(&map);
    let db = db_url("mysql", "ai_user", &w.encoded, "db.example.com:4000/example_db?ssl-mode=VERIFY_IDENTITY");
    let want = format!("AI_ENV_LEDGER_ACCEPT=read,list\nAI_ENV_TIDB_ACCOUNT=shared\nDB_URL={db}\nJWT_READER_DEVNET={token}\nLEDGER_URL=https://ledger.example.com/api\n");
    assert_eq!(w.sealed(), want, "the canonical text");
    assert_eq!((w.age_calls("-d"), w.age_calls("-e")), (0, 1), "plaintext sources: no Touch ID, one seal");
    assert!(w.aws_calls().is_empty(), "no AWS call");
    let out = stdout(&o);
    let lines: Vec<&str> = out.lines().collect();
    let exp = ai_env_cli::wire::time::rfc3339_utc(exp);
    let fp = ai_env_cli::bridge::workers::canon::fp16(&want);
    assert_eq!(
        lines,
        [
            format!("ok JWT_READER_DEVNET (from .env:JWT_EXTERNAL), a JWT, exp {exp} (10 d)").as_str(),
            "ok DB_URL (from .env.db:DATABASE_URL), a URL mysql, query keys ssl-mode, its userinfo percent-encoded",
            "ok LEDGER_URL (from .env:LEDGER_URL), a URL https, query keys none",
            "ok AI_ENV_TIDB_ACCOUNT (const), text 6 chars",
            "ok AI_ENV_LEDGER_ACCEPT (const), text 9 chars",
            "-- SCAN_URL (optional): no value in .env (SCAN_URL: not set)",
            format!("sealed credentials/workers/worker-a.env: 5 names, {} of 4096 bytes, fp {fp}", want.len()).as_str(),
        ]
    );
    assert!(stderr(&o).contains(".env.missing (map line 3) does not exist: its lines give no value"), "{}", stderr(&o));
    let path = w.container_path();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700, "credentials/workers is 0700");
    let notes = ai_env_cli::container::meta(&fs::read_to_string(&path).unwrap());
    assert_eq!((notes.get("kind").map(String::as_str), notes.get("worker").map(String::as_str), notes.get("fp").map(String::as_str)), (Some("worker-env"), Some("worker-a"), Some(fp.as_str())));
    let rows = w.audit("worker_import");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let detail: BTreeMap<String, String> = serde_json::from_value(rows[0]["detail"].clone()).unwrap();
    assert_eq!(detail, BTreeMap::from([("actor".into(), "cli".into()), ("names".into(), "5".into()), ("sources".into(), "2".into()), ("worker_id".into(), "worker-a".into())]));
    // A second import without --update is refused before anything is read.
    let o = w.run(&["import", "worker-a", "--map", &map], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("worker import: credentials/workers/worker-a.env exists: ai-env worker import worker-a --map {map} --update replaces the names the map gives and keeps the rest (or ai-env worker edit worker-a); nothing read")), "{}", stderr(&o));
    assert_eq!((w.age_calls("-d"), w.age_calls("-e")), (0, 0));
}

/// A source variable set twice in one file is refused (dotenvy keeps the first, ai-env's parser the last), and so is
/// each refused character class outside a URL's userinfo, and a `{{` or `}}` there (SSM refuses them in a parameter
/// value), naming the variable, its file and the class, never the value; a required target with no value names the
/// files tried; nothing is sealed.
#[test]
fn import_refuses_a_duplicate_and_each_character_class_naming_never_the_value() {
    let w = World::new();
    let map = w.map("TOKEN .env TOKEN required\n");
    let [first, second, a, b] = random_words();
    w.source(".env", &format!("TOKEN={first}\nTOKEN={second}\n"));
    let o = w.run(&["import", "worker-a", "--map", &map], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("worker import: .env: TOKEN is set twice (lines 1 and 2): dotenv readers disagree on which one wins (dotenvy keeps the first, ai-env's parser the last): keep one; nothing sealed"), "{}", stderr(&o));
    assert!(!echoes(&stderr(&o), &first) && !echoes(&stderr(&o), &second), "{}", stderr(&o));
    for (shape, class) in [
        ("<a> <b>", "a space"),
        ("<a>$<b>", "a dollar sign"),
        ("\"<a>\\\"<b>\"", "a double quote"),
        ("\"<a>'<b>\"", "a single quote"),
        ("\"<a>\\\\<b>\"", "a backslash"),
        ("<a>`<b>", "a backtick"),
        ("<a>#<b>", "a hash sign"),
        ("\"<a>\\t<b>\"", "a control character"),
        ("<a>\u{e9}<b>", "a non-ASCII character"),
        ("https://h.example.com/<a> <b>", "a space"),
        ("<a>{{<b>}}", "a double brace"),
        ("https://h.example.com/<a>}}<b>", "a double brace"),
    ] {
        w.source(".env", &format!("TOKEN={}\n", shape.replace("<a>", &a).replace("<b>", &b)));
        let o = w.run(&["import", "worker-a", "--map", &map], Who::Nobody);
        assert_eq!(code(&o), 1, "{shape}: {}", stderr(&o));
        let err = stderr(&o);
        assert!(err.contains(&format!("worker import: TOKEN (from .env:TOKEN): its value holds {class}, which a worker's config cannot hold")) && err.contains("; nothing sealed"), "{shape}: {err}");
        for word in [&a, &b] {
            assert!(!echoes(&err, word) && !echoes(&stdout(&o), word), "{shape}: {err}");
        }
        assert!(!w.container_path().exists(), "{shape}: nothing sealed");
    }
    let map = w.map("TOKEN .env.missing TOKEN required\nTOKEN .env OTHER required\nTOKEN const:x optional\nNEED .env NEED required\n");
    w.source(".env", "TOKEN=x\n");
    let o = w.run(&["import", "worker-a", "--map", &map], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("worker import: NEED is required, and none of its lines gives a value: .env (NEED: not set); nothing sealed"), "{}", stderr(&o));
    let map = w.map("TOKEN .env.missing TOKEN required\nTOKEN .env OTHER required\n");
    let o = w.run(&["import", "worker-a", "--map", &map], Who::Nobody);
    assert!(stderr(&o).contains("worker import: TOKEN is required, and none of its lines gives a value: .env.missing (no such file), .env (OTHER: not set); nothing sealed"), "{}", stderr(&o));
    // A map line that breaks the grammar names its line; --only names a target the map lacks (exit 2).
    let map = w.map("TOKEN .env TOKEN maybe\n");
    let o = w.run(&["import", "worker-a", "--map", &map], Who::Nobody);
    assert!(stderr(&o).contains(&format!("worker import: {map}: line 1: expected <TARGET> <FILE> <SOURCE> required|optional")), "{}", stderr(&o));
    let map = w.map("TOKEN .env TOKEN required\n");
    w.seal(&w.container_path(), "TOKEN=x\n");
    let o = w.run(&["import", "worker-a", "--map", &map, "--only", "OTHER", "--update"], Who::Nobody);
    assert_eq!(code(&o), 2, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("worker import: --only OTHER: {map} names no such target")), "{}", stderr(&o));
    assert_eq!(w.age_calls("-d"), 0, "refused before any Touch ID");
    // A source that others may read is read, with a warning naming the fix.
    fs::remove_file(w.container_path()).unwrap();
    w.source(".env", "TOKEN=x\n");
    fs::set_permissions(w.src().join(".env"), fs::Permissions::from_mode(0o644)).unwrap();
    let o = w.imported(&map);
    assert!(stderr(&o).contains(&format!("warning: .env may be read by its group or by others: chmod 600 {}", w.src().join(".env").display())), "{}", stderr(&o));
}

/// A JWT's `exp` is shown; under 3 days it warns; once past, the import is refused, naming the variable and when it
/// expired, never the token.
#[test]
fn import_shows_a_jwts_exp_warns_near_its_end_and_refuses_it_expired() {
    let w = World::new();
    let map = w.map("JWT_READER_DEVNET .env JWT_EXTERNAL required\n");
    let near = now() + DAY + 600;
    w.source(".env", &format!("JWT_EXTERNAL={}\n", jwt(near)));
    let o = w.imported(&map);
    let at = ai_env_cli::wire::time::rfc3339_utc(near);
    assert!(stdout(&o).contains(&format!("ok JWT_READER_DEVNET (from .env:JWT_EXTERNAL), a JWT, exp {at} (1 d)")), "{}", stdout(&o));
    assert!(stderr(&o).contains(&format!("warning: JWT_READER_DEVNET (from .env:JWT_EXTERNAL): the JWT expires {at} (in 24 h): renew it soon")), "{}", stderr(&o));
    fs::remove_file(w.container_path()).unwrap();
    let past = now() - 2 * DAY - 60;
    let token = jwt(past);
    w.source(".env", &format!("JWT_EXTERNAL={token}\n"));
    let o = w.run(&["import", "worker-a", "--map", &map], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("worker import: JWT_READER_DEVNET (from .env:JWT_EXTERNAL): a JWT that expired {} (2 d ago): renew it at its source; nothing sealed", ai_env_cli::wire::time::rfc3339_utc(past))), "{}", stderr(&o));
    assert!(!echoes(&stderr(&o), &token) && !echoes(&stdout(&o), &token), "no part of the token shows");
    assert!(!w.container_path().exists());
}

/// `--update` unseals the container once, replaces only the targets it imports (`--only` narrows them), keeps the
/// rest, and keeps the old container as `<ID>.env.prev`, still sealed; `--push` then pushes the text in hand with
/// no second unseal (one Touch ID for the container: ops' key is the runner's).
#[test]
fn import_update_keeps_the_other_names_and_the_old_container_as_prev() {
    let w = World::new();
    let old_token = jwt(now() + 2 * DAY + 7200);
    sources(&w, &old_token);
    let map = w.map(MAP);
    w.imported(&map);
    let before = fs::read_to_string(w.container_path()).unwrap();
    let new_token = jwt(now() + 30 * DAY);
    sources(&w, &new_token);
    w.source(".env.db", &format!("DATABASE_URL={}\n", db_url("mysql", "changed", &random_word(), "db.example.com/x")));
    let o = w.run(&["import", "worker-a", "--map", &map, "--only", "JWT_READER_DEVNET", "--update"], Who::Nobody);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.age_calls("-d"), 1, "one Touch ID: the sealed config");
    let sealed = w.sealed();
    assert!(sealed.contains(&format!("JWT_READER_DEVNET={new_token}\n")), "the imported name is replaced");
    assert!(sealed.contains(&format!("DB_URL={}", db_url("mysql", "ai_user", &w.encoded, ""))) && sealed.contains("AI_ENV_TIDB_ACCOUNT=shared\n"), "the others are kept as sealed");
    let prev = w.bridge().join("credentials").join("workers").join("worker-a.env.prev");
    assert_eq!(fs::read_to_string(&prev).unwrap(), before, "the old container, byte for byte");
    assert_eq!(fs::metadata(&prev).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(w.open(&before).contains(&format!("JWT_READER_DEVNET={old_token}\n")), ".prev is still sealed, and holds the old value");
    let out = stdout(&o);
    for want in ["kept AI_ENV_LEDGER_ACCEPT (as sealed)", "kept DB_URL (as sealed)", "kept LEDGER_URL (as sealed)", "; the previous one kept as credentials/workers/worker-a.env.prev"] {
        assert!(out.contains(want), "{want}: {out}");
    }
    let leftovers: Vec<String> = fs::read_dir(prev.parent().unwrap()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".bak")).collect();
    assert!(leftovers.is_empty(), "the backup became .prev: {leftovers:?}");
    assert_eq!(w.audit("worker_import").last().unwrap()["detail"]["update"], "yes");
    // --update and --push in one run: the push sends the new text, from memory.
    let newer = jwt(now() + 40 * DAY);
    sources(&w, &newer);
    let o = w.run(&["import", "worker-a", "--map", &map, "--only", "JWT_READER_DEVNET", "--update", "--push"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.age_calls("-d"), 1, "the push unsealed nothing more");
    let sealed = w.sealed();
    assert_eq!(w.param(PARAM), Some((sealed.clone(), 1)), "the pushed value is the sealed text");
    assert!(stdout(&o).lines().last().unwrap().starts_with(&format!("pushed {PARAM} v1 fp {} (5 names)", ai_env_cli::bridge::workers::canon::fp16(&sealed))), "{}", stdout(&o));
    // The same values again: nothing sealed, `.prev` kept, and nothing pushed that the last push sent.
    let container = fs::read_to_string(w.container_path()).unwrap();
    let prev_before = fs::read_to_string(&prev).unwrap();
    let o = w.run(&["import", "worker-a", "--map", &map, "--only", "JWT_READER_DEVNET", "--update", "--push"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).contains("unchanged: credentials/workers/worker-a.env already holds these values (5 names, fp ") && stdout(&o).contains("; nothing sealed\nunchanged since v1: "), "{}", stdout(&o));
    assert_eq!((w.age_calls("-d"), w.age_calls("-e")), (1, 0), "the one unseal, no seal");
    assert!(w.aws_calls().iter().all(|l| !l.starts_with("ssm put-parameter")), "{:?}", w.aws_calls());
    assert_eq!((fs::read_to_string(w.container_path()).unwrap(), fs::read_to_string(&prev).unwrap()), (container, prev_before), "the container and .prev as they were");
    // Without a container, --update is refused; with one, a run without --update is refused.
    fs::remove_file(w.container_path()).unwrap();
    let o = w.run(&["import", "worker-a", "--map", &map, "--update"], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("worker import --update: credentials/workers/worker-a.env does not exist: import without --update makes it; nothing read"), "{}", stderr(&o));
}

/// A sealed source is unsealed once (one Touch ID), however many targets it gives.
#[test]
fn import_unseals_a_sealed_source_once() {
    let w = World::new();
    let map = w.map("A sealed.env SRC_A required\nB sealed.env SRC_B required\nC plain.env SRC_C required\n");
    w.seal(&w.src().join("sealed.env"), "SRC_A=value-a-of-the-test\nSRC_B=value-b-of-the-test\n");
    w.source("plain.env", "SRC_C=value-c\n");
    let o = w.imported(&map);
    assert_eq!(w.age_calls("-d"), 1, "one Touch ID for the sealed source");
    assert_eq!(w.sealed(), "A=value-a-of-the-test\nB=value-b-of-the-test\nC=value-c\n");
    assert!(stdout(&o).contains("ok A (from sealed.env:SRC_A), text 19 chars") && stdout(&o).contains("ok B (from sealed.env:SRC_B), text 19 chars"), "{}", stdout(&o));
    assert_eq!(w.audit("worker_import")[0]["detail"]["sources"], "2", "two files gave a value");
}

/// `push` sends the canonical text on the aws child's stdin (`--value file:///dev/stdin`), never in an argument,
/// as a SecureString under alias/aws/ssm: created first (`--tier Standard`, no `--overwrite`), then overwritten
/// once SSM answers that it exists; it records the push (state file, audit row) and `--if-changed` then needs no
/// Touch ID and no AWS call.
#[test]
fn push_sends_the_text_on_stdin_creates_then_overwrites_and_records_it() {
    let w = World::new();
    let exp = now() + 20 * DAY;
    let token = jwt(exp);
    sources(&w, &token);
    let map = w.map(MAP);
    w.imported(&map);
    let text = w.sealed();
    let fp = ai_env_cli::bridge::workers::canon::fp16(&text);
    let o = w.run(&["push", "worker-a"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(stdout(&o), format!("pushed {PARAM} v1 fp {fp} (5 names)\n"));
    assert_eq!(w.param(PARAM), Some((text.clone(), 1)), "stdin carried exactly the canonical text");
    assert_eq!(w.age_calls("-d"), 1, "one Touch ID: the container (ops' key is the runner's)");
    let puts: Vec<String> = w.aws_calls().into_iter().filter(|l| l.starts_with("ssm put-parameter")).collect();
    assert_eq!(puts.len(), 1, "{puts:?}");
    for want in [format!("--name {PARAM} "), "--value file:///dev/stdin ".to_string(), "--type SecureString ".into(), "--key-id alias/aws/ssm ".into(), "--tier Standard".into()] {
        assert!(puts[0].contains(&want), "{want}: {}", puts[0]);
    }
    assert!(!puts[0].contains("--overwrite"), "{}", puts[0]);
    for l in w.aws_calls() {
        assert!(!echoes(&l, &token) && !l.contains("shared") && !echoes(&l, &w.encoded), "a value in an argument: {l}");
    }
    let state = w.state();
    let sha = ai_env_cli::bridge::workers::canon::sha256_hex(&fs::read(w.container_path()).unwrap());
    for want in ["worker_id = \"worker-a\"", &format!("parameter = \"{PARAM}\""), "version = 1", &format!("fp16 = \"{fp}\""), &format!("container_sha256 = \"{sha}\""), "[jwt_exp]", &format!("JWT_READER_DEVNET = \"{}\"", ai_env_cli::wire::time::rfc3339_utc(exp))] {
        assert!(state.contains(want), "{want}: {state}");
    }
    let rows = w.audit("worker_push");
    let detail: BTreeMap<String, String> = serde_json::from_value(rows[0]["detail"].clone()).unwrap();
    assert_eq!(detail, BTreeMap::from([("actor".into(), "cli".into()), ("fp16".into(), fp.clone()), ("names".into(), "5".into()), ("version".into(), "1".into()), ("worker_id".into(), "worker-a".into())]));
    // Unchanged: no Touch ID, no AWS call.
    let o = w.run(&["push", "worker-a", "--if-changed"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(stdout(&o), format!("unchanged since v1: {PARAM} fp {fp} (5 names), not pushed\n"));
    assert_eq!((w.age_calls("-d"), w.aws_calls().len()), (0, 0));
    // Changed: the second push finds the parameter, and overwrites it (version 2).
    w.seal(&w.container_path(), &text.replace("AI_ENV_TIDB_ACCOUNT=shared", "AI_ENV_TIDB_ACCOUNT=own"));
    let o = w.run(&["push", "worker-a", "--if-changed"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let puts: Vec<String> = w.aws_calls().into_iter().filter(|l| l.starts_with("ssm put-parameter")).collect();
    assert_eq!(puts.len(), 2, "create refused, then overwrite: {puts:?}");
    assert!(!puts[0].contains("--overwrite") && puts[1].contains("--overwrite") && puts[1].contains("--value file:///dev/stdin "), "{puts:?}");
    for l in w.aws_calls() {
        assert!(!echoes(&l, &token) && !echoes(&l, &w.encoded), "a value in the overwrite's argv: {l}");
    }
    let (value, version) = w.param(PARAM).unwrap();
    assert!(version == 2 && value.contains("AI_ENV_TIDB_ACCOUNT=own\n"), "{version}");
    assert!(stdout(&o).starts_with(&format!("pushed {PARAM} v2 fp ")), "{}", stdout(&o));
    // --prev pushes the container before the last change: a rollback, recorded as such.
    w.seal(&w.bridge().join("credentials").join("workers").join("worker-a.env.prev"), &text);
    let o = w.run(&["push", "worker-a", "--prev"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.param(PARAM), Some((text.clone(), 3)));
    assert_eq!(w.audit("worker_push").last().unwrap()["detail"]["from"], "prev");
    assert!(w.state().contains("from = \"prev\""), "{}", w.state());
}

/// `--prev` is a config rollback that stays one: after it, a deploy's `push --if-changed` and a rotation's `import
/// --push` of the same values never send the container rolled back from again (no AWS call), and `status` names it,
/// until it changes; then `--if-changed` sends it. `.prev` keeps what ran before: an import that replaces a container
/// that was not the last pushed (the one rolled back from, or a change not pushed yet) leaves `.prev` as it was and no
/// copy behind, so the next rollback goes back to a config that ran, never to an untried one.
#[test]
fn a_rollback_stays_until_the_config_changes_and_prev_keeps_what_ran_before() {
    use ai_env_cli::bridge::workers::canon::{fp16, sha256_hex};
    let w = World::new();
    let map = w.map(MAP);
    let dir = w.bridge().join("credentials").join("workers");
    let prev = dir.join("worker-a.env.prev");
    let read = |p: &Path| fs::read_to_string(p).unwrap();
    let no_put = |w: &World| assert!(!w.aws_calls().iter().any(|l| l.starts_with("ssm put-parameter")), "{:?}", w.aws_calls());
    let rotate = ["import", "worker-a", "--map", map.as_str(), "--only", "JWT_READER_DEVNET", "--update", "--push"];
    // v1, then v2: a renewed token imported and pushed in one run, v1's container kept as .prev.
    sources(&w, &jwt(now() + 20 * DAY));
    w.imported(&map);
    let (c1, t1) = (read(&w.container_path()), w.sealed());
    let o = w.run(&["push", "worker-a"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    sources(&w, &jwt(now() + 30 * DAY));
    let o = w.run(&rotate, Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(read(&prev), c1, ".prev is v1's container");
    let c2 = read(&w.container_path());
    // v3: the rollback, recorded with the container it rolled back from.
    let o = w.run(&["push", "worker-a", "--prev"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.param(PARAM), Some((t1.clone(), 3)));
    assert!(w.state().contains(&format!("rolled_back_sha256 = \"{}\"", sha256_hex(c2.as_bytes()))), "{}", w.state());
    // A deploy's push --if-changed keeps it: no Touch ID, no AWS call.
    let o = w.run(&["push", "worker-a", "--if-changed"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let kept = format!(
        "unchanged since v3: {PARAM} fp {} (5 names), not pushed: v3 rolled back to credentials/workers/worker-a.env.prev, and credentials/workers/worker-a.env is still the config it rolled back from (fix it, then ai-env worker push worker-a)\n",
        fp16(&t1)
    );
    assert_eq!(stdout(&o), kept);
    assert_eq!((w.age_calls("-d"), w.aws_calls().len()), (0, 0));
    // So does the rotation run again with the same token (its one Touch ID is the container's), and status names it.
    let o = w.run(&rotate, Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).ends_with(&format!("; nothing sealed\n{kept}")), "{}", stdout(&o));
    no_put(&w);
    let o = w.run(&["status", "worker-a"], Who::Nobody);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(
        stdout(&o).contains("[warn] worker-a: credentials/workers/worker-a.env is the config v3 rolled back from: fix it (ai-env worker edit worker-a, or ai-env worker import worker-a --map FILE --update), then ai-env worker push worker-a\n"),
        "{}",
        stdout(&o)
    );
    // The fix, a third token: the container it replaces never ran, so .prev stays v1's, and no copy of it is left.
    sources(&w, &jwt(now() + 40 * DAY));
    let o = w.run(&rotate[..7], Who::Nobody);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).contains("; credentials/workers/worker-a.env.prev kept as it was: the container replaced was not the config last pushed (v3)\n"), "{}", stdout(&o));
    assert_eq!(read(&prev), c1, ".prev still holds what ran before");
    let leftovers: Vec<String> = fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".bak")).collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    // It changed: --if-changed sends it (v4), the rollback's record gone.
    let o = w.run(&["push", "worker-a", "--if-changed"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let c3 = read(&w.container_path());
    assert_eq!(w.param(PARAM), Some((w.sealed(), 4)));
    assert!(!w.state().contains("rolled_back_sha256") && !w.state().contains("from = "), "{}", w.state());
    // Two imports before a push: the first keeps v4's container as .prev, the second leaves it there.
    for (days, why) in [(50, "the pushed one becomes .prev"), (60, "an unpushed change never becomes .prev")] {
        sources(&w, &jwt(now() + days * DAY));
        let o = w.run(&rotate[..7], Who::Nobody);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert_eq!(read(&prev), c3, "{why}");
    }
}

/// Under `ai-env as root` or `ambient` a push is refused (exit 9) before any unseal or AWS call, naming the command
/// to run instead; `--check` unseals and reports with no AWS call; with no marker, ops' sealed key is unsealed too
/// (two Touch IDs); a config over 4096 bytes is refused naming its size, and a failed put names aws's error, never
/// the value.
#[test]
fn push_is_refused_under_root_and_ambient_and_check_makes_no_aws_call() {
    let w = World::new();
    let token = jwt(now() + 20 * DAY);
    sources(&w, &token);
    let map = w.map(MAP);
    w.imported(&map);
    for who in [Who::Root, Who::Ambient] {
        for args in [&["push", "worker-a"][..], &["push", "worker-a", "--if-changed", "--prev"]] {
            let o = w.run(args, who);
            assert_eq!(code(&o), 9, "{who:?} {args:?}: {}", stderr(&o));
            let shown = args.join(" ");
            assert!(
                stderr(&o).contains(&format!(
                    "worker push: under ai-env as root or ambient the aws CLI reads your own aws config, whose cli_history would record the worker's config: run ai-env as ops -- ai-env worker {shown} (or with no ai-env as: credentials/ops.env)"
                )),
                "{who:?}: {}",
                stderr(&o)
            );
            assert_eq!((w.age_calls("-d"), w.aws_calls().len()), (0, 0), "{who:?} {args:?}: no Touch ID, no AWS call");
        }
        // import --push is refused before its sources are read or anything is unsealed.
        let o = w.run(&["import", "worker-a", "--map", &map, "--update", "--push"], who);
        assert_eq!(code(&o), 9, "{}", stderr(&o));
        assert!(stderr(&o).contains(&format!("run ai-env as ops -- ai-env worker import worker-a --map {map} --update --push")), "{}", stderr(&o));
        assert_eq!((w.age_calls("-d"), w.aws_calls().len()), (0, 0));
    }
    // --check: one Touch ID, the names, sizes and classes, no AWS call.
    let o = w.run(&["push", "worker-a", "--check"], Who::Nobody);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!((w.age_calls("-d"), w.aws_calls().len()), (1, 0));
    let out = stdout(&o);
    assert!(out.contains("ok AI_ENV_TIDB_ACCOUNT (6 bytes), text 6 chars\n") && out.contains("ok DB_URL (") && out.contains(", a URL mysql, query keys ssl-mode\n"), "{out}");
    assert!(out.contains(&format!("{PARAM} would hold 5 names, ")) && out.ends_with(": no AWS call (--check)\n") && !echoes(&out, &token), "{out}");
    // No marker: credentials/ops.env is the operator (its Touch ID too).
    w.seal_ops();
    let o = w.run(&["push", "worker-a"], Who::Nobody);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.age_calls("-d"), 2, "the container and ops' key");
    assert!(stderr(&o).contains("operator ai-env-ops (key ...9002, credentials/ops.env)"), "{}", stderr(&o));
    // Over 4096 bytes: refused at the parse, naming the size; nothing pushed.
    w.seal(&w.container_path(), &format!("BIG={}\n", "x".repeat(4093)));
    let o = w.run(&["push", "worker-a"], Who::Ops);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("worker push: credentials/workers/worker-a.env: its canonical text is 4098 bytes, over the 4096 of an SSM Standard parameter: shorten or drop a value: fix it with ai-env worker edit worker-a; nothing pushed"), "{}", stderr(&o));
    assert!(!w.aws_calls().iter().any(|l| l.starts_with("ssm put-parameter")), "{:?}", w.aws_calls());
    // A failed put: exit 7 with aws's error, a value it echoes masked.
    w.seal(&w.container_path(), "A=value-of-the-test\n");
    w.answer("ssm.put-parameter.rc", "254");
    w.answer("ssm.put-parameter.stderr", "\nAn error occurred (AccessDeniedException) when calling the PutParameter operation: not allowed: value-of-the-test\n");
    let o = w.run(&["push", "worker-a"], Who::Ops);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("worker push: {PARAM}: aws ssm put-parameter: An error occurred (AccessDeniedException)")) && !stderr(&o).contains("value-of-the-test"), "{}", stderr(&o));
    assert!(stderr(&o).contains("not allowed: [redacted:len=17]"), "the echoed value is masked: {}", stderr(&o));
    // An expired JWT in the container is never pushed.
    let old = jwt(now() - DAY - 60);
    w.seal(&w.container_path(), &format!("JWT_READER_DEVNET={old}\n"));
    fs::remove_file(w.root().join("answers").join("ssm.put-parameter.rc")).unwrap();
    let o = w.run(&["push", "worker-a"], Who::Ops);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("worker push: credentials/workers/worker-a.env: JWT_READER_DEVNET is a JWT that expired ") && stderr(&o).contains("; nothing pushed"), "{}", stderr(&o));
    // No container: exit 5, naming what makes it.
    fs::remove_file(w.container_path()).unwrap();
    let o = w.run(&["push", "worker-a"], Who::Ops);
    assert_eq!(code(&o), 5, "{}", stderr(&o));
    assert!(stderr(&o).contains("credentials/workers/worker-a.env does not exist: ai-env worker import worker-a --map FILE makes it"), "{}", stderr(&o));
}

/// A value planted in a source reaches the sealed container and the parameter, and nothing else this Mac writes:
/// not stdout, stderr, the audit log, the state file, the aws or age argv, nor any other file.
#[test]
fn a_planted_value_never_leaves_the_sealed_container_and_the_parameter() {
    let w = World::new();
    let planted = random_alnum(32);
    let token = jwt(now() + 15 * DAY);
    w.source(".env", &format!("JWT_EXTERNAL={token}\nPLANTED={planted}\n"));
    w.source(".env.db", &format!("DATABASE_URL={}\n", db_url("mysql", "ai_user", &planted, "db.example.com/x")));
    let map = w.map("JWT_READER_DEVNET .env JWT_EXTERNAL required\nPLANTED .env PLANTED required\nDB_URL .env.db DATABASE_URL required\n");
    let runs: [(&[&str], Who); 4] = [
        (&["import", "worker-a", "--map", &map, "--push"], Who::Ops),
        (&["push", "worker-a", "--check"], Who::Ops),
        (&["push", "worker-a", "--if-changed"], Who::Ops),
        (&["status"], Who::Nobody),
    ];
    for (i, (args, who)) in runs.into_iter().enumerate() {
        let o = w.run(args, who);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        // Each run starts the fakes' logs afresh: their argv, read before the next run.
        let argv = format!("{}{}", fs::read_to_string(w.aws_log()).unwrap_or_default(), fs::read_to_string(w.age_log()).unwrap_or_default());
        if i == 0 {
            assert!(argv.contains("ssm put-parameter --name /ai-env/workers/worker-a/env --value file:///dev/stdin "), "the push's argv was logged: {argv}");
        }
        for (name, value) in [("the planted value", &planted), ("the token", &token)] {
            assert!(!echoes(&stdout(&o), value) && !echoes(&stderr(&o), value), "{name} shown: {}{}", stdout(&o), stderr(&o));
            assert!(!echoes(&argv, value), "{name} in an argument: {args:?}");
        }
    }
    let param = PARAM.trim_start_matches('/').to_string();
    let src = |f: &str| format!("src/{f}");
    assert_eq!(w.holding(&planted), [src(".env"), src(".env.db"), format!("ssm/{param}")], "only its sources and the parameter hold it");
    assert_eq!(w.holding(&token[..24]), [src(".env"), format!("ssm/{param}")]);
    assert!(!w.audit("worker_push").is_empty() && !w.state().is_empty());
}

/// `edit` opens the sealed config in the form, which needs a terminal (refused before any Touch ID here), and a
/// missing container names the import that makes it (exit 5).
#[test]
fn edit_needs_its_container_and_a_terminal_before_any_touch_id() {
    let w = World::new();
    let o = w.run(&["edit", "worker-a"], Who::Nobody);
    assert_eq!(code(&o), 5, "{}", stderr(&o));
    assert!(stderr(&o).contains("credentials/workers/worker-a.env does not exist: ai-env worker import worker-a --map FILE makes it"), "{}", stderr(&o));
    w.seal(&w.container_path(), "A=1\n");
    let o = w.run(&["edit", "worker-a"], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("ai-env edit needs an interactive terminal"), "{}", stderr(&o));
    assert_eq!(w.age_calls("-d"), 0);
    assert!(!w.bridge().join("credentials").join("workers").join("worker-a.env.prev").exists(), "an unchanged container keeps no .prev");
    let o = w.run(&["edit", "Worker-A"], Who::Nobody);
    assert_eq!(code(&o), 2, "{}", stderr(&o));
}

/// `status`: the last push and each JWT's days left from the record, `[warn]` under 7 days, `[NO ]` once expired
/// (exit 1), a container changed since the push, and a worker sealed but never pushed; no AWS call, no Touch ID.
#[test]
fn status_shows_the_last_push_and_each_jwts_days_left() {
    let w = World::new();
    let o = w.run(&["status"], Who::Nobody);
    assert_eq!((code(&o), stdout(&o)), (0, "[-  ] no worker config on this Mac: ai-env worker import ID --map FILE\n".to_string()), "{}", stderr(&o));
    let map = w.map("JWT_READER_DEVNET .env JWT_EXTERNAL required\nA const:a required\n");
    w.source(".env", &format!("JWT_EXTERNAL={}\n", jwt(now() + 5 * DAY + 600)));
    w.imported(&map);
    let o = w.run(&["status"], Who::Nobody);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(stdout(&o), "[-  ] worker-a: sealed in credentials/workers/worker-a.env, never pushed from this Mac: ai-env worker push worker-a\n");
    let o = w.run(&["push", "worker-a"], Who::Ops);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let o = w.run(&["status", "worker-a"], Who::Nobody);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].starts_with(&format!("[ok ] worker-a: {PARAM} v1 fp ")) && lines[0].ends_with("(2 names)"), "{out}");
    assert!(lines[1].starts_with("[warn] worker-a: JWT_READER_DEVNET expires ") && lines[1].contains("(5 d left): renew it, then ai-env worker import worker-a --map FILE --only JWT_READER_DEVNET --update --push"), "{out}");
    assert_eq!(lines.len(), 2, "{out}");
    assert_eq!((w.age_calls("-d"), w.aws_calls().len()), (0, 0), "no Touch ID, no AWS call");
    // An expired one: [NO ], exit 1; a container changed since: [warn].
    let state = w.bridge().join("state").join("workers").join("worker-a.toml");
    let text = fs::read_to_string(&state).unwrap();
    let exp = text.lines().find(|l| l.starts_with("JWT_READER_DEVNET = ")).unwrap().to_string();
    fs::write(&state, text.replace(&exp, "JWT_READER_DEVNET = \"2026-01-01T00:00:00Z\"")).unwrap();
    w.seal(&w.container_path(), "A=b\n");
    let o = w.run(&["status"], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("[warn] worker-a: credentials/workers/worker-a.env changed since v1: ai-env worker push worker-a\n"), "{out}");
    assert!(out.contains("[NO ] worker-a: JWT_READER_DEVNET expired 2026-01-01T00:00:00Z ("), "{out}");
    assert!(stderr(&o).contains("worker status: see the [NO ] rows"), "{}", stderr(&o));
    let o = w.run(&["status", "worker-b"], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stdout(&o).contains("[NO ] worker-b: no config sealed (credentials/workers/worker-b.env) and none pushed: ai-env worker import worker-b --map FILE"), "{}", stdout(&o));
}

/// `server-config` prints the server's settings from state/infra.toml, KEY=VALUE lines with no secret; a worker the
/// outputs lack is refused, naming what is missing and `make infra-status WRITE=1`; no AWS call, no Touch ID.
#[test]
fn server_config_prints_the_servers_settings_or_names_what_is_missing() {
    let w = World::new();
    let o = w.run(&["server-config", "worker-a"], Who::Nobody);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(
        stdout(&o),
        format!("AI_ENV_RELAY=203.0.113.10:443\nAI_ENV_RELAY_SERVER_NAME=ai-env-relay\nREGION=eu-central-1\nTRUST_ANCHOR_ARN={ANCHOR}\nPROFILE_ARN={PROFILE}\nROLE_ARN={ROLE_A}\nPARAMETER={PARAM}\n")
    );
    assert_eq!((w.age_calls("-d"), w.aws_calls().len()), (0, 0));
    let o = w.run(&["server-config", "worker-b"], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("worker server-config: state/infra.toml lacks worker-b's worker_role_arns.worker-b: add worker-b to the stack's WORKERS, deploy it (make deploy), then make infra-status WRITE=1"),
        "{}",
        stderr(&o)
    );
    // A state file edited by hand is judged again: another role for the worker, an anchor outside the stack's account.
    w.infra(&format!(
        "worker_trust_anchor_arn = \"{}\"\nworker_profile_arn = \"{PROFILE}\"\n\n[worker_role_arns]\nworker-a = \"arn:aws:iam::123456789012:role/ai-env-relay\"\n",
        ANCHOR.replace(":123456789012:", ":12345678901:")
    ));
    let o = w.run(&["server-config", "worker-a"], Who::Nobody);
    assert_eq!((code(&o), stdout(&o)), (1, String::new()), "{}", stderr(&o));
    assert!(stderr(&o).contains("lacks worker-a's worker_trust_anchor_arn, worker_role_arns.worker-a: "), "{}", stderr(&o));
    w.infra("");
    let o = w.run(&["server-config", "worker-a"], Who::Nobody);
    assert!(stderr(&o).contains("lacks worker-a's worker_trust_anchor_arn, worker_profile_arn, worker_role_arns.worker-a: "), "{}", stderr(&o));
    fs::remove_file(w.bridge().join("state").join("infra.toml")).unwrap();
    let o = w.run(&["server-config", "worker-a"], Who::Nobody);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("infra.toml not found: make infra-status WRITE=1"), "{}", stderr(&o));
}

/// These settings are the old relay's: as long as workers dial it they stay as they were, and once nothing does no line is
/// printed that a server could still use.
#[test]
fn server_config_ends_with_the_old_relay() {
    let w = World::new();
    let infra = w.bridge().join("state").join("infra.toml");
    let written = fs::read_to_string(&infra).unwrap();
    let today = stdout(&w.run(&["server-config", "worker-a"], Who::Nobody));
    assert!(today.starts_with("AI_ENV_RELAY=203.0.113.10:443\n"), "{today}");
    for (stage, says) in [
        ("public", None),
        ("both", None),
        ("moved", None),
        ("private", Some("worker server-config: this worker needs the tunnel of section Servers in README")),
        ("done", Some("worker server-config: this worker needs the tunnel of section Servers in README")),
        ("sealed", Some("worker server-config: state/infra.toml's relay_entrances \"sealed\" is none of ")),
    ] {
        fs::write(&infra, format!("relay_entrances = \"{stage}\"\n{written}")).unwrap();
        let o = w.run(&["server-config", "worker-a"], Who::Nobody);
        match says {
            None => assert_eq!((code(&o), stdout(&o)), (0, today.clone()), "{stage}: {}", stderr(&o)),
            Some(says) => assert!(code(&o) == 1 && stdout(&o).is_empty() && stderr(&o).contains(says), "{stage}: {}{}", stdout(&o), stderr(&o)),
        }
    }
}

/// A map line whose FILE is `-` reads standard input, a dotenv text piped in (comments, an `export` prefix, quotes,
/// variables no line names), with `--only`, `--update` and `--push` as for a file: the renewal of a token that only a
/// server holds (`ssh SERVER "grep …" | ai-env worker import worker-a --map renew.map --only T --update --push`). It
/// costs no Touch ID, and stdout names the value `from standard input:SOURCE`. Lines of several targets naming `-`
/// share its one read (a second read would find nothing); the audit counts the files that gave a value.
#[test]
fn import_reads_a_piped_dotenv_text_once_for_every_line_naming_stdin() {
    let w = World::new();
    sources(&w, &jwt(now() + 2 * DAY + 7200));
    let map = w.map(MAP);
    w.imported(&map);
    let before = fs::read_to_string(w.container_path()).unwrap();
    w.source("renew.map", "# the token is renewed on its server alone\nJWT_READER_DEVNET - JWT_EXTERNAL required\n");
    let renew = w.src().join("renew.map").display().to_string();
    let exp = now() + 30 * DAY + 3600;
    let token = jwt(exp);
    let text = format!("# the server's lines\nexport JWT_EXTERNAL='{token}'\nJWT_OTHER=\"{} {}\"\n", random_word(), random_word());
    let o = w.run_piped(&["import", "worker-a", "--map", &renew, "--only", "JWT_READER_DEVNET", "--update", "--push"], Who::Ops, text.as_bytes());
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!((w.age_calls("-d"), w.age_calls("-e")), (1, 1), "the container's one Touch ID and one seal: standard input costs none");
    let sealed = w.sealed();
    assert!(sealed.contains(&format!("JWT_READER_DEVNET={token}\n")), "the token is replaced");
    assert!(sealed.contains("AI_ENV_TIDB_ACCOUNT=shared\n") && sealed.contains(&format!("DB_URL={}", db_url("mysql", "ai_user", &w.encoded, ""))), "the rest is kept");
    assert_eq!(w.param(PARAM), Some((sealed.clone(), 1)), "and pushed");
    assert_eq!(fs::read_to_string(w.bridge().join("credentials").join("workers").join("worker-a.env.prev")).unwrap(), before, "the old container is .prev");
    let out = stdout(&o);
    let first = format!("ok JWT_READER_DEVNET (from standard input:JWT_EXTERNAL), a JWT, exp {} (30 d)", ai_env_cli::wire::time::rfc3339_utc(exp));
    assert_eq!(out.lines().next(), Some(first.as_str()), "{out}");
    assert!(out.contains("kept DB_URL (as sealed)\n") && out.contains("; the previous one kept as credentials/workers/worker-a.env.prev\n"), "{out}");
    // Lines of three targets naming `-`, and a file: one read of standard input gives all three.
    fs::remove_file(w.container_path()).unwrap();
    let map = w.map("A - SRC_A required\nB - SRC_B required\nC - SRC_A required\nD .env.d SRC_D required\n");
    w.source(".env.d", "SRC_D=value-d\n");
    let o = w.run_piped(&["import", "worker-a", "--map", &map], Who::Nobody, b"SRC_A=value-a\nexport SRC_B=\"value-b\"\n");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.sealed(), "A=value-a\nB=value-b\nC=value-a\nD=value-d\n");
    for want in ["ok A (from standard input:SRC_A), text 7 chars\n", "ok B (from standard input:SRC_B), text 7 chars\n", "ok C (from standard input:SRC_A), text 7 chars\n", "ok D (from .env.d:SRC_D), text 7 chars\n"] {
        assert!(stdout(&o).contains(want), "{want}: {}", stdout(&o));
    }
    let detail = w.audit("worker_import").last().unwrap()["detail"].clone();
    assert_eq!((detail["names"].as_str(), detail["sources"].as_str()), (Some("4"), Some("1")), "four names, one file");
}

/// A value piped in reaches the sealed container and the parameter alone: not stdout, stderr, the audit, the state
/// file, the fakes' argv nor any other file; a variable of the piped text that no line names reaches nothing.
#[test]
fn a_piped_value_never_leaves_the_sealed_container_and_the_parameter() {
    let w = World::new();
    let (planted, unnamed) = (random_alnum(32), random_alnum(32));
    let token = jwt(now() + 15 * DAY);
    let map = w.map("JWT_READER_DEVNET - JWT_EXTERNAL required\nPLANTED - PLANTED required\n");
    let text = format!("export JWT_EXTERNAL=\"{token}\"\nPLANTED='{planted}'\nUNNAMED={unnamed}\n");
    let o = w.run_piped(&["import", "worker-a", "--map", &map, "--push"], Who::Ops, text.as_bytes());
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let argv = format!("{}{}", fs::read_to_string(w.aws_log()).unwrap_or_default(), fs::read_to_string(w.age_log()).unwrap_or_default());
    assert!(argv.contains("ssm put-parameter --name /ai-env/workers/worker-a/env --value file:///dev/stdin "), "the push's argv was logged: {argv}");
    for (name, value) in [("the planted value", &planted), ("the unnamed value", &unnamed), ("the token", &token)] {
        assert!(!echoes(&stdout(&o), value) && !echoes(&stderr(&o), value), "{name} shown: {}{}", stdout(&o), stderr(&o));
        assert!(!echoes(&argv, value), "{name} in an argument");
    }
    let param = format!("ssm/{}", PARAM.trim_start_matches('/'));
    assert_eq!(w.holding(&planted), [param.as_str()], "only the parameter holds it in the clear");
    assert_eq!(w.holding(&token[..24]), [param.as_str()]);
    assert!(w.holding(&unnamed).is_empty(), "a variable no line names reaches nothing");
    assert!(w.sealed().contains(&format!("PLANTED={planted}\n")), "the container holds it, sealed");
    assert!(!w.audit("worker_import").is_empty() && !w.audit("worker_push").is_empty() && !w.state().is_empty());
}

/// Standard input over 64 KiB is refused naming the limit (exactly 64 KiB is read); a source set twice in it is
/// refused as in a file, never shown; an empty one gives no value, so a required target is refused naming standard
/// input; from a terminal (the slave of an `openpty` pair) the import is refused before any read, naming the pipe,
/// and a run whose chosen targets name no `-` never reads it. Nothing is sealed and no Touch ID asked on a refusal.
#[test]
fn import_refuses_a_stdin_over_64_kib_set_twice_or_a_terminal_and_names_an_empty_one() {
    let w = World::new();
    let map = w.map("TOKEN_TARGET - TOKEN required\nOTHER .env OTHER optional\n");
    let args = ["import", "worker-a", "--map", map.as_str()];
    let [value, first, second] = random_words();
    let refused = |o: &Output, code_want: i32, want: &str| {
        assert_eq!(code(o), code_want, "{}", stderr(o));
        assert!(stderr(o).contains(want), "{want}: {}", stderr(o));
        for word in [&value, &first, &second] {
            assert!(!echoes(&stderr(o), word) && !echoes(&stdout(o), word), "{}", stderr(o));
        }
        assert!(!w.container_path().exists(), "nothing sealed");
        assert_eq!((w.age_calls("-d"), w.age_calls("-e")), (0, 0), "no Touch ID, no seal");
    };
    let line = format!("TOKEN={value}\n");
    let exact = format!("{line}{}\n", "#".repeat(64 * 1024 - line.len() - 1));
    assert_eq!(exact.len(), 64 * 1024);
    let o = w.run_piped(&args, Who::Nobody, format!("{exact}{}", "#".repeat(4096)).as_bytes());
    refused(&o, 1, "worker import: standard input holds more than 64 KiB, the most a map's - reads: pipe in only the lines it needs; nothing sealed");
    let o = w.run_piped(&args, Who::Nobody, exact.as_bytes());
    assert_eq!(code(&o), 0, "exactly 64 KiB: {}", stderr(&o));
    assert_eq!(w.sealed(), format!("TOKEN_TARGET={value}\n"));
    fs::remove_file(w.container_path()).unwrap();
    let o = w.run_piped(&args, Who::Nobody, format!("TOKEN={first}\nexport TOKEN={second}\n").as_bytes());
    refused(
        &o,
        1,
        "worker import: standard input: TOKEN is set twice (lines 1 and 2): dotenv readers disagree on which one wins (dotenvy keeps the first, ai-env's parser the last): keep one; nothing sealed",
    );
    // Empty (the harness's stdin is /dev/null), or without the source: no value.
    let o = w.run(&args, Who::Nobody);
    refused(&o, 1, "worker import: TOKEN_TARGET is required, and none of its lines gives a value: standard input (empty); nothing sealed");
    assert!(stderr(&o).contains("warning: standard input is empty: the map's - lines give no value"), "{}", stderr(&o));
    let o = w.run_piped(&args, Who::Nobody, b"OTHER=x\n");
    refused(&o, 1, "worker import: TOKEN_TARGET is required, and none of its lines gives a value: standard input (TOKEN: not set); nothing sealed");
    // A terminal: refused before any read (a read would wait on the open master until the bound).
    let _ = fs::remove_file(w.age_log());
    let (master, slave) = openpty();
    let child = w.cmd(&args, Who::Nobody).stdin(Stdio::from(slave)).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let o = finish(child, RUN_LIMIT, "worker import read a terminal instead of refusing it");
    drop(master);
    refused(
        &o,
        2,
        &format!(
            "worker import: {map} reads standard input (its FILE -), which is a terminal: pipe the dotenv text in, as ssh SERVER \"grep -E '^(export +)?NAME=' PATH\" | ai-env worker import … does: a secret typed at a terminal would show; nothing read"
        ),
    );
    // --only a target with no `-` line: standard input, a terminal, is neither read nor refused.
    w.source(".env", "OTHER=value-o\n");
    w.seal(&w.container_path(), "OTHER=old\n");
    let (master, slave) = openpty();
    let child = w.cmd(&["import", "worker-a", "--map", &map, "--only", "OTHER", "--update"], Who::Nobody).stdin(Stdio::from(slave)).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let o = finish(child, Duration::from_secs(60), "worker import --only OTHER read its terminal");
    drop(master);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.sealed(), "OTHER=value-o\n");
}

/// Standard input is read whole before any child starts, and no child ever inherits it: while it is a pipe held open
/// and empty, neither age nor aws runs; with a regular file there, each call's stdin is a pipe of its own or
/// /dev/null, never that file (age's probes and the sts call /dev/null; the decrypts, the encrypt and the put a pipe).
#[test]
fn no_child_starts_before_stdin_is_read_and_none_inherits_it() {
    let w = World::new();
    sources(&w, &jwt(now() + 2 * DAY + 7200));
    let map = w.map(MAP);
    w.imported(&map);
    w.seal(&w.src().join("sealed.env"), "SRC_A=value-a-of-the-test\n");
    w.source("renew.map", "A sealed.env SRC_A required\nJWT_READER_DEVNET - JWT_EXTERNAL required\n");
    let renew = w.src().join("renew.map").display().to_string();
    w.record_stdin();
    let args = ["import", "worker-a", "--map", renew.as_str(), "--update", "--push"];
    let calls = |w: &World| -> Vec<String> {
        let log = fs::read_to_string(w.stdin_log()).unwrap_or_default();
        log.lines().map(str::to_string).collect()
    };
    // A pipe held open and empty for 2 s: the import waits on it and starts no child; then the text, and the end.
    let _ = fs::remove_file(w.age_log());
    let mut child = w.cmd(&args, Who::Ops).env("FAKE_STDIN_LOG", w.stdin_log()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let held = Instant::now();
    while held.elapsed() < Duration::from_secs(2) && child.try_wait().unwrap().is_none() {
        assert!(calls(&w).is_empty(), "a child ran while standard input was still open: {:?}", calls(&w));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(calls(&w).is_empty(), "{:?}", calls(&w));
    let _ = pipe.write_all(format!("JWT_EXTERNAL={}\n", jwt(now() + 30 * DAY)).as_bytes());
    drop(pipe);
    let o = finish(child, RUN_LIMIT, "ai-env with a held stdin");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.age_calls("-d"), 2, "sealed.env and the container");
    let first = calls(&w);
    // A regular file on stdin: no child's stdin is that file.
    fs::remove_file(w.stdin_log()).unwrap();
    let file = w.root().join("piped.env");
    fs::write(&file, format!("JWT_EXTERNAL={}\n", jwt(now() + 40 * DAY))).unwrap();
    let _ = fs::remove_file(w.age_log());
    let o = run(w.cmd(&args, Who::Ops).env("FAKE_STDIN_LOG", w.stdin_log()).stdin(Stdio::from(fs::File::open(&file).unwrap())));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let second = calls(&w);
    // The first push creates the parameter; the second is refused that, then overwrites it: two puts.
    for (what, seen, puts) in [("the held pipe", &first, 1), ("the file", &second, 2)] {
        let kinds = |head: &str| seen.iter().filter(|c| c.starts_with(head)).map(|c| c.rsplit(": ").next().unwrap_or_default().to_string()).collect::<Vec<_>>();
        assert!(seen.iter().all(|c| c.ends_with(": pipe") || c.ends_with(": device")), "{what}: a child's stdin was not its own: {seen:?}");
        assert_eq!(kinds("age -d "), ["pipe", "pipe"], "{what}: {seen:?}");
        assert_eq!(kinds("age -e "), ["pipe"], "{what}: {seen:?}");
        assert!(!kinds("age --version ").is_empty() && kinds("age --version ").iter().all(|k| k == "device"), "{what}: {seen:?}");
        assert_eq!(kinds("aws sts get-caller-identity"), ["device"], "{what}: {seen:?}");
        assert_eq!(kinds("aws ssm put-parameter"), vec!["pipe"; puts], "{what}: {seen:?}");
    }
    assert!(w.sealed().contains("A=value-a-of-the-test\n"), "the sealed source's value");
}
