//! The template's sources against ai-env-source's conformance checks (P-R85): offline, so the
//! `HttpJsonSource` below never reaches its address, and no `journalctl` runs. What a token's scope and a redirect
//! open of an HTTP API, on a server of the test's. Its binary's keys, its client certificate config (WM-T57), and what it
//! refuses to start without, offline too; and `run`'s stop on SIGINT and SIGTERM though its parent blocked both (R-162),
//! against a relay address that refuses every dial.

/// The binary's own code, which the tests start with another reader of the ring file ([`as_worker`]).
#[allow(dead_code)]
#[path = "../src/main.rs"]
mod my_worker;

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ai_env_source::scope::Narrow;
use ai_env_source::testkit::{assert_conforms, context};
use ai_env_source::{Body, CallRequest, DataSource, Limits, SourceError};
use ai_env_worker::agent_lists::{key_entry, parse_agent_ring, render_agent_ring, ACTIVE};
use ai_env_worker::certs::{self, ClientPoint};
use ai_env_worker::keys;
use ai_env_worker::mldsa::MlDsa65Key;
use ai_env_worker::{AgentRing, JournaldSource, RelayEndpoint};
use my_worker::{config, sources};
use nix::sys::signal::{kill, SigSet, Signal};
use nix::unistd::Pid;
use serde_json::json;

/// This package's binary, as cargo built it for its tests (its name follows the package's).
const BIN: &str = env!(concat!("CARGO_BIN_EXE_", env!("CARGO_PKG_NAME")));
/// Set only in the processes that [`as_worker`] starts: the worker's arguments, a JSON array.
const CHILD: &str = "AI_ENV_WORKER_TEST_ARGS";

/// The binary's `start` with these arguments in a process of its own, except that it takes a ring file of any owner: the
/// binary takes root's alone, and no test can make one. The process prints a test's lines too.
fn as_worker(args: &[&str]) -> Command {
    let mut cmd = Command::new(std::env::current_exe().expect("this test"));
    cmd.args(["--exact", "the_worker_child", "--nocapture", "--test-threads=1", "--quiet"]).env(CHILD, json!(args).to_string());
    cmd
}

/// The child half of [`as_worker`] (nothing in the parent).
#[test]
fn the_worker_child() {
    let Ok(args) = std::env::var(CHILD) else { return };
    let args: Vec<String> = serde_json::from_str(&args).expect("its arguments");
    let args = std::iter::once("my-worker".to_string()).chain(args).map(OsString::from).collect();
    let code = my_worker::start(args, |path| Ok(AgentRing::of(&parse_agent_ring(&std::fs::read_to_string(path)?)?)?));
    std::process::exit(i32::from(code));
}

/// `check --offline` of a config, by [`as_worker`]: its `config ok` line, or its stderr.
fn check_offline(config: &str) -> Result<String, String> {
    let out = as_worker(&["check", "--config", config, "--offline"]).output().expect("this test runs");
    let line = stdout(&out).lines().find(|l| l.starts_with("config ok: ")).map(str::to_string);
    if out.status.success() {
        Ok(line.expect("its one line"))
    } else {
        Err(stderr(&out))
    }
}

/// A ring file of one new key at `path`, as `ai-env relay token-key show --ring` prints it.
fn write_ring(path: &str) {
    let key = MlDsa65Key::generate().expect("a key");
    std::fs::write(path, render_agent_ring(&[key_entry("mac", key.public_key(), "2099-12-31T23:59:59Z", ACTIVE)]).expect("a ring")).expect("the ring file");
}

#[tokio::test]
async fn the_example_sources_conform() {
    assert_conforms(Arc::new(sources::EchoSource::new("example-echo"))).await;
    assert_conforms(Arc::new(sources::HttpJsonSource::new("example-http", "http://127.0.0.1:9", vec!["/v1/".into()], None))).await;
    assert_conforms(Arc::new(JournaldSource::new("example-journal", vec!["example.service".into()]).expect("a source"))).await;
}

/// `HttpJsonSource` refuses, before any I/O, a path outside its prefixes and one the URL parser would read
/// otherwise: percent-encoded dots, a backslash, a prefix not on a segment boundary, a query, a fragment, a
/// control character (the parser drops it, and `.\t.` becomes `..`).
#[tokio::test]
async fn the_http_source_refuses_paths_outside_its_prefixes() {
    let source = sources::HttpJsonSource::new("example-http", "http://127.0.0.1:9", vec!["/v1/status".into()], None);
    let get = |path: &str| source.call(CallRequest::new("get", json!({ "path": path })), context("example-http", Limits::DEFAULT, Duration::from_secs(2)));
    let refused = [
        "/v1/status/%2e%2e/%2e%2e/admin",
        "/v1/status/.%2E/admin",
        "/v1/status\\%2e%2e\\admin",
        "/v1/status\\..\\admin",
        "/v1/statusX",
        "/v1/status/../admin",
        "/v1/status/.\t./admin",
        "/v1/status/\n",
        "/v1/status/ x",
        "/v1/status?admin=1",
        "/v1/status#admin",
        "/v1/status/é",
        "v1/status",
        "/v2/status",
        "",
    ];
    for path in refused {
        match get(path).await {
            Err(SourceError::InvalidArgument(m)) => assert_eq!(m, "params: path is not allowed", "{path:?}"),
            other => panic!("{path:?} is refused before any I/O: {other:?}"),
        }
    }
    // These pass the check (the request then fails on the closed port, whatever the error).
    for path in ["/v1/status", "/v1/status/", "/v1/status/x.json"] {
        assert!(!matches!(get(path).await, Err(SourceError::InvalidArgument(_))), "{path:?} is allowed");
    }
}

/// An HTTP server that answers `/v1/moved` with a redirect to `/v2/admin` and every other path with its own name, and the
/// paths it was asked.
fn http_server() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().map_while(Result::ok) {
            let mut reader = BufReader::new(stream);
            let lines: Vec<String> = reader.by_ref().lines().map_while(Result::ok).take_while(|l| !l.is_empty()).collect();
            let path = lines.first().and_then(|l| l.split(' ').nth(1)).unwrap_or_default().to_string();
            let body = json!({ "path": path }).to_string();
            let head = if path == "/v1/moved" { "302 Found\r\nLocation: /v2/admin" } else { "200 OK" };
            seen.lock().expect("no panic holds it").push(path);
            let _ = write!(reader.into_inner(), "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    (format!("http://127.0.0.1:{port}"), asked)
}

/// A path must be under the token's paths and under the source's own. Neither a redirect nor a path that is no path leads
/// around them: what is refused is never asked of the API.
#[tokio::test]
async fn a_scopes_paths_narrow_the_http_source() {
    let (base_url, asked) = http_server();
    let source = sources::HttpJsonSource::new("example-http", base_url, vec!["/v1/".into(), "/v3/*/status".into()], None);
    assert!(source.honors_scope(), "it applies a token's paths");
    let get = |path: &str, paths: Option<&[&str]>| {
        let narrow = Narrow { paths: paths.map(|p| p.iter().map(|s| s.to_string()).collect()), ..Narrow::default() };
        source.call(CallRequest::new("get", json!({ "path": path })), context("example-http", Limits::DEFAULT, Duration::from_secs(20)).narrowed(narrow))
    };
    let not_granted = || SourceError::PermissionDenied("not granted".into());
    let not_allowed = || SourceError::InvalidArgument("params: path is not allowed".into());
    for (path, scope, want) in [
        // Of the source's, and not of the token's.
        ("/v1/users", &["/v1/status"][..], not_granted()),
        ("/v1/statusX", &["/v1/status"], not_granted()),
        ("/v1/status/../users", &["/v1/status"], not_granted()),
        ("/v1/status/%2e%2e/users", &["/v1/status"], not_granted()),
        ("/v3/a/b/status", &["/v3/*/status"], not_granted()),
        ("", &["/"], not_granted()),
        // Of the token's, and not of the source's.
        ("/v2/admin", &["/"], not_allowed()),
        ("/v3/a/users", &["/v3/"], not_allowed()),
    ] {
        assert_eq!(get(path, Some(scope)).await.map(|_| ()), Err(want), "{path:?} under {scope:?}");
    }
    assert!(asked.lock().expect("no panic holds it").is_empty(), "a refused path is never asked");

    for (path, scope) in [("/v1/status", Some(&["/v1/status"][..])), ("/v1/status/x", Some(&["/v1/status"])), ("/v3/a/status", Some(&["/v3/*/status"])), ("/v1/users", None)] {
        let out = get(path, scope).await.unwrap_or_else(|e| panic!("{path}: {e}"));
        assert!(matches!(out.body(), Body::Json(v) if *v == json!({ "path": path })), "{path}: {:?}", out.body());
    }
    let moved = get("/v1/moved", Some(&["/v1/"])).await.map(|_| ());
    assert_eq!(moved, Err(SourceError::Unavailable("http 302".into())));
    assert_eq!(*asked.lock().expect("no panic holds it"), ["/v1/status", "/v1/status/x", "/v3/a/status", "/v1/users", "/v1/moved"], "the redirect is not followed");

    // A config's path that could allow nothing is refused at the start.
    for bad in ["", "v1/", "/v1/../", "/v1?x"] {
        let e = sources::build_sources(&[config::SourceConfig::HttpJson { name: "example-http".into(), base_url: "http://127.0.0.1:9".into(), paths: vec!["/v1/".into(), bad.into()], timeout_ms: None }]);
        assert!(e.err().expect("refused").to_string().starts_with("source example-http: paths[1] is no path"), "{bad:?}");
    }
    let e = sources::build_sources(&[config::SourceConfig::Journald { name: "example-journal".into(), units: vec!["example".into()] }]);
    assert_eq!(e.err().expect("refused").to_string(), "source example-journal: units[0]: a full unit name with its type, such as name.service");
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("the binary runs")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).expect("UTF-8")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// WM-T57: `tls-keygen` writes the worker's 0600 P-256 key and prints its point and the next command; a config
/// takes the client certificate and its key together or not at all, the key read as the worker key is (R-119),
/// refuses a misspelt key, and `check` presents the pair.
#[test]
fn tls_keygen_writes_its_key_and_the_config_takes_both_files() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tls-keygen");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory");
    let path = |name: &str| dir.join(name).display().to_string();

    let key = path("relay-client.key");
    let out = run(&["tls-keygen", "--out", &key]);
    assert!(out.status.success(), "{}", stderr(&out));
    let printed = stdout(&out);
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 2, "two lines: {printed:?}");
    assert!(lines[0].len() == 93 && lines[0].starts_with("p256:"), "{}", lines[0]);
    let first_point = ClientPoint::parse_text(lines[0]).expect("a P-256 point's text");
    let next = format!(
        "next, on the Mac: ai-env as deployer -- ai-env relay allow <worker-id> --key <its key> --sources <its globs> --tls-key {}; the certificate it prints goes to relay_client_cert",
        lines[0]
    );
    assert_eq!(lines[1], next);
    assert_eq!(std::fs::metadata(&key).expect("the key").permissions().mode() & 0o777, 0o600);
    let first = keys::read_private_pem(Path::new(&key)).expect("the one reader of key files");

    // Again: refused without --force, the key unchanged; replaced with it.
    let again = run(&["tls-keygen", "--out", &key]);
    assert!(!again.status.success() && stderr(&again).contains("already exists: --force replaces it"), "{}", stderr(&again));
    assert!(keys::read_private_pem(Path::new(&key)).expect("read") == first, "the key unchanged");
    let forced = run(&["tls-keygen", "--out", &key, "--force"]);
    assert!(forced.status.success(), "{}", stderr(&forced));
    let point = ClientPoint::parse_text(stdout(&forced).lines().next().unwrap_or_default()).expect("a point");
    assert_ne!(point, first_point, "a new key, a new point");
    assert!(keys::read_private_pem(Path::new(&key)).expect("read") != first, "the key replaced");

    // The certificate the deployer would issue for the printed point (here under a CA of the test's).
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
    let ca = certs::relay_ca(now).expect("a CA");
    std::fs::write(path("relay-ca.pem"), certs::pem("CERTIFICATE", &ca.cert_der)).expect("the CA");
    let cert_der = certs::client_leaf(&ca, "example-worker", &point, now, now + 86_400).expect("a client certificate");
    let cert_pem = certs::pem("CERTIFICATE", &cert_der);
    std::fs::write(path("relay-client.pem"), &cert_pem).expect("the certificate");
    let key_pem = keys::read_private_pem(Path::new(&key)).expect("the key");
    assert!(RelayEndpoint::new("203.0.113.10:443").expect("an address").client_identity(cert_pem.as_bytes(), &key_pem).is_ok(), "the key of the printed point");
    let worker_key = path("worker.key");
    assert!(run(&["keygen", "--out", &worker_key]).status.success());
    write_ring(&path("agent-ring.json"));

    let config = |name: &str, extra: &str| {
        let p = path(name);
        std::fs::write(&p, extra.to_string() + &worker_toml("203.0.113.10:443", &path("relay-ca.pem"), &path("agent-ring.json"), &worker_key)).expect("a config");
        p
    };
    let cert_line = format!("relay_client_cert = {:?}\n", path("relay-client.pem"));
    let key_line = format!("relay_client_key = {key:?}\n");
    for (name, extra) in [("cert-alone.toml", cert_line.clone()), ("key-alone.toml", key_line.clone())] {
        let p = config(name, &extra);
        let e = config::Config::load(Path::new(&p)).expect_err("one of the two");
        assert_eq!(format!("{e:#}"), format!("{p}: relay_client_cert and relay_client_key go together"));
        let out = run(&["check", "--config", &p, "--offline"]);
        assert!(!out.status.success() && stderr(&out).contains("relay_client_cert and relay_client_key go together"), "{}", stderr(&out));
    }
    let both = config("both.toml", &format!("{cert_line}{key_line}"));
    let loaded = config::Config::load(Path::new(&both)).expect("both");
    assert!(loaded.relay_client_cert.is_some() && loaded.relay_client_key.is_some());
    let line = check_offline(&both).expect("a worker");
    assert!(line.starts_with("config ok: worker example-worker, 1 source(s), key fp "), "{line}");
    // The certificate in the file, by what `ai-env relay status` shows of the entry's tls_fp (RO-4).
    assert!(line.ends_with(&format!(", cert fp {}", &certs::tls_fp(&cert_der)[..16])), "{line}");
    let neither = config("neither.toml", "");
    let line = check_offline(&neither).expect("a worker");
    assert!(!line.contains("cert fp"), "no certificate, no fingerprint: {line}");

    // The binary reads relay_client_key as it reads the worker key (R-119's one reader): a key file with group or
    // other bits, or a symlink to the key, is refused at build.
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let out = run(&["check", "--config", &both, "--offline"]);
    let refused = format!("my-worker: {key}: has mode 0644: a key file is 0600 (chmod 600)");
    assert!(!out.status.success() && stderr(&out).contains(&refused), "{}", stderr(&out));
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    let link = path("relay-client-link.key");
    std::os::unix::fs::symlink(&key, &link).expect("a symlink");
    let linked = config("linked.toml", &format!("{cert_line}relay_client_key = {link:?}\n"));
    let out = run(&["check", "--config", &linked, "--offline"]);
    let refused = format!("my-worker: {link}: is a symlink: point the config at the key file itself");
    assert!(!out.status.success() && stderr(&out).contains(&refused), "{}", stderr(&out));
    assert!(check_offline(&both).is_ok(), "the key file itself, 0600");

    // A misspelt key is refused (R-122's `deny_unknown_fields`): ignored, neither real key would be set, `check` would
    // say ok, and a relay that requires a client certificate would refuse the worker at TLS.
    let typo = config("typo.toml", "relay_client_crt = \"x\"\n");
    let out = run(&["check", "--config", &typo, "--offline"]);
    assert!(!out.status.success() && stderr(&out).contains("unknown field `relay_client_crt`"), "{}", stderr(&out));

    // A certificate of another key is refused at build.
    let other_key = certs::client_key().expect("another key");
    let other = certs::client_leaf(&ca, "example-worker", &certs::client_point(&other_key).expect("its point"), now, now + 86_400).expect("a certificate");
    std::fs::write(path("relay-client.pem"), certs::pem("CERTIFICATE", &other)).expect("another certificate");
    let out = run(&["check", "--config", &both, "--offline"]);
    assert!(!out.status.success() && stderr(&out).contains("the client key does not match the client certificate"), "{}", stderr(&out));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `keygen` makes an Ed25519 key, `keygen --pq` an ML-DSA-65 one: a 0600 file, one line, the same line from `pubkey`,
/// and a worker of it.
#[test]
fn keygen_makes_either_key() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("keygen");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory");
    let path = |name: &str| dir.join(name).display().to_string();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
    std::fs::write(path("relay-ca.pem"), certs::pem("CERTIFICATE", &certs::relay_ca(now).expect("a CA").cert_der)).expect("the CA");
    write_ring(&path("agent-ring.json"));
    for (name, pq, prefix, len) in [("ed25519.key", None, "ed25519:", 52), ("mldsa.key", Some("--pq"), "mldsa65:", 72)] {
        let key = path(name);
        let make = |force: Option<&str>| {
            let mut args = vec!["keygen", "--out", &key];
            args.extend(pq);
            args.extend(force);
            run(&args)
        };
        let out = make(None);
        assert!(out.status.success(), "{}", stderr(&out));
        let printed = stdout(&out);
        assert!(printed.lines().count() == 1 && printed.trim_end().len() == len && printed.starts_with(prefix), "{printed:?}");
        assert_eq!(std::fs::metadata(&key).expect("the key").permissions().mode() & 0o777, 0o600);
        assert_eq!(stdout(&run(&["pubkey", "--key", &key])), printed);
        let again = make(None);
        assert!(!again.status.success() && stderr(&again).contains("already exists: --force replaces it"), "{}", stderr(&again));
        assert_eq!(stdout(&run(&["pubkey", "--key", &key])), printed, "the key unchanged");

        let config = path("worker.toml");
        std::fs::write(&config, worker_toml("203.0.113.10:443", &path("relay-ca.pem"), &path("agent-ring.json"), &key)).expect("a config");
        let fp = keys::read_key_file(Path::new(&key)).expect("the key").public_key().fingerprint();
        assert_eq!(check_offline(&config), Ok(format!("config ok: worker example-worker, 1 source(s), key fp {fp}")));

        let forced = make(Some("--force"));
        assert!(forced.status.success() && stdout(&forced) != printed && stdout(&forced).starts_with(prefix), "a new key: {}", stderr(&forced));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A config of one echo source.
fn worker_toml(relay: &str, ca: &str, ring: &str, key: &str) -> String {
    format!(
        "worker_id = \"example-worker\"\nrelay = {relay:?}\nserver_name = \"ai-env-relay\"\nexpect_relay_id = \"ai-env-relay\"\nrelay_ca = {ca:?}\nagent_ring = {ring:?}\nsigner = \"file\"\nkey_file = {key:?}\n\n[[source]]\nkind = \"echo\"\nname = \"example-echo\"\n"
    )
}

/// No worker starts that could not verify an agent token: not without `agent_ring` or `expect_relay_id`, nor with a ring
/// file that is absent, empty, a symlink or anybody's but root's. `run` and `check` refuse alike.
#[test]
fn a_worker_does_not_start_without_the_owners_keys() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agent-ring");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory");
    let path = |name: &str| dir.join(name).display().to_string();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
    std::fs::write(path("relay-ca.pem"), certs::pem("CERTIFICATE", &certs::relay_ca(now).expect("a CA").cert_der)).expect("the CA");
    let (key, ring, config) = (path("worker.key"), path("agent-ring.json"), path("worker.toml"));
    assert!(run(&["keygen", "--out", &key]).status.success());
    let full = |ring: &str| worker_toml("127.0.0.1:1", &path("relay-ca.pem"), ring, &key);
    // Both commands of the binary itself.
    let refused = |text: &str, why: &str| {
        std::fs::write(&config, text).expect("a config");
        for args in [&["check", "--config", &config, "--offline"][..], &["check", "--config", &config], &["run", "--config", &config]] {
            let out = run(args);
            assert!(out.status.code() == Some(1) && stderr(&out).contains(why), "{args:?}: {:?}: {}", out.status, stderr(&out));
        }
    };
    let without = |field: &str| full(&ring).lines().filter(|l| !l.starts_with(field)).map(|l| format!("{l}\n")).collect::<String>();
    refused(&without("agent_ring"), "missing field `agent_ring`");
    refused(&without("expect_relay_id"), "missing field `expect_relay_id`");
    refused(&full(&ring), &format!("my-worker: cannot read {ring}: "));
    write_ring(&ring);
    let uid = std::fs::metadata(&ring).expect("the ring").uid();
    if uid != 0 {
        refused(&full(&ring), &format!("my-worker: {ring}: is owned by uid {uid}, not root"));
    }
    let link = path("link.json");
    std::os::unix::fs::symlink(&ring, &link).expect("a symlink");
    refused(&full(&link), &format!("my-worker: {link}: is a symlink: point agent_ring at the file itself"));

    // With a reader that asks nothing of the owner: the file is good, and an empty ring is not.
    std::fs::write(&config, full(&ring)).expect("a config");
    assert!(check_offline(&config).is_ok());
    std::fs::write(&ring, "[]").expect("an empty ring");
    let e = check_offline(&config).expect_err("no key");
    assert!(e.contains("agent-ring: 0 entries, not 1 to 4"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// What `run` logs each time a dial ends (the SDK's line).
const DIAL_ENDED: &str = "the relay tunnel ended; the next dial waits";

/// A worker process, killed (SIGKILL) and reaped when the test ends before it does.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Each line of a child's stderr, as it comes; the channel closes with the stream.
fn lines_of(stream: ChildStderr) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// R-162: `run` stops on SIGINT and on SIGTERM though the thread that started it had both blocked, as a shell that
/// blocked them would: std passes that mask to the child, and `start` unblocks both. The worker logs `stopping` and
/// exits 0 within 10 s of the signal; one still running then is killed. Its relay, 127.0.0.1:1, refuses every dial
/// at once, so it waits between dials when the signal comes.
#[test]
fn run_stops_on_sigint_and_sigterm_started_with_both_blocked() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("stop-signals");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a directory");
    let path = |name: &str| dir.join(name).display().to_string();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs();
    std::fs::write(path("relay-ca.pem"), certs::pem("CERTIFICATE", &certs::relay_ca(now).expect("a CA").cert_der)).expect("the CA");
    let key = path("worker.key");
    assert!(run(&["keygen", "--out", &key]).status.success());
    write_ring(&path("agent-ring.json"));
    let config = path("worker.toml");
    std::fs::write(&config, worker_toml("127.0.0.1:1", &path("relay-ca.pem"), &path("agent-ring.json"), &key)).expect("a config");

    for signal in [Signal::SIGINT, Signal::SIGTERM] {
        // A thread of its own blocks both (this list, not the worker's) and starts the worker: the test's other threads
        // keep their masks. `NO_COLOR` keeps the worker's lines plain in a failure's text.
        let config = config.clone();
        let started = std::thread::spawn(move || {
            [Signal::SIGINT, Signal::SIGTERM].into_iter().collect::<SigSet>().thread_block().expect("both blocked on this thread");
            let mut cmd = as_worker(&["run", "--config", &config]);
            cmd.env("RUST_LOG", "info").env("NO_COLOR", "1");
            cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("the binary runs")
        });
        let mut worker = Killed(started.join().expect("the starting thread"));
        let pid = Pid::from_raw(i32::try_from(worker.0.id()).expect("a pid"));
        let lines = lines_of(worker.0.stderr.take().expect("its stderr"));
        let mut seen: Vec<String> = Vec::new();

        // The second dial's end, not the first's: it comes after `run_until`'s first poll, which polls `shutdown`
        // and so installs both handlers; the first can come out of that same poll, before them.
        let until = Instant::now() + Duration::from_secs(30);
        while seen.iter().filter(|line| line.contains(DIAL_ENDED)).count() < 2 {
            match lines.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(line) => seen.push(line),
                Err(e) => panic!("{signal}: no second dial ended within 30 s ({e}):\n{}", seen.join("\n")),
            }
        }
        kill(pid, signal).expect("the signal");

        // Its stderr to the end, then its status, within 10 s of the signal.
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            match lines.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(line) => seen.push(line),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("{signal}: the worker still runs 10 s after the signal (killed):\n{}", seen.join("\n")),
            }
        }
        let status = loop {
            if let Some(status) = worker.0.try_wait().expect("its status") {
                break status;
            }
            assert!(Instant::now() < until, "{signal}: the worker closed its stderr but still runs 10 s after the signal (killed)");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "{signal}: {status}:\n{}", seen.join("\n"));
        assert!(seen.iter().any(|line| line.ends_with(" stopping")), "{signal}: no `stopping`:\n{}", seen.join("\n"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
