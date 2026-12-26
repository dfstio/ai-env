//! The owner's rule at the worker: no call without an agent token succeeds. The worker verifies the token itself, with the
//! keys of its own host's ring and for the relay it reached, and holds the call to the token's scope, before a source sees
//! the call. The relay here is a scripted one that passes on whatever a test gives it, as a relay that was taken over would.

mod common;

use std::io::Write;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ai_env_relay_proto::v1::Chunk;
use ai_env_worker::agent_lists::{AgentKeyEntry, ACTIVE, STANDBY};
use ai_env_worker::ai_env_source::scope::{DbEntry, LogsEntry, Narrow, Scope, UrlEntry};
use ai_env_worker::ai_env_source::testkit::temp::echoes;
use ai_env_worker::ai_env_source::testkit::{Scripted, ScriptedSource};
use ai_env_worker::ai_env_source::{Caller, OutputKind, SourceKind};
use ai_env_worker::session::{self, SessionClaims};
use ai_env_worker::{AgentRing, BuildError, Worker, WorkerError};
use common::agent_tokens::{everything, good_token, owner, ring, Issuer, AGENT, NOW};
use common::fake_relay::{invoke, with_token, FakeRelay, Tunnel, RELAY_ID, WAIT};
use common::{builder, certs::pki, sources, test_key};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Set only in the child process `the_log_names_a_token_and_never_holds_one` re-executes.
const CHILD: &str = "AI_ENV_WORKER_LOG_CHILD";
const UNAUTHENTICATED: i32 = 16;
const PERMISSION_DENIED: i32 = 7;
const NOT_FOUND: i32 = 5;

/// A worker running until it is stopped.
struct Running {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<(), WorkerError>>,
}

impl Running {
    fn start(worker: Worker) -> Running {
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(worker.run_until(async move {
            let _ = stopped.await;
        }));
        Running { stop, task }
    }

    async fn end(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

fn rid(i: usize) -> String {
    format!("0199a1b2-0000-7000-8000-{i:012}")
}

/// A source of this kind that answers every call it gets with `{}` and writes it down.
fn scripted(name: &str, kind: SourceKind, honors: bool) -> Arc<ScriptedSource> {
    let source = ScriptedSource::new(sources::descriptor(name, OutputKind::Json).kind(kind)).with_honors_scope(honors);
    for _ in 0..32 {
        source.push(Scripted::Json(serde_json::json!({})));
    }
    Arc::new(source)
}

/// The refusal of a call that was answered with one empty final chunk.
fn refusal(chunks: &[Chunk]) -> (i32, String) {
    assert!(chunks.len() == 1 && chunks[0].r#final && chunks[0].data.is_empty(), "one final chunk without data: {chunks:?}");
    let e = chunks[0].error.as_ref().expect("an error");
    (e.code, e.message.clone())
}

/// `get` on `source` under `token`.
async fn get(tunnel: &mut Tunnel, i: usize, source: &str, op: &str, token: &str) -> Vec<Chunk> {
    tunnel.send(with_token(invoke(&rid(i), source, op, "{}", 30_000, (0, 0, 0)), token)).await;
    tunnel.call(&rid(i), WAIT).await
}

fn ran(chunks: &[Chunk]) -> bool {
    chunks.last().is_some_and(|c| c.r#final && c.error.is_none() && c.data == b"{}")
}

/// `token` with one character of its signature changed.
fn tampered(token: &str) -> String {
    let at = token.rfind('.').expect("a signature") + 100;
    let other = if token.as_bytes()[at] == b'A' { "B" } else { "A" };
    format!("{}{other}{}", &token[..at], &token[at + 1..])
}

/// The owner's rule: without a token, or with one that has ended, is of another key or is for another relay, no call
/// succeeds, and the source is never asked. All of them hear the same words.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_call_without_a_good_agent_token_ever_runs() {
    let standby = Issuer::new("mac");
    let ending = Issuer::new("laptop");
    let entries = [
        owner().entry(ACTIVE),
        standby.entry(STANDBY),
        // Its key ends in an hour, so a token of a day outlives it.
        AgentKeyEntry { not_after: "2027-01-15T09:00:00Z".into(), ..ending.entry(ACTIVE) },
    ];
    let mut relay = FakeRelay::start(&pki().relay_a);
    let source = scripted("test-json", SourceKind::Other, true);
    let worker = builder(&relay).agent_ring(AgentRing::of(&entries).expect("a ring")).source(source.clone()).build().expect("builds");
    let worker = Running::start(worker);
    let mut tunnel = relay.tunnel(WAIT).await;

    // The service token of a chat, by which the relay knows it: not an agent token, whoever sends it here.
    let service = SessionClaims {
        kid: "mac".into(),
        aud: RELAY_ID.into(),
        caller_id: "mac".into(),
        session_id: rid(1),
        chat_id: None,
        grant_id: "default".into(),
        vm_id: "microvm-0199a1b2-0000-7000-8000-000000000001".into(),
        iat: NOW,
        exp: NOW + 3600,
    };
    let service = session::mint_for(&test_key(1), &service, RELAY_ID, NOW).expect("a service token");
    let unsigned = format!("{}.", good_token().rsplit_once('.').expect("a signature").0);
    let refused = [
        ("no token", String::new()),
        ("an ended token", owner().mint(|c| (c.iat, c.ttl, c.exp) = (NOW - 3_600, 3_600, NOW))),
        ("a token of another key", Issuer::new("mac").mint(|_| {})),
        ("a token for another relay", owner().mint(|c| c.aud = "relay-other".into())),
        ("a token from the future", owner().mint(|c| (c.iat, c.exp) = (NOW + 3_600, NOW + 90_000))),
        ("a token that outlives its key", ending.mint(|_| {})),
        ("a token in another issuer's name", owner().mint(|c| c.iss = "laptop".into())),
        ("a changed token", tampered(good_token())),
        ("a token without its signature", unsigned),
        ("a service token", service),
        ("a text", "planted".into()),
    ];
    for (i, (what, token)) in refused.iter().enumerate() {
        let answer = get(&mut tunnel, i, "test-json", "get", token).await;
        assert_eq!(refusal(&answer), (UNAUTHENTICATED, "agent token refused".into()), "{what}");
        assert!(source.calls().is_empty(), "{what} reached the source");
    }

    // The same call on the same tunnel under a good token, of the key in use and of the one that waits, runs.
    for (i, token) in [good_token().to_string(), standby.mint(|_| {}), ending.mint(|c| (c.ttl, c.exp) = (3_600, NOW + 3_600))].iter().enumerate() {
        assert!(ran(&get(&mut tunnel, 50 + i, "test-json", "get", token).await), "good token {i}");
    }
    assert_eq!(source.calls().len(), 3);
    worker.end().await;
}

/// The owner's rule: a call outside its token's scope never runs. It hears `not granted`, whether what it names exists or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_call_outside_its_tokens_scope_ever_runs() {
    let mut relay = FakeRelay::start(&pki().relay_a);
    let (open, closed) = (scripted("test-open", SourceKind::Other, true), scripted("test-closed", SourceKind::Other, true));
    let logs = scripted("test-logs", SourceKind::Logs, false);
    let worker = Running::start(builder(&relay).source(open.clone()).source(closed.clone()).source(logs.clone()).build().expect("builds"));
    let mut tunnel = relay.tunnel(WAIT).await;
    let url = |source: &str, op: &str, paths: Option<Vec<String>>| Scope { url: vec![UrlEntry { source: source.into(), ops: vec![op.into()], paths }], ..Scope::default() };
    let to_logs = |lines: Option<u32>| LogsEntry { source: "test-logs".into(), ops: vec!["get".into()], units: None, lookback_s: None, lines };
    let token = |scope: Scope| owner().mint(|c| c.scope = scope);

    let narrow = token(url("test-open", "get", None));
    // Another source, one that does not exist, another op, one that does not exist: one answer.
    let cases = [("test-closed", "get"), ("test-none", "get"), ("test-open", "put"), ("test-none", "none"), ("TEST-OPEN", "get"), ("test-open", "")];
    for (i, (source, op)) in cases.into_iter().enumerate() {
        assert_eq!(refusal(&get(&mut tunnel, i, source, op, &narrow).await), (PERMISSION_DENIED, "not granted".into()), "{source}/{op}");
    }
    // An entry of another class than the source's, a narrowing that the source does not apply, paths where there are none.
    let database = Scope { db: vec![DbEntry { source: "test-*".into(), ops: vec!["*".into()], tables: None }], ..Scope::default() };
    for (i, (source, scope)) in [
        ("test-open", database.clone()),
        ("test-logs", database),
        ("test-logs", url("test-*", "*", None)),
        ("test-logs", Scope { logs: vec![to_logs(Some(20))], ..Scope::default() }),
        // The narrow entry comes first and decides, though a wider one follows it.
        ("test-logs", Scope { logs: vec![to_logs(Some(20)), to_logs(None)], ..Scope::default() }),
        ("test-open", url("test-open", "get", Some(vec!["/v1/".into()]))),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(refusal(&get(&mut tunnel, 20 + i, source, "get", &token(scope)).await), (PERMISSION_DENIED, "not granted".into()), "case {i}");
    }
    assert!(open.calls().is_empty() && closed.calls().is_empty() && logs.calls().is_empty(), "no source was asked");

    // Within the scope the answers say what there is, and the calls run.
    let wide = token(url("test-*", "*", None));
    assert_eq!(refusal(&get(&mut tunnel, 40, "test-none", "get", &wide).await), (NOT_FOUND, "no source test-none on this worker".into()));
    assert_eq!(refusal(&get(&mut tunnel, 41, "test-open", "put", &wide).await), (NOT_FOUND, "source test-open has no op put".into()));
    assert!(ran(&get(&mut tunnel, 42, "test-open", "get", &narrow).await));
    assert!(ran(&get(&mut tunnel, 43, "test-logs", "get", &token(Scope { logs: vec![to_logs(None)], ..Scope::default() })).await));
    assert_eq!((open.calls().len(), closed.calls().len(), logs.calls().len()), (1, 0, 1));
    worker.end().await;
}

/// A refused token says nothing of what exists: the token comes before the source, the op and the params.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_token_is_asked_before_anything_is_looked_up() {
    let mut relay = FakeRelay::start(&pki().relay_a);
    let slow = Arc::new(ScriptedSource::new(sources::descriptor("test-slow", OutputKind::Json)).then(Scripted::Hang));
    let worker = Running::start(builder(&relay).source(slow.clone()).build().expect("builds"));
    let mut tunnel = relay.tunnel(WAIT).await;
    let bad = Issuer::new("mac").mint(|_| {});
    for (i, (source, op, params)) in [("test-slow", "get", "{}"), ("test-none", "get", "{}"), ("test-slow", "none", "{}"), ("test-slow", "get", "planted")].into_iter().enumerate() {
        for (j, token) in ["", bad.as_str()].into_iter().enumerate() {
            let id = rid(10 * i + j);
            tunnel.send(with_token(invoke(&id, source, op, params, 30_000, (0, 0, 0)), token)).await;
            assert_eq!(refusal(&tunnel.call(&id, WAIT).await), (UNAUTHENTICATED, "agent token refused".into()), "{source}/{op} {params}");
        }
    }
    assert!(slow.calls().is_empty());

    // An id in flight is dropped as ever, with a token or without one: the call that has it goes on.
    tunnel.send(invoke(&rid(90), "test-slow", "get", "{}", 30_000, (0, 0, 0))).await;
    tunnel.send(with_token(invoke(&rid(90), "test-slow", "get", "{}", 30_000, (0, 0, 0)), "")).await;
    assert_eq!(refusal(&get(&mut tunnel, 91, "test-slow", "get", "").await).0, UNAUTHENTICATED, "the frame after it was read");
    assert_eq!((tunnel.seen(&rid(90)), slow.calls().len()), (0, 1));
    worker.end().await;
}

/// A token is asked at each call and at its start alone: one that ends stops the next call, not the one that runs.
#[tokio::test(start_paused = true)]
async fn a_token_that_ends_opens_no_further_call() {
    let mut relay = FakeRelay::start(&pki().relay_a);
    let done = || Box::new(Scripted::Json(serde_json::json!({})));
    let source = Arc::new(
        ScriptedSource::new(sources::descriptor("test-slow", OutputKind::Json))
            .then(Scripted::Delay(Duration::from_secs(20), done()))
            .then(Scripted::Delay(Duration::from_secs(1), done())),
    );
    let worker = Running::start(builder(&relay).max_in_flight(1).source(source.clone()).build().expect("builds"));
    let mut tunnel = relay.tunnel(WAIT).await;
    // Five seconds are left of it.
    let token = owner().mint(|c| (c.iat, c.ttl, c.exp) = (NOW - 3_595, 3_600, NOW + 5));
    for i in 0..2 {
        tunnel.send(with_token(invoke(&rid(i), "test-slow", "get", "{}", 60_000, (0, 0, 0)), &token)).await;
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(refusal(&get(&mut tunnel, 2, "test-slow", "get", &token).await), (UNAUTHENTICATED, "agent token refused".into()));
    // The call that ran and the one that waited were both admitted in its time.
    for i in 0..2 {
        assert!(ran(&tunnel.call(&rid(i), Duration::from_secs(60)).await), "call {i}");
    }
    assert_eq!(source.calls().len(), 2);
    worker.end().await;
}

/// A source sees the caller that the token names and what the token holds the call to, from the queue too: nothing of
/// what the relay says of the caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_sees_the_tokens_agent_and_its_narrowing() {
    let mut relay = FakeRelay::start(&pki().relay_a);
    let source = Arc::new(
        ScriptedSource::new(sources::descriptor("test-logs", OutputKind::Json).kind(SourceKind::Logs))
            .with_honors_scope(true)
            .then(Scripted::Delay(Duration::from_millis(100), Box::new(Scripted::Json(serde_json::json!({})))))
            .then(Scripted::Json(serde_json::json!({})))
            .then(Scripted::Json(serde_json::json!({}))),
    );
    let plain = scripted("test-plain", SourceKind::Logs, false);
    let worker = Running::start(builder(&relay).max_in_flight(1).source(source.clone()).source(plain).build().expect("builds"));
    let mut tunnel = relay.tunnel(WAIT).await;
    let honors: Vec<(String, bool)> = tunnel.catalog.as_ref().expect("a catalog").sources.iter().map(|s| (s.name.clone(), s.honors_scope)).collect();
    assert_eq!(honors, [("test-logs".to_string(), true), ("test-plain".to_string(), false)], "the catalog says which source applies a scope");

    let entry = LogsEntry { source: "test-*".into(), ops: vec!["get".into()], units: Some(vec!["app.service".into()]), lookback_s: Some(600), lines: Some(20) };
    let token = owner().mint(|c| c.scope = Scope { logs: vec![entry], ..Scope::default() });
    // The first runs, the second waits in the queue behind it.
    for i in 0..2 {
        tunnel.send(with_token(invoke(&rid(i), "test-logs", "get", "{}", 30_000, (0, 0, 0)), &token)).await;
    }
    for i in 0..2 {
        assert!(ran(&tunnel.call(&rid(i), WAIT).await), "call {i}");
    }
    assert!(ran(&get(&mut tunnel, 2, "test-logs", "get", good_token()).await));
    let calls = source.calls();
    assert!(calls.iter().all(|c| c.caller == Caller::new("mac", AGENT, "", "")), "{calls:?}");
    let held = Narrow { units: Some(vec!["app.service".into()]), lookback_s: Some(600), lines: Some(20), ..Narrow::default() };
    assert_eq!(calls.iter().map(|c| &c.narrow).collect::<Vec<_>>(), [&held, &held, &Narrow::default()]);
    worker.end().await;
}

/// There is no worker without a ring, so there is none that serves without a token: `build` says what is missing and
/// where it comes from, an empty ring is refused, and a file that is not root's too.
#[tokio::test]
async fn a_worker_does_not_start_without_a_ring() {
    let relay = FakeRelay::start(&pki().relay_a);
    let bare = || Worker::builder().worker_id("worker-a").relay(common::endpoint(&relay)).signer(common::signer()).source(sources::echo());
    let e = bare().build().err().expect("refused");
    assert_eq!(e, BuildError::MissingAgentRing);
    assert_eq!(
        e.to_string(),
        "no agent ring: a worker serves only calls that bring an agent token, and needs the public keys to verify them with: `ai-env relay token-key show --ring` prints the file"
    );
    assert!(bare().agent_ring(ring()).build().is_ok());
    assert_eq!(AgentRing::of(&[]).expect_err("empty").to_string(), "agent-ring: 0 entries, not 1 to 4");
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("agent-ring.json");
    assert!(AgentRing::read(&path).expect_err("absent").to_string().starts_with(&format!("cannot read {}: ", path.display())));
    std::fs::write(&path, ai_env_worker::agent_lists::render_agent_ring(&[owner().entry(ACTIVE)]).expect("renders")).expect("written");
    let uid = nix::unistd::geteuid().as_raw();
    if uid != 0 {
        assert_eq!(AgentRing::read(&path).expect_err("not root's").to_string(), format!("{}: is owned by uid {uid}, not root", path.display()));
    }
}

/// What a subscriber wrote.
#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<u8>>>);

impl Write for Written {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("no panic holds it").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Each call's line names the relay's session and the token's `kid` and `jti`; a refusal's line says why; and no line, of
/// this crate or of one below it, at any level, holds a piece of a token. In a process of its own: a log line that another
/// test's thread meets first, with nobody to write it for, is off for the whole process.
#[test]
fn the_log_names_a_token_and_never_holds_one() {
    let exe = std::env::current_exe().expect("this test");
    let out = common::certs::output_within(Command::new(exe).args(["--exact", "the_log_child", "--nocapture", "--test-threads=1"]).env(CHILD, "1"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && stdout.contains("log-child: read"), "{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
}

/// The child half of `the_log_names_a_token_and_never_holds_one` (nothing in the parent).
#[tokio::test]
async fn the_log_child() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let written = Written::default();
    let writer = written.clone();
    let subscriber = tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE).with_ansi(false).with_writer(move || writer.clone()).finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let mut relay = FakeRelay::start(&pki().relay_a);
    let worker = Running::start(builder(&relay).max_in_flight(1).max_queued(1).source(sources::sleeper(1)).source(scripted("test-json", SourceKind::Other, false)).build().expect("builds"));
    let mut tunnel = relay.tunnel(WAIT).await;

    let named = |jti: &str| owner().mint(|c| c.jti = jti.into());
    let (good, ended, narrow) = (
        named("0199a1b2-0000-7000-8000-00000000a001"),
        owner().mint(|c| (c.iat, c.ttl, c.exp, c.jti) = (NOW - 3_600, 3_600, NOW, "0199a1b2-0000-7000-8000-00000000a002".into())),
        owner().mint(|c| {
            c.jti = "0199a1b2-0000-7000-8000-00000000a003".into();
            c.scope = Scope { url: vec![], logs: vec![], ..everything() };
        }),
    );
    let foreign = Issuer::new("mac").mint(|c| c.jti = "0199a1b2-0000-7000-8000-00000000a004".into());
    assert!(ran(&get(&mut tunnel, 1, "test-json", "get", &good).await));
    for (i, token) in [&ended, &foreign, &String::new()].into_iter().enumerate() {
        assert_eq!(refusal(&get(&mut tunnel, 2 + i, "test-json", "get", token).await).0, UNAUTHENTICATED);
    }
    assert_eq!(refusal(&get(&mut tunnel, 5, "test-json", "get", &narrow).await).0, PERMISSION_DENIED);
    // One that never started: cancelled in the queue.
    tunnel.send(with_token(invoke(&rid(6), "test-sleeper", "get", "{}", 30_000, (0, 0, 0)), &good)).await;
    tunnel.send(with_token(invoke(&rid(7), "test-json", "get", "{}", 30_000, (0, 0, 0)), &good)).await;
    tunnel.send(common::fake_relay::cancel(&rid(7))).await;
    assert_eq!(refusal(&tunnel.call(&rid(7), WAIT).await).0, 1);
    worker.end().await;
    drop(guard);

    let text = String::from_utf8(written.0.lock().expect("no panic holds it").clone()).expect("UTF-8");
    let line = |i: usize, message: &str| {
        let lines: Vec<&str> = text.lines().filter(|l| l.contains(message) && l.contains(&format!("request_id={}", rid(i)))).collect();
        assert_eq!(lines.len(), 1, "{message} of call {i}: {lines:?}");
        lines[0].to_string()
    };
    let kid = owner().kid();
    let session = "caller_id=mac session_id=0199a1b2-0000-7000-8000-000000000002";
    for (i, jti, outcome) in [(1, "00000000a001", "ok"), (5, "00000000a003", "PERMISSION_DENIED"), (7, "00000000a001", "CANCELLED")] {
        let call = line(i, "relay call");
        assert!(call.contains(&format!("{session} kid={kid} jti=0199a1b2-0000-7000-8000-{jti} outcome=\"{outcome}\"")), "{call}");
    }
    for (i, fault, jti) in [(2, "expired", "0199a1b2-0000-7000-8000-00000000a002"), (3, "unknown_kid", ""), (4, "missing", "")] {
        let refused = line(i, "agent token refused");
        assert!(refused.contains("WARN") && refused.contains(&format!("fault=\"{fault}\" jti={jti}")), "{refused}");
        let call = line(i, "relay call");
        assert!(call.contains(&format!("{session} kid= jti= outcome=\"UNAUTHENTICATED\"")), "{call}");
    }
    assert!(text.contains("TRACE") && !text.contains("00000000a004"), "every level is there; an id is named once its signature is good");
    for token in [&good, &ended, &narrow, &foreign] {
        for part in token.split('.') {
            assert!(!echoes(&text, part), "a line holds a piece of a token");
        }
    }
    println!("log-child: read");
}
