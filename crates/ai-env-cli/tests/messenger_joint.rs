//! The messenger from end to end, offline: the real programs, `ai-env msg` and the wrapper of a chat in a VM, against the
//! relay as production runs it (`RelayApp::run`), over real TLS and in real time, with the relay's own test support around it
//! (crates/ai-env-relay/tests/common: tokens signed here, stand-ins for S3 and DynamoDB). `tests/messenger.rs` has the client
//! alone against that relay, files too; `tests/infra/messenger_msg.rs` and `tests/messenger_chat.rs` have the programs
//! against a stand-in.
mod common;
#[path = "../../ai-env-relay/tests/common/mod.rs"]
mod relays;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use ai_env_cli::bridge::messenger::control::Change;
use ai_env_cli::wire::time::{rfc3339_utc, unix_now};
use ai_env_worker::agent_lists::AgentKeyEntry;
use common::{is_response_to, is_result_for, temp_values, Harness};
use relays::aws::TABLE;
use relays::post::{claims, sign, World};
use relays::rig::{agent_entry, AGENT_KEY_N, RELAY_ID};
use relays::{certs, keys};
use serde_json::{json, Value};

/// The waits for what must happen: no proof of a time. A program that lost the relay comes back after up to 38 s.
const T: Duration = Duration::from_secs(90);

/// The relay with all that is around it, and a Mac with its messenger's folder.
struct Joint {
    world: World,
    root: PathBuf,
    runtime: Option<tokio::runtime::Runtime>,
    _tmp: Option<tempfile::TempDir>,
}

impl Drop for Joint {
    fn drop(&mut self) {
        // The world's clock never ends by itself.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Joint {
    /// Three agents: `lead` and `vm-1` write to each other, `vm-1` and `vm-2` too, and `vm-2` may not write to `lead`.
    fn new() -> Joint {
        let tmp = tempfile::tempdir().expect("a folder");
        let mut joint = Joint::at(&tmp.path().canonicalize().expect("a folder"));
        joint._tmp = Some(tmp);
        joint.token("lead", &["vm-1"]);
        joint.token("vm-1", &["lead", "vm-2"]);
        joint.token("vm-2", &["vm-1"]);
        joint
    }

    /// The Mac whose home is `root`. The relay's clock shows the real time, since the programs look at theirs.
    fn at(root: &Path) -> Joint {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("a runtime");
        let world = runtime.block_on(async {
            let world = World::on_real_time_at(unix_now()).await;
            world.follow_real_time();
            world.switch(true);
            world
        });
        let mut joint = Joint { world, root: root.to_path_buf(), runtime: Some(runtime), _tmp: None };
        std::fs::create_dir_all(joint.folder().join("tokens")).expect("the messenger's folder");
        std::fs::create_dir_all(root.join("project/.git")).expect("a project");
        let authority = certs::ca_pem(&certs::Ca::new("test relay CA", keys::key_seed(11)));
        let relay = json!({"address": joint.world.addr.ip().to_string(), "port": joint.world.addr.port(), "relay_id": RELAY_ID, "authority": authority});
        std::fs::write(joint.folder().join("relay.json"), relay.to_string()).expect("relay.json");
        joint.start();
        joint
    }

    fn folder(&self) -> PathBuf {
        self.root.join("keys/messenger")
    }

    fn block<R>(&self, work: impl std::future::Future<Output = R>) -> R {
        self.runtime.as_ref().expect("a runtime").block_on(work)
    }

    /// The relay's process starts, with a key for the tokens that is good for a year from now, until its port is open.
    fn start(&mut self) {
        let (runtime, world) = (self.runtime.as_ref().expect("a runtime"), &mut self.world);
        runtime.block_on(async {
            world.start().await;
            let year = rfc3339_utc(world.now() + 365 * 86_400);
            world.rig().write_agent_key(&[AgentKeyEntry { not_after: year, ..agent_entry(&["*/*"], &[]) }]);
            world.rig().app.poll_files();
            world.open().await;
        });
    }

    /// Its process ends, in order or not.
    fn end(&mut self, crash: bool) {
        let (runtime, world) = (self.runtime.as_ref().expect("a runtime"), &mut self.world);
        if crash {
            runtime.block_on(world.crash());
        } else {
            runtime.block_on(world.stop());
        }
    }

    /// A token of `name` made now, in its file.
    fn token(&self, name: &str, to: &[&str]) {
        let token = sign(&keys::test_mldsa_key(AGENT_KEY_N), &claims(name, to, self.world.now()));
        std::fs::write(self.folder().join(format!("tokens/{name}.jwt")), token + "\n").expect("a token");
    }

    /// The owner's command, as it goes into the table.
    fn owner(&self, change: &Change) {
        let (operation, request) = change.request(TABLE, self.world.now());
        self.world.cloud.as_ops(operation, &request).expect("written");
    }

    fn until(&self, what: &str, so: impl Fn(&World) -> bool) {
        self.block(self.world.until(what, so));
    }

    /// `ai-env msg --as <name> <args>` in the project, with nothing of the developer's shell.
    fn msg(&self, name: &str, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-env"));
        for (k, _) in std::env::vars_os() {
            if ["AWS_", "PULUMI_", "AI_ENV_", "CLAUDE", "FAKE_"].iter().any(|start| k.to_string_lossy().starts_with(start)) {
                cmd.env_remove(&k);
            }
        }
        cmd.args(["msg", "--as", name]).args(args).current_dir(self.root.join("project"));
        cmd.env("HOME", &self.root).env("AI_ENV_BRIDGE_DIR", self.root.join("bridge")).env("AI_ENV_DIR", self.root.join("keys"));
        cmd.env("AI_ENV_BRIDGE_LAB_OSASCRIPT", "/usr/bin/false");
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd
    }

    /// The same, running.
    fn runs(&self, name: &str, args: &[&str]) -> Running {
        Running::of(self.msg(name, args).spawn().expect("ai-env msg"))
    }

    /// The same to its end: its exit code, stdout and stderr.
    fn ran(&self, name: &str, args: &[&str]) -> (i32, String, String) {
        self.runs(name, args).end()
    }

    /// The same with `text` on its standard input: a message that goes out.
    fn sends_input(&self, name: &str, args: &[&str], text: &str) {
        let mut child = self.msg(name, &[&["send"], args, &["-"]].concat()).stdin(Stdio::piped()).spawn().expect("ai-env msg send");
        child.stdin.take().expect("its input").write_all(text.as_bytes()).expect("its input");
        let (code, out, err) = Running::of(child).end();
        assert!(code == 0 && out.starts_with(r#"{"stored":true,"#) && err.is_empty(), "{code} {out} {err}");
    }

    /// The tool's answer, one line of JSON and nothing else.
    fn tool(&self, name: &str, args: &[&str]) -> Value {
        let (code, out, err) = self.ran(name, args);
        assert!(code == 0 && err.is_empty() && out.lines().count() == 1, "{name} {args:?}: {code} {out} {err}");
        serde_json::from_str(&out).expect("JSON")
    }

    /// The tool's refusal.
    fn refused(&self, name: &str, args: &[&str]) -> String {
        let (code, out, err) = self.ran(name, args);
        assert!(code == 1 && err.is_empty() && out.lines().count() == 1, "{name} {args:?}: {code} {out} {err}");
        serde_json::from_str::<Value>(&out).expect("JSON")["error"].as_str().expect("a reason").to_string()
    }

    /// The number of a message that goes out.
    fn sends(&self, name: &str, to: &str, text: &str) -> u64 {
        let said = self.tool(name, &["send", "--to", to, text]);
        assert_eq!((&said["stored"], &said["to"]), (&json!(true), &json!([to])), "{said}");
        said["number"].as_u64().expect("a number")
    }

    /// Where the sender reads that its message is.
    fn stands(&self, name: &str, number: u64) -> String {
        self.tool(name, &["status", &number.to_string()])["receivers"][0]["state"].as_str().expect("a state").to_string()
    }

    /// The same of a message of `lead`, whose number is the same at `vm-1`, once it is `state` there.
    fn comes_to(&self, number: u64, state: &str) {
        self.until(&format!("message {number} is {state}"), |w| w.received("vm-1").contains(&(number, state.to_string())));
        assert_eq!(self.stands("lead", number), state);
    }

    /// `ai-env msg wait` that has its place at the relay.
    fn waits(&self, name: &str, args: &[&str]) -> Running {
        let before = self.world.status().messenger_listeners;
        let running = self.runs(name, &[&["wait"], args].concat());
        self.until("it listens", |w| w.status().messenger_listeners > before);
        running
    }
}

/// A program that runs, its lines as they come. It ends with its test: `wait` alone would go on for ever.
struct Running {
    child: Child,
    lines: Receiver<String>,
    err: Option<std::thread::JoinHandle<String>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    fn of(mut child: Child) -> Running {
        let (tell, lines) = channel();
        let (out, mut err) = (BufReader::new(child.stdout.take().expect("its output")), child.stderr.take().expect("its errors"));
        std::thread::spawn(move || out.lines().map_while(Result::ok).try_for_each(|line| tell.send(line)));
        let err = std::thread::spawn(move || {
            let mut all = String::new();
            let _ = err.read_to_string(&mut all);
            all
        });
        Running { child, lines, err: Some(err) }
    }

    /// Its next line.
    fn json(&self) -> Value {
        serde_json::from_str(&self.lines.recv_timeout(T).expect("a line in time")).expect("JSON")
    }

    /// It runs and has said nothing.
    fn is_quiet(&mut self) {
        assert!(self.child.try_wait().expect("its state").is_none(), "it still runs");
        assert_eq!(self.lines.try_iter().collect::<Vec<_>>(), [""; 0]);
    }

    /// Its exit code, the lines that nobody read yet, and stderr.
    fn end(mut self) -> (i32, String, String) {
        let began = Instant::now();
        let code = loop {
            if let Some(status) = self.child.try_wait().expect("its state") {
                break status.code().expect("an exit code");
            }
            assert!(began.elapsed() < T, "still running: {:?}", self.lines.try_iter().collect::<Vec<_>>());
            std::thread::sleep(Duration::from_millis(5));
        };
        let err = self.err.take().expect("its errors").join().expect("its errors");
        (code, self.lines.iter().map(|line| line + "\n").collect(), err)
    }
}

// ---- `ai-env msg` -------------------------------------------------------------------------------

/// A message, its answer in markdown, and what each side reads of them at every step. The numbers are each agent's own.
#[test]
fn a_message_and_its_answer_with_every_state_that_the_sender_sees() {
    let j = Joint::new();
    assert_eq!((j.sends("vm-2", "vm-1", "for later"), j.sends("lead", "vm-1", "please build")), (1, 1));
    assert_eq!(j.stands("lead", 1), "stored");
    let me = j.tool("vm-1", &["status"]);
    assert_eq!((&me["name"], &me["may_write_to"], &me["waiting"]), (&json!("vm-1"), &json!(["lead", "vm-2"]), &json!(2)));

    // The oldest first, then the one of `lead`, which is number 2 here and 1 there.
    let first = j.runs("vm-1", &["wait"]);
    let message = first.json();
    assert_eq!((&message["message_from_agent"], &message["number"], &message["text"]), (&json!("vm-2"), &json!(1), &json!("for later")));
    let next = "Next: ai-env msg --as vm-1 wait --done 1 (when the work on message 1 has ended; with --failed 1 instead if it could not be done; without either it comes again). 1 more message waits.\n";
    assert_eq!(first.end(), (0, next.into(), String::new()));
    assert_eq!((j.stands("vm-2", 1).as_str(), j.stands("lead", 1).as_str()), ("handed", "stored"));
    let second = j.runs("vm-1", &["wait", "--done", "1"]);
    let message = second.json();
    assert_eq!((&message["message_from_agent"], &message["number"], &message["text"]), (&json!("lead"), &json!(2), &json!("please build")));
    assert!(second.end().1.ends_with("No other message waits.\n"));
    assert_eq!((j.stands("vm-2", 1).as_str(), j.stands("lead", 1).as_str()), ("confirmed", "handed"));

    // Without a word on its end it comes again and says so.
    let again = j.tool("vm-1", &["read"]);
    let note = again["messages"][0]["note"].as_str().expect("a note");
    assert!(again["messages"][0]["number"] == 2 && note.contains("handed over before"), "{again}");

    let markdown = "# Done\n\n- built \u{1f600}\n- \"tested\"\n";
    j.sends_input("vm-1", &["--to", "lead", "--kind", "markdown", "--reply-to", "2"], markdown);
    let answer = &j.tool("lead", &["read"])["messages"][0];
    assert_eq!((&answer["number"], &answer["kind"], &answer["reply_to"], &answer["text"]), (&json!(2), &json!("markdown"), &json!(1), &json!(markdown)));
    assert_eq!(j.tool("vm-1", &["read", "--done", "2"]), json!({"messages": []}));
    assert_eq!(j.tool("lead", &["read", "--failed", "2"]), json!({"messages": []}));
    assert_eq!((j.stands("lead", 1).as_str(), j.stands("vm-1", 3).as_str()), ("confirmed", "failed"));
    // What was sent can be read too, and a message of others cannot.
    assert_eq!(j.tool("vm-1", &["read", "3"])["text"], markdown);
    assert!(j.refused("vm-2", &["read", "3"]).starts_with("You have no message or file of this number."));
}

/// A text that is too long for a line arrives as a file.
#[test]
fn a_long_text_arrives_as_it_was() {
    let j = Joint::new();
    let text = "A line of a report, with \"quotes\" and an \u{e9}.\n".repeat(700);
    j.sends_input("lead", &["--to", "vm-1", "--kind", "markdown"], &text);
    let given = j.runs("vm-1", &["wait"]).json();
    assert_eq!((&given["text"], &given["text_size"]), (&Value::Null, &json!(text.len())), "{given}");
    let saved = PathBuf::from(j.tool("vm-1", &["get", "1"])["text_saved_as"].as_str().expect("a path"));
    assert_eq!(saved, j.root.join(".ai-env-messages/vm-1/1/text.md"));
    assert_eq!(std::fs::read_to_string(saved).expect("the text"), text);
}

/// A receiver outside the token's list, and a secret in a text or a file: nothing of it leaves this Mac.
#[test]
fn what_may_not_be_sent_stays_here() {
    let j = Joint::new();
    assert_eq!(j.refused("vm-2", &["send", "--to", "lead", "x"]), "a receiver is not in this agent's list: it may write to vm-1.");
    let value = temp_values::random_alnum(20) + "7";
    let line = format!("DB_PASSWORD={value}\n");
    std::fs::write(j.root.join("project/notes.txt"), &line).expect("a file");
    let text = j.refused("lead", &["send", "--to", "vm-1", &format!("use this:\n{line}")]);
    let file = j.refused("lead", &["send", "--to", "vm-1", "--file", "notes.txt", "see the file"]);
    for (reason, place) in [(text, "the text holds"), (file, "the file \"notes.txt\" holds")] {
        assert!(reason.starts_with(place) && reason.contains("it was not sent") && !reason.contains(&value), "{reason}");
    }
    // The relay's own start is in the record, and nothing else.
    let kept: Vec<String> = j.world.cloud.objects("").into_iter().filter(|key| !key.starts_with("record/other/")).collect();
    assert!(kept.is_empty() && j.world.received("vm-1").is_empty() && j.world.received("lead").is_empty(), "{kept:?}");
}

/// A message comes while `wait` listens: it is there at once. A busy Mac needs longer, so the limit is a wide one.
#[test]
fn a_message_reaches_a_program_that_waits_at_once() {
    let j = Joint::new();
    let mut waiting = j.waits("vm-1", &[]);
    waiting.is_quiet();
    let began = Instant::now();
    j.sends("lead", "vm-1", "now");
    assert_eq!(waiting.json()["text"], "now");
    assert!(began.elapsed() < Duration::from_secs(15), "{:?}", began.elapsed());
    assert_eq!(waiting.end().0, 0);
}

/// The relay ends in order and comes back, then it dies and comes back: `wait` says nothing of it and gives what was sent
/// meanwhile, and who sends meanwhile waits for the relay too.
#[test]
fn programs_outlive_the_relay() {
    let mut j = Joint::new();
    let mut done: Vec<String> = Vec::new();
    for (n, crash) in [(1, false), (2, true)] {
        let mut waiting = j.waits("vm-1", &done.iter().map(String::as_str).collect::<Vec<_>>());
        j.end(crash);
        let sending = j.runs("lead", &["send", "--to", "vm-1", "over the restart"]);
        std::thread::sleep(Duration::from_secs(2));
        waiting.is_quiet();
        j.start();
        assert_eq!(sending.end(), (0, format!("{{\"stored\":true,\"number\":{n},\"to\":[\"vm-1\"]}}\n"), String::new()));
        let given = waiting.json();
        assert_eq!((&given["number"], &given["text"]), (&json!(n), &json!("over the restart")));
        let (code, _, err) = waiting.end();
        assert_eq!((code, err.as_str()), (0, ""));
        done = vec!["--done".into(), n.to_string()];
    }
}

/// A second program for the same name: the first one ends and says why, the second one gets what comes.
#[test]
fn a_second_program_takes_the_name_from_the_first() {
    let j = Joint::new();
    let first = j.waits("vm-1", &[]);
    let second = j.runs("vm-1", &["wait"]);
    let (code, out, err) = first.end();
    assert!(code == 3 && out.is_empty() && err.contains("another program listens for the messages of `vm-1` now"), "{code} {out} {err}");
    j.sends("lead", "vm-1", "x");
    assert_eq!(second.json()["text"], "x");
    assert_eq!(second.end().0, 0);
}

/// `ai-env messenger off` and `on`: a program that waits says nothing of it and goes on.
#[test]
fn a_program_that_waits_outlives_the_owners_switch() {
    let j = Joint::new();
    let mut waiting = j.waits("vm-1", &[]);
    j.owner(&Change::Switch(false));
    j.block(j.world.shut("switched off"));
    let (code, out, err) = j.ran("vm-2", &["wait", "--timeout", "2"]);
    assert!(code == 0 && out == "{\"messages\":[]}\n" && err.contains("there is no connection to the relay at the moment"), "{code} {out} {err}");
    waiting.is_quiet();
    j.owner(&Change::Switch(true));
    j.block(j.world.open());
    j.sends("lead", "vm-1", "on again");
    assert_eq!(waiting.json()["text"], "on again");
    assert_eq!(waiting.end().0, 0);
}

/// `ai-env messenger revoke` and `release`: the name's program ends and says what the owner has to do, what it sent and nobody
/// took is held back until the release, and after that only a new token is good.
#[test]
fn a_revoked_name_gets_nothing_until_it_has_a_new_token() {
    let j = Joint::new();
    let waiting = j.waits("vm-1", &[]);
    assert_eq!(j.sends("vm-1", "lead", "sent before"), 1);
    j.owner(&Change::Revoke("vm-1".into()));
    let help = "ai-env messenger release and its name, then ai-env messenger tokens.";
    let (code, out, err) = waiting.end();
    assert!(code == 1 && out.is_empty() && err.contains("the owner revoked this name") && err.trim().ends_with(help), "{code} {out} {err}");
    assert!(j.refused("vm-1", &["send", "--to", "lead", "x"]).ends_with(help));
    assert_eq!(j.tool("lead", &["read"]), json!({"messages": []}));
    assert_eq!(j.sends("lead", "vm-1", "to a revoked name"), 2);

    // A new token is one of a later second than the revocation.
    std::thread::sleep(Duration::from_secs(2));
    let old = std::fs::read(j.folder().join("tokens/vm-1.jwt")).expect("the token");
    j.token("vm-1", &["lead", "vm-2"]);
    assert!(j.refused("vm-1", &["status"]).ends_with(help), "blocked, whatever token it has");
    j.owner(&Change::Release("vm-1".into()));
    let began = Instant::now();
    while j.ran("vm-1", &["status"]).0 != 0 {
        assert!(began.elapsed() < T, "still blocked");
        std::thread::sleep(Duration::from_secs(1));
    }
    assert_eq!(j.tool("vm-1", &["read"])["messages"][0]["text"], "to a revoked name");
    assert_eq!(j.tool("lead", &["read"])["messages"][0]["text"], "sent before");
    std::fs::write(j.folder().join("tokens/vm-1.jwt"), old).expect("the old token");
    assert!(j.refused("vm-1", &["status"]).contains("ai-env messenger"));
}

/// `ai-env msg mcp`: each call has its answer, though the relay takes only a few connections and requests of one name at once.
#[test]
fn the_tool_server_answers_many_calls_at_once() {
    let j = Joint::new();
    j.sends("vm-1", "lead", "read me");
    let mut child = j.msg("lead", &["mcp"]).stdin(Stdio::piped()).spawn().expect("ai-env msg mcp");
    let mut input = child.stdin.take().expect("its input");
    let server = Running::of(child);
    let ask = |input: &mut ChildStdin, line: Value| input.write_all(format!("{line}\n").as_bytes()).expect("its input");
    ask(&mut input, json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}}}));
    assert!(server.json()["result"]["instructions"].as_str().is_some_and(|text| text.contains("This agent is `lead`")));
    for n in 1..=24 {
        ask(&mut input, json!({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": "read", "arguments": {"number": 1}}}));
    }
    for _ in 1..=24 {
        let said = server.json();
        assert_eq!(said["result"]["isError"], false, "{said}");
        assert!(said["result"]["content"][0]["text"].as_str().is_some_and(|text| text.contains("read me")), "{said}");
    }
    drop(input);
    assert_eq!(server.end().0, 0);
}

// ---- a chat in a VM -----------------------------------------------------------------------------

/// A chat in a VM that is the agent `vm-1`, and the agent `lead` beside it, who uses `ai-env msg`.
struct Chat {
    // Before the relay: its wrapper ends first.
    h: Harness,
    j: Joint,
}

impl Chat {
    fn start() -> Chat {
        let mut p = Harness::prepare();
        let (root, work, bridge) = (p.rig().root().to_path_buf(), p.rig().work(), p.rig().bridge());
        let j = Joint::at(&root);
        j.token("lead", &["vm-1"]);
        j.token("vm-1", &["lead"]);
        // Its own VM, as an agent needs it.
        let toml = std::fs::read_to_string(bridge.join("bridge.toml")).expect("bridge.toml");
        std::fs::write(bridge.join("bridge.toml"), format!("{toml}\n[[workspace]]\npath = {:?}\nsole_vm = true\n", work.display().to_string())).expect("bridge.toml");
        let mut h = p.spawn_on(common::Link::Remote, "", &[], &[("FAKE_LIFECYCLE", "1"), ("FAKE_WRITE_TRANSCRIPT", "1")]);
        let init = h.send_initialize();
        h.expect_out(|v| is_response_to(v, &init), T);
        let u = h.send_user("messenger: vm-1");
        h.expect_out(|v| is_result_for(v, &u), T);
        j.until("the chat listens", |w| w.status().messenger_listeners == 1);
        Chat { h, j }
    }

    /// ai-env says so to the owner in Cursor.
    fn says(&mut self, text: &str) {
        self.h.expect_out(|v| v["subtype"] == "informational" && v["content"].as_str().is_some_and(|said| said.contains(text)), T);
    }

    /// The messages that Claude was given: number, text, and whether it was told that this was not the first time.
    fn given(&self) -> Vec<(u64, String, bool)> {
        let lines = self.h.stdin_of(1);
        let of = |line: &String| {
            let line: Value = serde_json::from_str(line).ok()?;
            let text = line["message"]["content"][0]["text"].as_str().filter(|_| line["isSynthetic"] == true)?;
            let m: Value = serde_json::from_str(text).ok()?;
            Some((m["number"].as_u64()?, m["text"].as_str()?.to_string(), m["note"].as_str()?.contains("handed over before")))
        };
        lines.iter().filter_map(of).collect()
    }

    fn ends(mut self) {
        self.h.close_stdin();
        let (status, _) = self.h.wait(T);
        assert_eq!(status.code(), Some(0), "{}", self.h.transcript());
        self.h.assert_vm_empty();
    }
}

/// `lead` writes to the chat, whose Claude answers with the tool `send`; `lead` waits for the answer meanwhile.
#[test]
fn a_chat_gets_a_message_and_answers_it() {
    let mut c = Chat::start();
    let waiting = c.j.waits("lead", &[]);
    let n = c.j.sends("lead", "vm-1", r#"FAKE-CALL ai-env-messenger/send {"to":"lead","text":"done","kind":"markdown","reply_to":1}"#);
    let answer = waiting.json();
    assert_eq!((&answer["message_from_agent"], &answer["text"], &answer["kind"], &answer["reply_to"]), (&json!("vm-1"), &json!("done"), &json!("markdown"), &json!(1)));
    c.j.comes_to(n, "confirmed");
    c.says("ai-env: message 1 from \"lead\"");
    c.ends();
}

/// Stop: `lead` reads that its message failed, and the ones behind it wait until the owner writes.
#[test]
fn the_sender_reads_that_the_owner_pressed_stop() {
    let mut c = Chat::start();
    let one = c.j.sends("lead", "vm-1", "FAKE-TOOL");
    c.h.expect_out(|v| v["message"]["content"][0]["name"] == "Bash", T);
    c.j.comes_to(one, "handed");
    let two = c.j.sends("lead", "vm-1", "and this");
    c.says("message 2 from");
    c.j.comes_to(two, "handed");
    c.h.send_control("interrupt", "{}");
    c.says("since you pressed Stop");
    c.j.comes_to(one, "failed");
    let three = c.j.sends("lead", "vm-1", "and that");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!((c.j.stands("lead", two).as_str(), c.j.stands("lead", three).as_str()), ("handed", "stored"));
    let u = c.h.send_user("go on");
    c.h.expect_out(|v| is_result_for(v, &u), T);
    c.j.comes_to(two, "confirmed");
    c.j.comes_to(three, "confirmed");
    assert_eq!(c.given(), [(1, "FAKE-TOOL".into(), false), (2, "and this".into(), false), (2, "and this".into(), true), (3, "and that".into(), false)]);
    c.ends();
}

/// A question to the owner is a state of its own at the sender. The relay is away while the work ends, and later it dies while
/// the chat listens: nothing is lost and nothing comes twice.
#[test]
fn a_chat_outlives_the_relay_and_the_sender_reads_of_a_question() {
    let mut c = Chat::start();
    let one = c.j.sends("lead", "vm-1", "FAKE-ASK");
    let id = c.h.expect_out(common::is_permission_request, T)["request_id"].as_str().expect("its id").to_string();
    c.j.comes_to(one, "waiting_owner");
    c.j.end(false);
    c.h.answer_permission(&id, true);
    std::thread::sleep(Duration::from_secs(2));
    c.j.start();
    c.j.comes_to(one, "confirmed");
    c.j.end(true);
    std::thread::sleep(Duration::from_secs(2));
    c.j.start();
    let two = c.j.sends("lead", "vm-1", "after the crash");
    c.j.comes_to(two, "confirmed");
    assert_eq!(c.given(), [(1, "FAKE-ASK".into(), false), (2, "after the crash".into(), false)]);
    c.ends();
}
