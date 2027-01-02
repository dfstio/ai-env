//! The messenger in a chat whose program runs in a VM, end to end and offline: the real `ai-env-claude` in remote mode, the
//! tests' VM (`common::remote`), the fake claude that treats lines as the real one does (`FAKE_LIFECYCLE`), and a relay that
//! keeps its messages (`stand_in::keeping`). Most tests say what Cursor got ([`Agent::sees`], every line of it) and how far the
//! relay heard that a message went ([`Agent::reaches`], each state).
mod common;

use common::temp_values;
use common::{is_init, is_response_to, is_result_for, Harness};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The messenger's relay as its unit tests have it; it finds `bridge`, `wire` and `temp_values` here.
#[path = "../src/bridge/messenger/stand_in.rs"]
#[allow(dead_code)]
mod stand_in;
use ai_env_cli::{bridge, wire};

/// The waits for what must happen: no proof of a time.
const T: Duration = common::bounded::MUST_HAPPEN;

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let t = std::time::Instant::now();
    while !done() {
        assert!(t.elapsed() < T, "{what}: not within {T:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// One turn of the owner's, to its result.
fn turn(h: &mut Harness, text: &str) {
    let u = h.send_user(text);
    h.expect_out(|v| is_result_for(v, &u), T);
}

/// The host's EOF, then the exit, which must be 0.
fn closed(h: &mut Harness) {
    closed_with(h, &[0]);
}

fn closed_with(h: &mut Harness, codes: &[i32]) {
    h.close_stdin();
    let (status, _) = h.wait(T);
    assert!(status.code().is_some_and(|code| codes.contains(&code)), "{:?}: {}", status.code(), h.transcript());
}

/// Until `views` turns of session `sid` are in S3, so that the chat can go on elsewhere.
fn synced(h: &mut Harness, sid: &str, views: usize) {
    h.wait_until("the turn's transcript in S3 and its view written", T, |h| {
        h.audit_events("transcript_view").iter().filter(|r| r["detail"]["session"] == sid && r["detail"]["outcome"] == "written").count() >= views
    });
}

fn json_lines(lines: &[String]) -> Vec<Value> {
    lines.iter().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON ({e}): {l}"))).collect()
}

struct Relay {
    server: stand_in::server::Server,
    keeps: stand_in::keeping::Keeps,
    held: Arc<AtomicBool>,
    _runtime: tokio::runtime::Runtime,
}

impl Relay {
    fn start() -> Relay {
        use stand_in::server::{relays_own, Server};
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("a runtime");
        let (keeps, held) = (stand_in::keeping::Keeps::default(), Arc::new(AtomicBool::new(false)));
        let (all, hold) = (keeps.clone(), held.clone());
        let server = runtime.block_on(Server::start(relays_own(), ai_env_worker::tls::relay_provider(), move |_, asked| {
            if asked.line.starts_with("POST /v1/messages") {
                tokio::task::block_in_place(|| {
                    while hold.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                });
            }
            all.answer(asked)
        }));
        Relay { server, keeps, held, _runtime: runtime }
    }

    /// Makes `rig`'s Mac one with this messenger and a token for the agent `vm-1`, who may write to `lead`.
    fn known_to(&self, rig: &common::remote::RemoteRig) {
        let folder = rig.root().join("keys/messenger");
        std::fs::create_dir_all(folder.join("tokens")).expect("the messenger's folder");
        let relay = json!({"address": "127.0.0.1", "port": self.server.address.port(), "relay_id": "ai-env-relay", "authority": ai_env_worker::certs::pem("CERTIFICATE", &self.server.authority)});
        std::fs::write(folder.join("relay.json"), relay.to_string()).expect("relay.json");
        let token = stand_in::server::token("vm-1", &["lead"], wire::time::unix_now() + ai_env_messenger::limits::TOKEN_TTL_S);
        std::fs::write(folder.join("tokens/vm-1.jwt"), token).expect("a token");
    }

    /// Its answers to messages and to what became of them wait, or they come.
    fn hold(&self, held: bool) {
        self.held.store(held, Ordering::SeqCst);
    }

    /// The messages that came, each as often as it was sent.
    fn messages(&self) -> Vec<Value> {
        self.server.asked().iter().filter(|asked| asked.line == "POST /v1/messages").map(stand_in::server::Asked::json).collect()
    }
}

/// The chat's own VM, as an agent needs it.
fn sole_vm(rig: &common::remote::RemoteRig) {
    let path = rig.bridge().join("bridge.toml");
    let toml = std::fs::read_to_string(&path).expect("bridge.toml");
    std::fs::write(&path, format!("{toml}\n[[workspace]]\npath = {:?}\nsole_vm = true\n", rig.work().display().to_string())).expect("write bridge.toml");
}

/// What ends the fake's tool `FAKE-TOOL`.
const TOOL_ENDS: &str = r#"{"type":"fake_tool_end"}"#;

/// The line about the messages `numbers` of `lead`'s, eight bytes each, that Cursor gets.
fn note(number: usize, size: usize) -> String {
    format!("ai-env: message {number} from \"lead\" ({size} B)")
}

/// A line of Cursor's in a few words. Every kind of line that it gets here is one that a chat without a messenger gets too,
/// and none is about a line or a request of ai-env's own.
fn word(h: &Harness, line: &str) -> String {
    let v: Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("not JSON ({e}): {line}"));
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let content = &v["message"]["content"];
    match (text(&v["type"]).as_str(), text(&v["subtype"]).as_str()) {
        ("system", "init") => "init".into(),
        ("system", "informational") => text(&v["content"]),
        ("user", _) if v["isReplay"] == true => format!("echo {}", text(content)),
        ("user", _) if content[0]["type"] == "tool_result" => "tool result".into(),
        ("user", _) => text(&content[0]["text"]),
        ("assistant", _) if content[0]["type"] == "tool_use" => format!("uses {}", text(&content[0]["name"])),
        ("assistant", _) => format!("says {}", text(&content[0]["text"])),
        ("result", "success") if v["is_error"] == false => "result".into(),
        ("result", how) => format!("result {how}, an error"),
        ("command_lifecycle", _) => {
            assert!(h.sent.iter().any(|l| l.contains(&text(&v["command_uuid"]))), "about a line that Cursor did not send: {line}");
            format!("line {}", text(&v["state"]))
        }
        ("control_request", _) if v["request"]["subtype"] == "can_use_tool" => format!("asks about {}", text(&v["request"]["tool_name"])),
        ("control_cancel_request", _) => "asks no more".into(),
        ("control_response", _) => {
            assert!(h.sent.iter().any(|l| l.contains(&text(&v["response"]["request_id"]))), "an answer to nothing of Cursor's: {line}");
            "answer".into()
        }
        _ => panic!("no line for Cursor: {line}"),
    }
}

/// The lines that Cursor got after the first `from`: they begin with `want`, a text that ends in "..." with its beginning.
fn saw(h: &mut Harness, from: usize, want: &[&str]) {
    h.wait_until(&format!("in Cursor: {want:#?}"), T, |h| h.out_lines().len() >= from + want.len());
    let words: Vec<String> = h.out_lines()[from..].iter().map(|line| word(h, line)).collect();
    let fits = |(word, want): (&String, &&str)| want.strip_suffix("...").map_or(word == want, |start| word.starts_with(start));
    assert!(words.iter().zip(want).all(fits), "in Cursor: {words:#?}\n  not {want:#?}");
}

/// One turn of the owner's in Cursor's lines, `text` with "..." when it is long.
macro_rules! owners_turn {
    ($text:literal) => {
        ["line queued", "line started", "init", concat!("echo ", $text), "says ok", "result", "line completed"]
    };
}

/// A message's turn in Cursor's lines, after the line about it.
const ITS_TURN: [&str; 3] = ["init", "says ok", "result"];
const MOVED: &str = "ai-env: the chat continues on microvm-00000000-0000-4000-8000-000000000002; ...";
const LOST_AT_WORK: &str = "ai-env: this chat's VM microvm-00000000-0000-4000-8000-000000000001 was lost (it was terminated); moving the chat to a new VM (Touch ID for the setup token); the interrupted message is sent again; ...";
const LOST: &str = "ai-env: this chat's VM microvm-00000000-0000-4000-8000-000000000001 was lost (it was terminated); the chat moves to a new VM with your next message (Touch ID for the setup token)";
const WAITS_FOR_A_VM: &str = "ai-env: a message from \"lead\" waits: the VM of this chat is gone, and the chat moves to a new one with your next message";

/// A chat in a VM of its own that is the agent `vm-1`, after the turn that named it.
struct Agent {
    relay: Relay,
    h: Harness,
    sid: String,
    /// So many of Cursor's lines were looked at.
    looked: usize,
}

impl Agent {
    fn start(vars: &[(&str, &str)]) -> Agent {
        let relay = Relay::start();
        let mut p = Harness::prepare();
        relay.known_to(p.rig());
        sole_vm(p.rig());
        let mut h = p.spawn_on(common::Link::Remote, "", &[], &[&[("FAKE_LIFECYCLE", "1"), ("FAKE_WRITE_TRANSCRIPT", "1")], vars].concat());
        let init = h.send_initialize();
        h.expect_out(|v| is_response_to(v, &init), T);
        turn(&mut h, "messenger: vm-1");
        let sid = h.expect_out(is_init, T)["session_id"].as_str().expect("the session id").to_string();
        synced(&mut h, &sid, 1);
        wait_for("the chat listens", || relay.keeps.listened("vm-1") == 1);
        let looked = h.out_lines().len();
        Agent { relay, h, sid, looked }
    }

    /// `lead` writes to it: the message's number.
    fn gets(&self, text: &str) -> usize {
        self.relay.keeps.send("lead", "vm-1", text)
    }

    /// The states that the relay heard of message `number`, all of them.
    fn reaches(&mut self, number: usize, states: &[&str]) {
        let keeps = self.relay.keeps.clone();
        self.h.wait_until(&format!("message {number}: {states:?}, not {:?}", keeps.was("vm-1", number)), T, |_| keeps.was("vm-1", number).len() >= states.len());
        assert_eq!(keeps.was("vm-1", number), states, "message {number}: {}", self.h.transcript());
    }

    /// The next lines of Cursor's, exactly these.
    fn sees(&mut self, want: &[&str]) {
        saw(&mut self.h, self.looked, want);
        self.looked += want.len();
    }

    /// The messages that Claude process `gen` was given: each one's number, and whether it said that this was not the first time.
    fn given(&self, gen: u32) -> Vec<(u64, bool)> {
        let envelope = |line: &Value| serde_json::from_str::<Value>(line["message"]["content"][0]["text"].as_str()?).ok();
        json_lines(&self.h.stdin_of(gen)).iter().filter(|line| line["isSynthetic"] == true).filter_map(envelope).map(|m| (m["number"].as_u64().expect("a number"), m["note"].as_str().expect("a note").contains("handed over before"))).collect()
    }

    fn vm(&self) -> String {
        self.h.audit_events("session_remote_start").last().expect("a VM")["detail"]["id"].as_str().expect("its id").to_string()
    }

    /// The VM is gone from one moment to the next.
    fn loses_its_vm(&self) {
        let o = self.h.rig().run(&["vm", "terminate", &self.vm(), "--yes"], None);
        assert!(o.status.success(), "vm terminate: {}", String::from_utf8_lossy(&o.stderr));
    }

    /// Cursor is closed: it got no line that nobody looked at, and the VM has nothing of the chat left.
    fn ends(mut self) {
        self.sees(&[]);
        let looked = self.looked;
        closed(&mut self.h);
        let lines = self.h.out_lines();
        assert_eq!(lines[looked..], Vec::<String>::new());
        self.h.assert_vm_empty();
    }
}

/// Claude's call of the tool `send`, as a word of a message that the fake claude follows.
const SEND: &str = r#"FAKE-CALL ai-env-messenger/send {"to":"lead","text":"done"}"#;

/// The answers to Claude's calls of a tool among `lines` of its input: each one's request id, and whether it was refused.
fn tool_answers(lines: &[String]) -> Vec<(String, bool)> {
    let answer = |v: &Value| Some((v["response"]["request_id"].as_str()?.to_string(), v["response"]["response"]["mcp_response"]["result"]["isError"].as_bool()?));
    json_lines(lines).iter().filter_map(answer).collect()
}

/// `line` without what differs from one run to the next: the ids that ai-env and the fake make (version 7, and those with
/// the fake's pid), pids, the rig's folder.
fn plain(line: &str, root: &Path) -> String {
    let line = line.replace(&root.display().to_string(), "ROOT");
    let mut out = String::new();
    for (at, part) in line.split('"').enumerate() {
        let own = part.len() == 36 && part.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && (part[14..].starts_with('7') || part[19..].starts_with("8100"));
        let after_pid = out.ends_with("\"pid");
        out.push_str(if at > 0 { "\"" } else { "" });
        match part {
            _ if own => out.push_str("ID"),
            _ if after_pid => out.push_str(part.trim_start_matches(|c: char| c == ':' || c.is_ascii_digit())),
            part => out.push_str(part),
        }
    }
    out
}

/// A chat with two turns, a question to the owner and a new list of servers: what its Claude read, and what Cursor got,
/// before the close.
fn both_ways(relay: Option<&Relay>) -> (Harness, Vec<String>, Vec<String>) {
    let mut p = Harness::prepare();
    if let Some(relay) = relay {
        relay.known_to(p.rig());
    }
    let mut h = p.spawn_on(common::Link::Remote, "", &[], &[("FAKE_LIFECYCLE", "1")]);
    let init = h.send_initialize();
    h.expect_out(|v| is_response_to(v, &init), T);
    turn(&mut h, "one");
    let ask = h.send_user("two FAKE-ASK");
    let id = h.expect_out(common::is_permission_request, T)["request_id"].as_str().expect("its id").to_string();
    h.answer_permission(&id, true);
    h.expect_out(|v| is_result_for(v, &ask), T);
    let servers = h.send_control("mcp_set_servers", r#"{"servers":{}}"#);
    h.expect_out(|v| is_response_to(v, &servers), T);
    // Its last frame comes after the result.
    let mode = h.send_control("set_permission_mode", r#"{"mode":"plan"}"#);
    h.expect_out(|v| is_response_to(v, &mode), T);
    let root = h.root().to_path_buf();
    let read = h.stdin_of(1);
    let got = h.out_lines().iter().map(|line| plain(line, &root)).collect();
    (h, read, got)
}

/// The proof that a Mac without a messenger has the wrapper it had: Claude reads what Cursor wrote, byte for byte, and with a
/// messenger, in a chat without a name, Cursor gets the same lines but for that server in Claude's own list of them, and Claude
/// reads the server's name in two lines, and the answers to its own questions about it.
#[test]
fn a_chat_without_a_messenger_does_not_change_by_one_byte() {
    let (mut without, read, got) = both_ways(None);
    assert_eq!(read, without.sent, "Claude reads what Cursor wrote");
    closed(&mut without);
    let relay = Relay::start();
    let (mut with, read_with, got_with) = both_ways(Some(&relay));
    // Claude itself says which servers it has.
    const HAS: [(&str, &str); 2] = [(r#""mcp_servers":[{"name":"ai-env-messenger","status":"connected","source":"sdk"}]"#, r#""mcp_servers":[]"#), (r#""added":["ai-env-messenger"]"#, r#""added":[]"#)];
    let got_with: Vec<String> = got_with.iter().map(|line| HAS.iter().fold(line.clone(), |line, (with, without)| line.replace(with, without))).collect();
    assert_eq!(got_with, got, "Cursor's lines");
    let (answers, lines): (Vec<_>, Vec<_>) = read_with.into_iter().partition(|line| line.contains("mcp_response"));
    let changed: Vec<String> = read
        .iter()
        .map(|line| line.replace(r#""subtype":"initialize","#, r#""sdkMcpServers":["ai-env-messenger"],"subtype":"initialize","#).replace(r#""servers":{}"#, r#""servers":{"ai-env-messenger":{"type":"sdk","name":"ai-env-messenger"}}"#))
        .collect();
    assert_ne!(changed, read);
    let mut lines = lines;
    lines.sort();
    let mut changed = changed;
    changed.sort();
    assert_eq!(lines, changed, "the server's name and nothing else");
    assert!(!answers.is_empty() && json_lines(&answers).iter().all(|v| v["response"]["response"]["mcp_response"]["error"].is_null()), "{answers:?}");
    closed(&mut with);
}

/// A message names the chat, and its Claude sends one of its own through the tool. The VM is lost while the relay has not
/// answered yet: the turn runs again in a new VM, and its send is the same message. Cursor sees nothing of all this but
/// ai-env's line about the name.
#[test]
fn an_agents_message_leaves_once_though_its_vm_is_lost() {
    let relay = Relay::start();
    let mut p = Harness::prepare();
    let rig = p.rig();
    relay.known_to(rig);
    sole_vm(rig);
    let mut h = p.spawn_on(common::Link::Remote, "", &[], &[("FAKE_LIFECYCLE", "1")]);
    let init = h.send_initialize();
    h.expect_out(|v| is_response_to(v, &init), T);
    turn(&mut h, "hello");
    relay.hold(true);
    let u = h.send_user(&format!("messenger: vm-1\n{SEND}"));
    h.expect_out(|v| v["subtype"] == "informational" && v["content"] == "ai-env: this chat is the agent `vm-1` of the messenger now.", T);
    wait_for("the send at the relay", || relay.messages().len() == 1);
    assert!(tool_answers(&h.stdin_of(1)).is_empty());
    let vm = h.audit_events("session_remote_start")[0]["detail"]["id"].as_str().expect("the VM").to_string();
    let o = h.rig().run(&["vm", "terminate", &vm, "--yes"], None);
    assert!(o.status.success(), "vm terminate: {}", String::from_utf8_lossy(&o.stderr));
    wait_for("the send of the turn that runs again", || relay.messages().len() == 2);
    relay.hold(false);
    h.expect_out(|v| is_result_for(v, &u), T);
    let sent = relay.messages();
    assert!(sent[0]["id"].is_string() && sent[0] == sent[1], "the same message: {sent:?}");
    let answers = tool_answers(&h.stdin_of(2));
    assert!(matches!(&answers[..], [(id, false)] if id.starts_with("mcp-2-")), "the answer goes to the Claude that asked: {answers:?}");
    assert!(tool_answers(&h.stdin_of(1)).is_empty(), "and none to the one before it");
    let line = h.stdin_of(1).into_iter().find(|line| line.contains(&u)).expect("the owner's message");
    assert!(line.contains("[ai-env messenger: this chat is the agent `vm-1`") && !line.contains("messenger: vm-1\\n"), "{line}");
    let out = h.out_lines();
    assert!(!out.iter().any(|line| line.contains("mcp_message") || line.contains("mcp_response") || line.contains(r#""request_id":"mcp-"#)), "{out:?}");
    assert_eq!(h.out_matching(|v| v["subtype"] == "informational" && v["content"].as_str().is_some_and(|text| text.contains("messenger"))).len(), 1, "one line about the name");
    closed(&mut h);
    h.assert_vm_empty();
}

/// A chat with an open call does not move to another VM, asked to or not; it moves once the call has its answer. The next
/// wrapper of the chat is the same agent without a word of the owner's.
#[test]
fn a_chat_moves_after_its_open_call_and_keeps_its_name() {
    let relay = Relay::start();
    let mut p = Harness::prepare();
    let rig = p.rig();
    relay.known_to(rig);
    sole_vm(rig);
    let mut h = p.spawn_on(common::Link::Remote, "", &[], &[("FAKE_LIFECYCLE", "1"), ("FAKE_WRITE_TRANSCRIPT", "1")]);
    let init = h.send_initialize();
    h.expect_out(|v| is_response_to(v, &init), T);
    turn(&mut h, "messenger: vm-1");
    let sid = h.expect_out(is_init, T)["session_id"].as_str().expect("the session id").to_string();
    synced(&mut h, &sid, 1);
    relay.hold(true);
    let u = h.send_user(SEND);
    wait_for("the send at the relay", || relay.messages().len() == 1);
    let mut command = h.rig().ai_env(&["session", "migrate", &sid, "--json"]);
    let migrate = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("ai-env session migrate");
    wait_for("the new VM made ready", || h.audit_events("credential_deliver").iter().any(|r| r["detail"]["source"] == "warm"));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(h.spawn_count(), 1, "no switch while the call is open");
    relay.hold(false);
    h.expect_out(|v| is_result_for(v, &u), T);
    let o = migrate.wait_with_output().expect("its end");
    assert!(o.status.success() && String::from_utf8_lossy(&o.stdout).contains(r#""outcome": "done""#), "{} {}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let u = h.send_user(SEND);
    h.expect_out(|v| is_result_for(v, &u), T);
    assert!(matches!(&tool_answers(&h.stdin_of(2))[..], [(_, false)]), "{:?}", tool_answers(&h.stdin_of(2)));
    synced(&mut h, &sid, 3);
    closed(&mut h);

    let resume = format!("--resume={sid}");
    let mut next = Harness::prepare().launch_wrapper(h.rig().wrapper(&[&resume], &[("FAKE_LIFECYCLE", "1"), ("FAKE_WRITE_TRANSCRIPT", "1")]));
    let init = next.send_initialize();
    next.expect_out(|v| is_response_to(v, &init), T);
    // Not an id that the first wrapper's messages had.
    let u = common::uuid(0xb001);
    next.send(&Harness::user_line(&u, SEND));
    next.expect_out(|v| is_result_for(v, &u), T);
    assert!(matches!(&tool_answers(&h.stdin_of(3))[..], [(_, false)]), "{:?}", h.stdin_of(3));
    // Its files are looked for in the VM.
    let u = common::uuid(0xb002);
    next.send(&Harness::user_line(&u, r#"FAKE-CALL ai-env-messenger/send {"to":"lead","files":["none.txt"]}"#));
    next.expect_out(|v| is_result_for(v, &u), T);
    let answer = h.stdin_of(3).pop().expect("the answer");
    assert!(matches!(&tool_answers(std::slice::from_ref(&answer))[..], [(_, true)]) && answer.contains("there is no such file"), "{answer}");
    let sent = relay.messages();
    let mut ids: Vec<_> = sent.iter().filter_map(|m| m["id"].as_str()).collect();
    ids.dedup();
    assert_eq!((sent.len(), ids.len()), (3, 3), "three messages: {sent:?}");
    closed(&mut next);
}

/// A chat that shares its VM is no agent: the owner reads what to set, and Claude too.
#[test]
fn a_chat_that_shares_its_vm_gets_no_name() {
    let relay = Relay::start();
    let mut p = Harness::prepare();
    relay.known_to(p.rig());
    let mut h = p.spawn_on(common::Link::Remote, "", &[], &[("FAKE_LIFECYCLE", "1")]);
    let init = h.send_initialize();
    h.expect_out(|v| is_response_to(v, &init), T);
    turn(&mut h, &format!("messenger: vm-1\n{SEND}"));
    h.expect_out(|v| v["subtype"] == "informational" && v["content"].as_str().is_some_and(|text| text.contains("set sole_vm = true")), T);
    let lines = h.stdin_of(1);
    assert!(lines.iter().any(|line| line.contains("set sole_vm = true")), "{lines:?}");
    assert!(matches!(&tool_answers(&lines)[..], [(_, true)]), "a call says why it is refused: {lines:?}");
    assert!(relay.server.asked().is_empty());
    closed(&mut h);
}

// ---- messages for the chat -----------------------------------------------------------------------------------------------

/// A message to a chat that has nothing to do is a turn of its own: the owner reads whose it is, then what Claude says.
#[test]
fn a_message_to_an_idle_chat_is_a_turn_of_its_own() {
    let mut a = Agent::start(&[]);
    let n = a.gets("build it");
    a.reaches(n, &["handed", "confirmed"]);
    a.sees(&[&note(1, 8), "init", "says ok", "result"]);
    assert_eq!(a.given(1), [(1, false)]);
    // The sign of life came before the message, and the message is nobody's typing.
    let lines = json_lines(&a.h.stdin_of(1));
    let at = lines.iter().position(|v| v["isSynthetic"] == true).expect("the message");
    assert_eq!(lines[at - 1]["request"]["subtype"], "mcp_status");
    assert!(lines[at]["origin"].is_null() && lines[at]["client_composed"] == true, "{}", lines[at]);
    a.ends();
}

/// It comes while Claude works for the owner: Claude takes it at its next step, and it ends with the owner's turn.
#[test]
fn a_message_in_the_owners_turn_ends_with_that_turn() {
    let mut a = Agent::start(&[]);
    let u = a.h.send_user("FAKE-TOOL");
    a.sees(&["line queued", "line started", "init", "echo FAKE-TOOL", "uses Bash"]);
    let n = a.gets("build it");
    a.sees(&[&note(1, 8)]);
    a.h.send(TOOL_ENDS);
    a.sees(&["tool result", "says ok", "result", "line completed"]);
    a.reaches(n, &["handed", "confirmed"]);
    let result = a.h.expect_out(|v| is_result_for(v, &u), T);
    assert_eq!(result["user_message_uuids"], json!([u]), "Claude names the owner's line alone");
    a.ends();
}

/// Two messages that Claude takes at the same step end with the same turn.
#[test]
fn two_messages_in_one_turn_both_end_with_it() {
    let mut a = Agent::start(&[]);
    a.h.send_user("FAKE-TOOL");
    a.sees(&["line queued", "line started", "init", "echo FAKE-TOOL", "uses Bash"]);
    let (one, two) = (a.gets("build it"), a.gets("test it"));
    a.sees(&[&note(1, 8), &note(2, 7)]);
    a.h.send(TOOL_ENDS);
    a.sees(&["tool result", "says ok", "result", "line completed"]);
    a.reaches(one, &["handed", "confirmed"]);
    a.reaches(two, &["handed", "confirmed"]);
    assert_eq!(a.given(1), [(1, false), (2, false)]);
    a.ends();
}

/// The owner writes while Claude works on a message: his line is taken into that turn and answered with it.
#[test]
fn the_owners_line_in_a_messages_turn_is_answered_with_it() {
    let mut a = Agent::start(&[]);
    let n = a.gets("FAKE-TOOL");
    a.sees(&[&note(1, 9), "init", "uses Bash"]);
    let u = a.h.send_user("and this");
    a.sees(&["line queued"]);
    a.h.send(TOOL_ENDS);
    a.sees(&["tool result", "echo and this", "line started", "says ok", "line completed", "result"]);
    a.reaches(n, &["handed", "confirmed"]);
    let result = a.h.expect_out(|v| is_result_for(v, &u), T);
    assert_eq!(result["user_message_uuids"].as_array().map(Vec::len), Some(2), "the message's line and the owner's: {result}");
    a.ends();
}

/// Stop: the message that Claude works on has failed, the one that it has not taken comes back out of its queue before the
/// interrupt and waits, and so does what comes later, until the owner writes.
#[test]
fn stop_ends_the_message_in_work_and_keeps_the_next_one() {
    let mut a = Agent::start(&[]);
    let one = a.gets("FAKE-TOOL");
    a.sees(&[&note(1, 9), "init", "uses Bash"]);
    let two = a.gets("test it");
    a.sees(&[&note(2, 7)]);
    a.h.send_control("interrupt", "{}");
    a.sees(&["ai-env: 1 message waits since you pressed Stop; it comes after your next message", "answer"]);
    a.sees(&["tool result", "[Request interrupted by user for tool use]", "result error_during_execution, an error"]);
    a.reaches(one, &["handed", "failed"]);
    let lines = json_lines(&a.h.stdin_of(1));
    let subtypes: Vec<&str> = lines.iter().filter_map(|v| v["request"]["subtype"].as_str()).collect();
    assert_eq!(subtypes[subtypes.len() - 2..], ["cancel_async_message", "interrupt"]);
    let three = a.gets("ship it");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(a.given(1), [(1, false), (2, false)], "nothing more before the owner writes");
    turn(&mut a.h, "go on");
    a.reaches(two, &["handed", "confirmed"]);
    a.reaches(three, &["handed", "confirmed"]);
    assert_eq!(a.given(1), [(1, false), (2, false), (2, true), (3, false)]);
    a.sees(&owners_turn!("go on"));
    a.sees(&ITS_TURN);
    a.sees(&[&note(3, 7)]);
    a.sees(&ITS_TURN);
    a.ends();
}

/// "Send now" in a turn of the owner's while a message waits in Claude's queue: his line goes before it, the message comes
/// after it without another word of his, and Cursor reads of no line that it did not send.
#[test]
fn send_now_goes_before_a_message_that_waits() {
    let mut a = Agent::start(&[]);
    a.h.send_user("FAKE-TOOL");
    a.sees(&["line queued", "line started", "init", "echo FAKE-TOOL", "uses Bash"]);
    let n = a.gets("build it");
    a.sees(&[&note(1, 8)]);
    let u = a.h.send_user("first this");
    a.sees(&["line queued"]);
    let now = a.h.send_control("interrupt", &json!({"send_now": true, "message_uuid": u}).to_string());
    a.sees(&["answer", "tool result", "[Request interrupted by user for tool use]", "result error_during_execution, an error", "line cancelled"]);
    a.sees(&["line started", "init", "echo first this", "says ok", "result", "line completed"]);
    a.sees(&ITS_TURN);
    let answer = a.h.expect_out(|v| is_response_to(v, &now), T);
    assert_eq!(answer["response"]["response"]["still_queued"], json!([u]));
    a.reaches(n, &["handed", "confirmed"]);
    assert_eq!(a.given(1), [(1, false), (1, true)]);
    a.ends();
}

/// A tool that asks the owner: the relay hears that the message waits for him, and nothing more is handed over meanwhile.
#[test]
fn a_message_whose_work_asks_the_owner_waits_for_him() {
    let mut a = Agent::start(&[]);
    let one = a.gets("FAKE-ASK");
    a.sees(&[&note(1, 8), "init", "uses Write", "asks about Write"]);
    a.reaches(one, &["handed", "waiting_owner"]);
    let two = a.gets("test it");
    std::thread::sleep(Duration::from_millis(500));
    a.reaches(two, &[]);
    let id = a.h.expect_out(common::is_permission_request, T)["request_id"].as_str().expect("its id").to_string();
    a.h.answer_permission(&id, true);
    a.reaches(one, &["handed", "waiting_owner", "handed", "confirmed"]);
    a.reaches(two, &["handed", "confirmed"]);
    assert_eq!(a.given(1), [(1, false), (2, false)]);
    a.sees(&["answer", "tool result", "says ok", "result", &note(2, 7)]);
    a.sees(&ITS_TURN);
    a.ends();
}

/// The VM of a chat with nothing open is gone when a message comes: the owner reads that it waits, and nothing moves (a move
/// can ask for a Touch ID) before he writes. Then the message comes too.
#[test]
fn a_message_never_moves_a_chat_that_has_lost_its_vm() {
    let mut a = Agent::start(&[]);
    a.loses_its_vm();
    a.sees(&[LOST]);
    let touch = a.h.rig().decrypts();
    let (one, two) = (a.gets("build it"), a.gets("test it"));
    a.sees(&[WAITS_FOR_A_VM]);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!((a.h.spawn_count(), a.h.rig().decrypts(), a.h.out_lines().len()), (1, touch, a.looked), "no new Claude, no Touch ID, no second line");
    turn(&mut a.h, "go on");
    a.reaches(one, &["handed", "confirmed"]);
    a.reaches(two, &["handed", "confirmed"]);
    assert_eq!((a.given(1), a.given(2)), (vec![], vec![(1, false), (2, false)]));
    a.sees(&["line queued", "line started", MOVED, "init", "echo go on", "says ok", "result", "line completed", &note(1, 8)]);
    a.sees(&ITS_TURN);
    a.sees(&[&note(2, 7)]);
    a.sees(&ITS_TURN);
    a.ends();
}

/// The VM is lost while the relay is told that a message is handed over: nothing was given yet, so nothing is given twice and
/// nothing moves. It comes with the word `again` all the same: since the relay has it as handed over, Claude can read it by its
/// number.
#[test]
fn a_vm_lost_during_a_hand_over_loses_nothing() {
    let mut a = Agent::start(&[]);
    a.relay.hold(true);
    let n = a.gets("build it");
    let report = format!("POST /v1/messages/{n}/state");
    wait_for("the report at the relay", || a.relay.server.lines().contains(&report));
    a.loses_its_vm();
    a.sees(&[LOST, WAITS_FOR_A_VM]);
    a.relay.hold(false);
    a.reaches(n, &["handed"]);
    assert_eq!((a.given(1), a.h.spawn_count()), (vec![], 1));
    turn(&mut a.h, "go on");
    a.reaches(n, &["handed", "confirmed"]);
    assert_eq!(a.given(2), [(1, true)]);
    a.sees(&["line queued", "line started", MOVED, "init", "echo go on", "says ok", "result", "line completed", &note(1, 8)]);
    a.sees(&ITS_TURN);
    a.ends();
}

/// The same while Claude works for the owner: the chat moves for his line, and the message comes when the new Claude is there.
#[test]
fn a_vm_lost_during_a_hand_over_in_the_owners_turn_loses_nothing() {
    let mut a = Agent::start(&[]);
    let u = a.h.send_user("FAKE-TOOL");
    a.sees(&["line queued", "line started", "init", "echo FAKE-TOOL", "uses Bash"]);
    a.relay.hold(true);
    let n = a.gets("build it");
    let report = format!("POST /v1/messages/{n}/state");
    wait_for("the report at the relay", || a.relay.server.lines().contains(&report));
    a.loses_its_vm();
    a.sees(&[LOST_AT_WORK, "line queued", "line started", MOVED, "uses Bash"]);
    a.relay.hold(false);
    a.sees(&[&note(1, 8)]);
    a.h.send(TOOL_ENDS);
    a.sees(&["tool result", "says ok", "result", "line completed"]);
    a.reaches(n, &["handed", "confirmed"]);
    a.h.expect_out(|v| is_result_for(v, &u), T);
    assert_eq!((a.given(1), a.given(2)), (vec![], vec![(1, true)]));
    a.ends();
}

/// The VM is lost while Claude works on a message: the chat moves at once, and the message is there again and says so.
#[test]
fn a_vm_lost_with_a_message_in_work_gives_it_again() {
    let mut a = Agent::start(&[]);
    let n = a.gets("FAKE-TOOL");
    a.sees(&[&note(1, 9), "init", "uses Bash"]);
    a.loses_its_vm();
    a.sees(&[LOST_AT_WORK, MOVED, "uses Bash"]);
    a.h.send(TOOL_ENDS);
    a.sees(&["tool result", "says ok", "result"]);
    a.reaches(n, &["handed", "confirmed"]);
    assert_eq!((a.given(1), a.given(2)), (vec![(1, false)], vec![(1, true)]));
    a.ends();
}

/// The same with a line of the owner's behind the message, and with a message behind a line of the owner's: both are there
/// again, in their order, and the owner's is answered.
#[test]
fn a_vm_lost_with_a_message_and_the_owners_line_open_gives_both_again() {
    let mut a = Agent::start(&[]);
    let one = a.gets("FAKE-TOOL");
    a.sees(&[&note(1, 9), "init", "uses Bash"]);
    let u = a.h.send_user("and this");
    a.sees(&["line queued"]);
    a.loses_its_vm();
    a.sees(&[LOST_AT_WORK, MOVED, "uses Bash", "line queued"]);
    a.h.send(TOOL_ENDS);
    a.sees(&["tool result", "echo and this", "line started", "says ok", "line completed", "result"]);
    a.reaches(one, &["handed", "confirmed"]);
    a.h.expect_out(|v| is_result_for(v, &u), T);
    assert_eq!((a.given(1), a.given(2)), (vec![(1, false)], vec![(1, true)]));

    a.h.send_user("FAKE-TOOL");
    a.sees(&["line queued", "line started", "init", "echo FAKE-TOOL", "uses Bash"]);
    let two = a.gets("test it");
    a.sees(&[&note(2, 7)]);
    a.loses_its_vm();
    a.h.wait_until("both in the third VM", T, |h| h.spawn_count() == 3 && h.stdin_of(3).iter().any(|line| line.contains("handed over before")));
    a.h.send(TOOL_ENDS);
    a.reaches(two, &["handed", "confirmed"]);
    a.sees(&["ai-env: this chat's VM microvm-00000000-0000-4000-8000-000000000002 was lost ...", "line queued", "line started", "ai-env: the chat continues on ...", "uses Bash", "tool result", "says ok", "result", "line completed"]);
    a.ends();
}

/// A message reaches a chat that sleeps, its VM suspended: it wakes up, the message is handed over only then, and when its turn
/// is over the chat sleeps again.
#[test]
fn a_message_wakes_a_chat_that_sleeps_and_it_sleeps_again() {
    let mut a = Agent::start(&[common::remote::QUICK, ("AI_ENV_BRIDGE_LAB_PARK_AFTER_MS", "300")]);
    let parks = |h: &Harness| h.audit_events("session_park").len();
    a.h.wait_until("the chat parks", T, |h| parks(h) == 1);
    let vm = a.vm();
    a.h.rig().update_fake(|s| s.suspend(&vm).expect("SuspendMicrovm"));
    a.h.wait_until("parked with no socket", T, |h| h.wrapper_log().contains(&format!("{vm} was suspended: spawn")));
    let n = a.gets("build it");
    a.reaches(n, &["handed", "confirmed"]);
    a.sees(&[&note(1, 8), "init", "says ok", "result"]);
    assert_eq!((a.vm(), a.h.spawn_count(), a.h.audit_events("session_unpark").len()), (vm, 1, 1), "the same VM and the same Claude");
    a.h.wait_until("it parks again", T, |h| parks(h) == 2);
    a.ends();
}

/// A prepared switch to another VM comes before the messages that wait: they are given to the new Claude alone.
#[test]
fn messages_wait_for_a_switch_that_is_prepared() {
    let mut a = Agent::start(&[]);
    a.h.send_user("FAKE-TOOL");
    a.sees(&["line queued", "line started", "init", "echo FAKE-TOOL", "uses Bash"]);
    let mut command = a.h.rig().ai_env(&["session", "migrate", &a.sid, "--json"]);
    let migrate = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("ai-env session migrate");
    wait_for("the new VM made ready", || a.h.audit_events("credential_deliver").iter().any(|r| r["detail"]["source"] == "warm"));
    std::thread::sleep(Duration::from_millis(500));
    let (one, two) = (a.gets("build it"), a.gets("test it"));
    std::thread::sleep(Duration::from_millis(500));
    a.reaches(one, &[]);
    a.h.send(TOOL_ENDS);
    a.reaches(one, &["handed", "confirmed"]);
    a.reaches(two, &["handed", "confirmed"]);
    let o = migrate.wait_with_output().expect("its end");
    assert!(o.status.success() && String::from_utf8_lossy(&o.stdout).contains(r#""outcome": "done""#), "{} {}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert_eq!((a.given(1), a.given(2)), (vec![], vec![(1, false), (2, false)]));
    a.sees(&["ai-env: moving the chat off ...", "tool result", "says ok", "result", "line completed", MOVED, &note(1, 8)]);
    a.sees(&ITS_TURN);
    a.sees(&[&note(2, 7)]);
    a.sees(&ITS_TURN);
    a.ends();
}

/// The wrapper is killed while Claude works on a message, or Cursor is closed. The relay hears of no end; the next wrapper of
/// the chat gets the message from it and gives it once more, and says so.
#[test]
fn a_killed_wrappers_message_is_given_again_by_the_next_one() {
    given_again_by_the_next_wrapper(|h| {
        let pid = i32::try_from(h.pid()).expect("a pid");
        // SAFETY: the harness's own child, which it has not collected yet.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        assert_eq!(h.wait(T).0.code(), None);
    });
}

#[test]
fn a_closed_chats_message_is_given_again_when_it_is_opened() {
    given_again_by_the_next_wrapper(|h| {
        // What Cursor does when its tab is closed: Stop, and the end of the input right behind it. Claude's own code is then 1.
        // It has 1.2 s for its end: on a slow computer the wrapper ends without it, with 0.
        h.send_control("interrupt", "{}");
        closed_with(h, &[0, 1]);
    });
}

fn given_again_by_the_next_wrapper(ends: impl FnOnce(&mut Harness)) {
    let mut a = Agent::start(&[]);
    let n = a.gets("FAKE-TOOL");
    a.sees(&[&note(1, 9), "init", "uses Bash"]);
    ends(&mut a.h);
    a.reaches(n, &["handed"]);
    let resume = format!("--resume={}", a.sid);
    let mut next = Harness::prepare().launch_wrapper(a.h.rig().wrapper(&[&resume], &[("FAKE_LIFECYCLE", "1"), ("FAKE_WRITE_TRANSCRIPT", "1")]));
    let init = next.send_initialize();
    next.expect_out(|v| is_response_to(v, &init), T);
    saw(&mut next, 0, &["answer", &note(1, 9), "init", "uses Bash"]);
    next.send(TOOL_ENDS);
    saw(&mut next, 4, &["tool result", "says ok", "result"]);
    a.reaches(n, &["handed", "confirmed"]);
    assert_eq!((a.given(1), a.given(2)), (vec![(1, false)], vec![(1, true)]));
    closed(&mut next);
}

/// The relay is away while a message's turn ends: the chat goes on, and the relay hears of the end when it is back.
#[test]
fn a_relay_that_is_away_hears_of_the_end_later() {
    let mut a = Agent::start(&[]);
    let n = a.gets("FAKE-TOOL");
    a.sees(&[&note(1, 9), "init", "uses Bash"]);
    a.relay.keeps.away(true);
    a.h.send(TOOL_ENDS);
    a.sees(&["tool result", "says ok", "result"]);
    turn(&mut a.h, "and something else");
    let two = a.gets("test it");
    std::thread::sleep(Duration::from_millis(500));
    a.reaches(n, &["handed"]);
    a.relay.keeps.away(false);
    a.reaches(n, &["handed", "confirmed"]);
    a.reaches(two, &["handed", "confirmed"]);
    assert_eq!(a.given(1), [(1, false), (2, false)]);
    a.sees(&owners_turn!("and something else"));
    a.sees(&[&note(2, 7)]);
    a.sees(&ITS_TURN);
    a.ends();
}

/// The name moves to another chat: nothing that waited goes there, and nothing new comes here.
#[test]
fn a_name_that_moves_takes_no_old_message_with_it() {
    let mut a = Agent::start(&[]);
    a.h.send_user("FAKE-ASK");
    a.sees(&["line queued", "line started", "init", "echo FAKE-ASK", "uses Write", "asks about Write"]);
    let id = a.h.expect_out(common::is_permission_request, T)["request_id"].as_str().expect("its id").to_string();
    let old = a.gets("build it");
    let mut other = Harness::prepare().launch_wrapper(a.h.rig().wrapper(&[], &[("FAKE_LIFECYCLE", "1"), ("FAKE_WRITE_TRANSCRIPT", "1")]));
    let init = other.send_initialize();
    other.expect_out(|v| is_response_to(v, &init), T);
    turn(&mut other, "messenger: vm-1");
    saw(&mut other, 0, &["answer", "ai-env: this chat did not get the messenger name `vm-1`: another chat has it since ..."]);
    saw(&mut other, 2, &owners_turn!("[ai-env messenger: this chat did not get the messenger name `vm-1`: ..."));
    turn(&mut other, "messenger: vm-1 move");
    a.sees(&["ai-env: another program receives the messages for `vm-1` now. This chat gets them again when you write `messenger: vm-1` as the first line of a message"]);
    let new = a.gets("test it");
    a.reaches(new, &["handed", "confirmed"]);
    a.reaches(old, &["expired"]);
    a.h.answer_permission(&id, true);
    turn(&mut a.h, "go on");
    assert_eq!((a.given(1), a.given(2)), (vec![], vec![(2, false)]));
    saw(&mut other, 9, &["ai-env: this chat is the agent `vm-1` of the messenger now. Nothing comes that was sent to a chat of this name before."]);
    saw(&mut other, 10, &owners_turn!("[ai-env messenger: this chat is the agent `vm-1` of the messenger now. ..."));
    saw(&mut other, 17, &[&note(2, 7), "init", "says ok", "result"]);
    closed(&mut other);
    a.sees(&["answer", "tool result", "says ok", "result", "line completed"]);
    a.sees(&owners_turn!("go on"));
    a.sees(&[]);
    closed(&mut a.h);
}

/// Claude never says that it is awake: the message stays with the relay, and the chat works as ever.
#[test]
fn a_claude_that_gives_no_sign_of_life_gets_no_message() {
    let mut a = Agent::start(&[("FAKE_SILENT_STATUS", "1")]);
    let n = a.gets("build it");
    a.h.wait_until("Claude is asked", T, |h| h.stdin_of(1).iter().any(|line| line.contains("mcp_status")));
    turn(&mut a.h, "go on");
    a.reaches(n, &[]);
    assert_eq!(a.given(1), []);
    a.sees(&owners_turn!("go on"));
    a.ends();
}

/// The account's limit ends a message's turn: it waits with all others, and comes again when Claude runs with another account.
#[test]
fn a_message_that_meets_the_accounts_limit_comes_again_with_another_account() {
    let mut a = Agent::start(&[("FAKE_USAGE_LIMIT", "turn:2")]);
    a.h.rig().seal_account("work", "Wk");
    let one = a.gets("build it");
    a.sees(&[&note(1, 8), "init", "says limit", "result success, an error", "ai-env: account default hit its weekly limit ..."]);
    let two = a.gets("test it");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(a.given(1), [(1, false)], "nothing more with this account");
    a.reaches(one, &["handed"]);
    a.reaches(two, &[]);
    ai_env_cli::bridge::accounts::install(&a.h.rig().paths(), "work").expect("work installed");
    let o = a.h.rig().run(&["session", "migrate", &a.sid, "--json"], None);
    assert!(o.status.success(), "{} {}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    a.reaches(one, &["handed", "confirmed"]);
    // Its turn is the second one of the new process, and meets the limit too.
    a.reaches(two, &["handed"]);
    a.sees(&["ai-env: moving the chat off ...", MOVED, "ai-env: ..."]);
    a.sees(&ITS_TURN);
    a.sees(&[&note(2, 7), "init", "says limit", "result success, an error", "ai-env: account work hit its weekly limit ..."]);
    assert_eq!(a.given(2), [(1, true), (2, false)]);
    a.ends();
}

/// A message asks Claude to write to `lead`, and the VM is lost before the relay has answered: the turn runs again in the new
/// VM, for the message this time, and what it sends is one message.
#[test]
fn an_answer_to_a_message_leaves_once_though_the_vm_is_lost() {
    let mut a = Agent::start(&[]);
    let n = a.gets(SEND);
    a.h.wait_until("the message in work", T, |h| h.out_json().iter().any(|v| v["message"]["content"][0]["name"] == "mcp__ai-env-messenger__send"));
    let first = a.relay.messages();
    a.reaches(n, &["handed", "confirmed"]);
    a.relay.hold(true);
    let again = a.h.send_user(SEND);
    wait_for("the second one at the relay", || a.relay.messages().len() == first.len() + 1);
    a.loses_its_vm();
    wait_for("the send of the turn that runs again", || a.relay.messages().len() == first.len() + 2);
    a.relay.hold(false);
    a.h.expect_out(|v| is_result_for(v, &again), T);
    let sent = a.relay.keeps.sent();
    assert_eq!(sent.len(), 2, "{sent:?}");
    closed(&mut a.h);
}
