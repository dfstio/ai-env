//! `ai-env msg` through the real binary, against the stand-in of the relay that the unit tests of `bridge::messenger` use:
//! exit codes, what goes to which output, files both ways, `wait` and the tool server.
use super::common::*;
use super::stand_in::server::{file, json as answer, refusal, relays_own, takes_files, token, Answer, Asked, Server};
use ai_env_cli::wire::time::unix_now;
use ai_env_messenger::limits::TOKEN_TTL_S;
use ai_env_messenger::wire::{Code, Event};
use serde_json::{json, Value};
use sha2::Digest as _;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

/// How long one command may run here.
const LIMIT: Duration = Duration::from_secs(25);

/// A home folder with the agent `lead` in it, who may write to `vm-1`, and its relay.
struct World {
    tmp: TempDir,
    relay: Server,
    runtime: tokio::runtime::Runtime,
}

impl World {
    fn new(of_relay: impl Fn(usize, &Asked) -> Answer + Send + Sync + 'static) -> World {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let relay = runtime.block_on(Server::start(relays_own(), ai_env_worker::tls::relay_provider(), of_relay));
        let w = World { tmp: TempDir::new().unwrap(), relay, runtime };
        fs::create_dir_all(w.folder().join("tokens")).unwrap();
        fs::create_dir_all(w.project().join("src")).unwrap();
        fs::create_dir(w.project().join(".git")).unwrap();
        let known = json!({"address": "127.0.0.1", "port": w.relay.address.port(), "relay_id": "ai-env-relay", "authority": ai_env_worker::certs::pem("CERTIFICATE", &w.relay.authority)});
        fs::write(w.folder().join("relay.json"), known.to_string()).unwrap();
        w.token(TOKEN_TTL_S);
        w
    }

    /// The token of `lead` that ends in `seconds`.
    fn token(&self, seconds: u64) {
        fs::write(self.folder().join("tokens/lead.jwt"), token("lead", &["vm-1"], unix_now() + seconds)).unwrap();
    }

    fn folder(&self) -> PathBuf {
        self.tmp.path().join("keys/messenger")
    }

    fn project(&self) -> PathBuf {
        self.tmp.path().join("project")
    }

    /// `ai-env msg <args>` in the project's folder `src`, as `lead`.
    fn msg(&self, args: &[&str]) -> Command {
        let mut cmd = ai_env(self.tmp.path(), &[&["msg"], args].concat());
        cmd.env("AI_ENV_MESSENGER_NAME", "lead").current_dir(self.project().join("src"));
        cmd
    }

    fn asked(&self) -> Vec<(String, String)> {
        self.relay.asked().into_iter().map(|a| (a.line, String::from_utf8(a.body).unwrap())).collect()
    }
}

/// Its exit code, stdout and stderr.
fn ends(out: Output) -> (i32, String, String) {
    (out.status.code().expect("an exit code"), stdout(&out), stderr(&out))
}

fn done(mut cmd: Command) -> (i32, String, String) {
    let child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    ends(finish(child, LIMIT, "ai-env msg"))
}

fn message(number: u64, text: &str) -> Value {
    json!({"number": number, "from": "vm-1", "kind": "text", "text": text, "stored_at": 1})
}

fn event(message: Value) -> String {
    let event = Event::Message(serde_json::from_value(message).unwrap());
    format!("{}\n", serde_json::to_string(&event).unwrap())
}

/// The answer to a listener, and the end where its events go in.
fn listening() -> (UnboundedSender<String>, Mutex<Option<Answer>>) {
    let (tell, lines) = unbounded_channel();
    tell.send(format!("{}\n", serde_json::to_string(&Event::Hello { name: "lead".into(), to: vec!["vm-1".into()], now: 1, exp: 2 }).unwrap())).unwrap();
    (tell, Mutex::new(Some(Answer::Lines(lines))))
}

#[test]
fn each_command_prints_one_json_object_and_nothing_else() {
    let w = World::new(|_, asked| match asked.line.as_str() {
        "POST /v1/messages" => answer(200, &json!({"number": 17, "stored_at": 1, "expires_at": 2})),
        "POST /v1/files" => refusal(Code::NotAllowed, "Not now."),
        "GET /v1/messages?state=waiting" => answer(200, &json!({"messages": [], "more": false})),
        "GET /v1/messages/3" => answer(200, &message(3, "hello")),
        "POST /v1/present" => answer(200, &json!({"name": "lead", "now": 5, "exp": 86_400, "waiting": 2})),
        line if line.ends_with("/state") => answer(200, &json!({"state": asked.json()["state"]})),
        _ => refusal(Code::NoSuchMessage, "You have no message or file of this number."),
    });
    let sent = (0, "{\"stored\":true,\"number\":17,\"to\":[\"vm-1\"]}\n".to_string(), String::new());
    assert_eq!(done(w.msg(&["send", "--to", "vm-1", "--kind", "markdown", "--reply-to", "12", "# please"])), sent);
    let mut cmd = w.msg(&["send", "--to", "vm-1", "-"]);
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"from\nstdin\n").unwrap();
    assert_eq!(ends(finish(child, LIMIT, "msg send -")), sent);
    let bodies: Vec<Value> = w.asked().iter().map(|a| serde_json::from_str(&a.1).unwrap()).collect();
    assert_eq!((&bodies[0]["text"], &bodies[0]["kind"], &bodies[0]["reply_to"], &bodies[1]["text"]), (&json!("# please"), &json!("markdown"), &json!(12), &json!("from\nstdin\n")));

    // A path starts where the command runs; the project is its whole checkout.
    fs::write(w.project().join("notes.md"), "x").unwrap();
    let (code, out, _) = done(w.msg(&["send", "--to", "vm-1", "--file", "../notes.md"]));
    assert_eq!((code, out.as_str()), (1, "{\"error\":\"Not now.\"}\n"));
    assert_eq!(serde_json::from_str::<Value>(&w.asked()[2].1).unwrap()["files"][0]["name"], "notes.md");
    let (code, out, _) = done(w.msg(&["send", "--to", "vm-1", "--file", "../../keys/messenger/tokens/lead.jwt"]));
    assert!(code == 1 && out.contains("copy it into the project first"), "{out}");

    assert_eq!(done(w.msg(&["read", "--done", "1", "--done", "2", "--failed", "4"])), (0, "{\"messages\":[]}\n".into(), String::new()));
    let states: Vec<(String, String)> = w.asked().into_iter().filter(|a| a.0.ends_with("/state")).collect();
    let state = |n: u32, state: &str| (format!("POST /v1/messages/{n}/state"), format!("{{\"state\":\"{state}\"}}"));
    assert_eq!(states, [state(1, "confirmed"), state(2, "confirmed"), state(4, "failed")]);
    let (code, out, _) = done(w.msg(&["read", "3"]));
    assert!(code == 0 && out.starts_with("{\"message_from_agent\":\"vm-1\",\"number\":3,") && out.lines().count() == 1, "{out}");
    let (code, out, _) = done(w.msg(&["status"]));
    assert_eq!((code, out.as_str()), (0, "{\"name\":\"lead\",\"may_write_to\":[\"vm-1\"],\"token_ends\":\"1970-01-02T00:00:00Z\",\"waiting\":2}\n"));
    let (code, out, err) = done(w.msg(&["get", "9", "1"]));
    assert!(code == 1 && out.contains("no message or file of this number") && err.is_empty(), "{out} {err}");
}

/// The binary's own client brings a file to the relay and fetches one from it.
#[test]
fn a_file_goes_out_and_comes_in() {
    let bytes: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
    let info = json!({"index": 1, "name": "CLAUDE.md", "size": bytes.len(), "sha256": hex::encode(sha2::Sha256::digest(&bytes))});
    let w = World::new({
        let bytes = bytes.clone();
        move |_, asked| match asked.line.as_str() {
            "POST /v1/messages" => answer(200, &json!({"number": 17, "stored_at": 1, "expires_at": 2})),
            "GET /v1/messages/3" => {
                let mut message = message(3, "");
                message["files"] = json!([info]);
                answer(200, &message)
            }
            "GET /v1/messages/3/files/1" => file(&info, &bytes),
            _ => takes_files(asked).unwrap_or_else(|| answer(200, &json!({"state": "handed"}))),
        }
    });
    fs::write(w.project().join("data.bin"), &bytes).unwrap();
    let (code, out, err) = done(w.msg(&["send", "--to", "vm-1", "--file", "../data.bin"]));
    assert_eq!((code, out.as_str(), err.as_str()), (0, "{\"stored\":true,\"number\":17,\"to\":[\"vm-1\"]}\n", ""));
    let asked = w.relay.asked();
    let brought = asked.iter().find(|a| a.line.starts_with("PUT /v1/files/")).unwrap();
    assert!(brought.body == bytes);
    assert_eq!(asked.last().unwrap().json()["files"], json!([brought.line.strip_prefix("PUT /v1/files/").unwrap()]));
    let (code, out, err) = done(w.msg(&["get", "3", "1"]));
    let saved = w.tmp.path().canonicalize().unwrap().join(".ai-env-messages/lead/3/file-1.md");
    assert_eq!((code, serde_json::from_str::<Value>(&out).unwrap(), err.as_str()), (0, json!({"number": 3, "files": [{"file": 1, "name": "CLAUDE.md", "saved_as": saved}]}), ""));
    assert!(fs::read(saved).unwrap() == bytes);
}

#[test]
fn wrong_arguments_exit_2_and_what_is_missing_here_exits_1_with_nothing_on_stdout() {
    let w = World::new(|_, asked| panic!("{}", asked.line));
    let mut nobody = w.msg(&["status"]);
    nobody.env_remove("AI_ENV_MESSENGER_NAME");
    let (code, out, err) = done(nobody);
    assert!(code == 2 && out.is_empty() && err.contains("--as NAME or AI_ENV_MESSENGER_NAME"), "{err}");
    for args in [&["--as", "Lead!", "status"][..], &["send", "--to", "vm-1"], &["send", "text"], &["send", "--again", "x", "text"], &["read", "0"], &["get"], &["wait", "--done", "x"]] {
        let (code, out, err) = done(w.msg(args));
        assert!(code == 2 && out.is_empty() && !err.is_empty(), "{args:?}: {code} {err}");
    }
    // `--as` counts more than the variable, and a name without a token hears what the owner has to do.
    for args in [&["--as", "vm-9", "wait", "--done", "1"][..], &["--as", "vm-9", "wait"], &["wait", "--as", "vm-9"]] {
        let (code, out, err) = done(w.msg(args));
        assert!(code == 1 && out.is_empty() && err.contains("ai-env messenger tokens"), "{args:?}: {code} {err}");
    }
    fs::remove_file(w.folder().join("relay.json")).unwrap();
    for args in [&["status"][..], &["wait"], &["mcp"]] {
        let (code, out, err) = done(w.msg(args));
        assert!(code == 1 && out.is_empty() && err.contains("relay.json: not found: the owner writes it with ai-env messenger tokens"), "{args:?}: {code} {err}");
    }
}

#[test]
fn a_token_that_ends_within_a_day_is_named_on_stderr() {
    let w = World::new(|_, _| answer(200, &json!({"messages": [], "more": false})));
    for (seconds, told) in [(86_300, true), (90_000, false)] {
        w.token(seconds);
        let (code, out, err) = done(w.msg(&["read"]));
        assert_eq!((code, out.as_str(), err.contains("the token of `lead` ends at") && err.lines().count() == 1, err.is_empty()), (0, "{\"messages\":[]}\n", told, !told), "{err}");
    }
}

#[test]
fn again_sends_what_was_kept_and_forgets_it() {
    let w = World::new(|_, _| answer(200, &json!({"number": 5, "stored_at": 1, "expires_at": 2})));
    let id = uuid::Uuid::now_v7().to_string();
    let message = json!({"id": id, "to": ["vm-1"], "kind": "text", "text": "kept"});
    let path = w.folder().join(format!("unsent/{id}.json"));
    fs::create_dir(w.folder().join("unsent")).unwrap();
    fs::write(&path, json!({"as": "lead", "message": message}).to_string()).unwrap();
    let (code, out, _) = done(w.msg(&["send", "--again", &id]));
    assert_eq!((code, out.as_str(), path.exists()), (0, "{\"stored\":true,\"number\":5,\"to\":[\"vm-1\"]}\n", false));
    assert_eq!(serde_json::from_str::<Value>(&w.asked()[0].1).unwrap()["id"], json!(id));
    let (code, out, _) = done(w.msg(&["send", "--again", &id]));
    assert!(code == 1 && out.contains("no message of this id"), "{out}");
    // One that somebody changed so that it cannot be sent is refused at once, not tried for a minute.
    fs::write(&path, json!({"as": "lead", "message": {"id": id, "to": [], "kind": "text", "text": "kept"}}).to_string()).unwrap();
    assert_eq!((done(w.msg(&["send", "--again", &id])).0, w.asked().len()), (1, 1));
}

// ---- wait ---------------------------------------------------------------------------------------

/// What `wait` prints: the message in one line, then what comes next.
#[test]
fn wait_reports_what_ended_then_gives_the_first_message_that_the_relay_knows_as_handed() {
    let (tell, listener) = listening();
    let w = World::new(move |_, asked| match asked.line.as_str() {
        "GET /v1/listen" => listener.lock().unwrap().take().unwrap_or(Answer::Silent),
        "GET /v1/messages?state=waiting" => {
            let heads = [7, 8, 9].map(|n| json!({"number": n, "from": "vm-1", "kind": "text", "size": 1, "files": 0, "stored_at": 1, "state": "stored"}));
            answer(200, &json!({"messages": heads, "more": false}))
        }
        "POST /v1/messages/5/state" => refusal(Code::NoSuchMessage, "gone"),
        "POST /v1/messages/6/state" => answer(200, &json!({"state": "expired"})),
        line if line.ends_with("/state") => answer(200, &json!({"state": asked.json()["state"]})),
        other => panic!("{other}"),
    });
    let child = w.msg(&["wait", "--done", "2", "--failed", "3"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    let mut ended = message(4, "at its end");
    ended["state"] = json!("confirmed");
    for one in [ended, message(5, "gone"), message(6, "expired"), message(7, "two\nlines"), message(8, "later")] {
        tell.send(event(one)).unwrap();
    }
    let (code, out, err) = ends(finish(child, LIMIT, "msg wait"));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!((code, lines.len(), err.as_str()), (0, 2, ""), "{out}");
    let given: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!((&given["number"], &given["text"], &given["message_from_agent"]), (&json!(7), &json!("two\nlines"), &json!("vm-1")));
    assert_eq!(lines[1], "Next: ai-env msg --as lead wait --done 7 (when the work on message 7 has ended; with --failed 7 instead if it could not be done; without either it comes again). 2 more messages wait.");
    let asked: Vec<String> = w.asked().iter().map(|(line, body)| format!("{line} {body}")).collect();
    let state = |n: u32, state: &str| format!("POST /v1/messages/{n}/state {{\"state\":\"{state}\"}}");
    assert_eq!(asked, [state(2, "confirmed"), state(3, "failed"), "GET /v1/listen ".into(), state(5, "handed"), state(6, "handed"), state(7, "handed"), "GET /v1/messages?state=waiting ".into()]);
}

/// The report hangs: nothing is printed for a message that the relay does not know as handed over.
#[test]
fn wait_prints_nothing_before_the_report_and_nothing_while_it_waits() {
    let (tell, listener) = listening();
    let w = World::new(move |_, asked| match asked.line.as_str() {
        "GET /v1/listen" => listener.lock().unwrap().take().unwrap_or(Answer::Silent),
        _ => Answer::Silent,
    });
    tell.send(event(message(7, "x"))).unwrap();
    let mut child = w.msg(&["wait"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !w.asked().iter().any(|a| a.0 == "POST /v1/messages/7/state") {
        assert!(std::time::Instant::now() < deadline, "{:?}", w.asked());
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none());
    child.kill().unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!((stdout(&out), stderr(&out)), (String::new(), String::new()));
}

#[test]
fn wait_ends_after_its_time_with_no_message() {
    let (_tell, listener) = listening();
    let w = World::new(move |_, _| listener.lock().unwrap().take().unwrap_or(Answer::Silent));
    assert_eq!(done(w.msg(&["wait", "--timeout", "1"])), (0, "{\"messages\":[]}\n".into(), String::new()));
    // A relay that is away is told, on stderr alone; a report that did not go through is no quiet end.
    let away = World::new(|_, _| Answer::Raw(Vec::new()));
    let (code, out, err) = done(away.msg(&["wait", "--timeout", "2"]));
    assert!(code == 0 && out == "{\"messages\":[]}\n" && err.contains("no connection to the relay"), "{code} {out} {err}");
    let (code, out, err) = done(away.msg(&["wait", "--timeout", "2", "--done", "4"]));
    assert!(code == 1 && out.is_empty() && err.contains("did not take the report"), "{code} {out} {err}");
}

#[test]
fn wait_exits_3_when_another_program_has_the_name_and_1_when_the_token_is_refused() {
    let (tell, listener) = listening();
    let w = World::new(move |_, _| listener.lock().unwrap().take().unwrap_or(Answer::Silent));
    tell.send(format!("{}\n", serde_json::to_string(&Event::Bye { code: Code::Elsewhere }).unwrap())).unwrap();
    let (code, out, err) = done(w.msg(&["wait"]));
    assert!(code == 3 && out.is_empty() && err.contains("another program listens for the messages of `lead`") && err.lines().count() == 1, "{code} {err}");
    let refused = World::new(|_, _| refusal(Code::TokenReplaced, "A newer token was used."));
    for args in [&["wait"][..], &["wait", "--done", "1"]] {
        let (code, out, err) = done(refused.msg(args));
        assert!(code == 1 && out.is_empty() && err.contains("The owner has to make a new token: ai-env messenger tokens."), "{code} {err}");
    }
}

/// The relay goes away and comes back with a message: nothing is said of it.
#[test]
fn wait_outlives_a_lost_connection() {
    let (first, listener) = listening();
    let (second, later) = listening();
    let listeners = Mutex::new(vec![later, listener]);
    let w = World::new(move |_, asked| match asked.line.as_str() {
        "GET /v1/listen" => listeners.lock().unwrap().pop().map_or(Answer::Silent, |l| l.lock().unwrap().take().unwrap()),
        "GET /v1/messages?state=waiting" => answer(200, &json!({"messages": [], "more": false})),
        _ => answer(200, &json!({"state": "handed"})),
    });
    second.send(event(message(7, "after"))).unwrap();
    let child = w.msg(&["wait"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    drop(first);
    let (code, out, err) = ends(finish(child, LIMIT, "msg wait"));
    assert!(code == 0 && err.is_empty() && out.contains("\"text\":\"after\"") && out.ends_with("No other message waits.\n"), "{code} {out} {err}");
}

// ---- mcp ----------------------------------------------------------------------------------------

#[test]
fn the_tool_server_speaks_lines_on_standard_output_and_ends_with_its_input() {
    let w = World::new(|_, _| answer(200, &json!({"number": 17, "stored_at": 1, "expires_at": 2})));
    w.token(80_000);
    let mut child = w.msg(&["mcp"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let (mut to, mut from) = (child.stdin.take().unwrap(), BufReader::new(child.stdout.take().unwrap()));
    let mut ask = |line: &str| {
        to.write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut said = String::new();
        from.read_line(&mut said).unwrap();
        serde_json::from_str::<Value>(&said).unwrap()
    };
    let said = ask(r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{}}}"#);
    assert!(said["result"]["instructions"].as_str().unwrap().contains("ai-env msg --as lead wait"), "{said}");
    assert_eq!(ask("no json")["error"]["code"], -32700);
    let said = ask("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}");
    assert_eq!((&said["id"], said["result"]["tools"].as_array().unwrap().len()), (&json!(1), 4));
    let said = ask(r#"{"jsonrpc":"2.0","id":"c","method":"tools/call","params":{"name":"send","arguments":{"to":["vm-1"],"text":"x"}}}"#);
    assert_eq!(said["result"], json!({"content": [{"type": "text", "text": "{\"stored\":true,\"number\":17,\"to\":[\"vm-1\"]}"}], "isError": false}));
    drop(to);
    let mut rest = String::new();
    from.read_to_string(&mut rest).unwrap();
    let (code, _, err) = ends(finish(child, LIMIT, "msg mcp"));
    assert!(code == 0 && rest.is_empty() && err.contains("the token of `lead` ends at") && err.lines().count() == 1, "{code} {rest} {err}");
    w.runtime.block_on(async {});
}
