//! The tools as a tool server (MCP): one JSON-RPC message in, its answer out. `ai-env msg mcp` has them on its standard
//! input and output, the wrapper of a chat in a VM on Claude's own channel.
use super::tools::{instructions, list, Desk, How, Said, NO_NAME, SERVER, TOOLS};
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// The versions of the protocol that this server speaks, the newest last. What it uses of them is the same in all.
const VERSIONS: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
/// The longest line that a client may send.
const LINE_MAX: usize = 2 * 1024 * 1024;
/// Calls open at once, of one client or of one chat.
pub(super) const CALLS_MAX: usize = 32;

const NO_JSON: i32 = -32_700;
const NO_REQUEST: i32 = -32_600;
const NO_METHOD: i32 = -32_601;
const NO_PARAMS: i32 = -32_602;

/// Who is asked.
pub struct Asked<'a> {
    /// `None`: this chat has no name, and every call of a tool says so.
    pub desk: Option<&'a Desk>,
    pub name: Option<&'a str>,
    pub how: How,
}

/// What a request says. The rest of its message is gone before a call begins: a program in the VM can fill a message with
/// what takes a hundred times its length in memory, and every open call would hold it.
#[derive(Debug, PartialEq)]
struct Request {
    id: Value,
    method: String,
    /// The version of the protocol for this client.
    version: &'static str,
    tool: Option<&'static str>,
    arguments: Value,
}

impl Request {
    /// `Ok(None)`: a notification, or an answer to a request, of which this server makes none. `Err`: the answer to what is
    /// neither.
    fn of(message: &str) -> Result<Option<Request>, String> {
        let mut message = serde_json::from_str::<Value>(message).map_err(|_| fault(&Value::Null, NO_JSON, "this is no JSON"))?;
        if message.get("method").is_none() && (message.get("result").is_some() || message.get("error").is_some()) {
            return Ok(None);
        }
        let mut take = |name: &str| message.get_mut(name).map(Value::take);
        let (method, id) = match (take("method"), take("id")) {
            (Some(Value::String(_)), None) => return Ok(None),
            (Some(Value::String(method)), Some(id @ (Value::String(_) | Value::Number(_)))) => (method, id),
            _ => return Err(fault(&Value::Null, NO_REQUEST, "this is no request: it needs a method and an id")),
        };
        let mut params = take("params").unwrap_or_default();
        let version = VERSIONS.into_iter().find(|v| params["protocolVersion"] == *v).unwrap_or(VERSIONS[VERSIONS.len() - 1]);
        let tool = TOOLS.into_iter().find(|tool| params["name"] == *tool);
        let arguments = params.get_mut("arguments").map(Value::take).unwrap_or_default();
        Ok(Some(Request { id, method, version, tool, arguments }))
    }
}

/// The answer to `message`, one JSON-RPC message; `None` for a notification.
pub async fn answer(asked: Asked<'_>, message: &str) -> Option<String> {
    let Request { id, method, version, tool, arguments } = match Request::of(message) {
        Ok(request) => request?,
        Err(fault) => return Some(fault),
    };
    let result = match method.as_str() {
        "initialize" => {
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER, "version": env!("CARGO_PKG_VERSION")},
                "instructions": instructions(asked.name, asked.how),
            })
        }
        "ping" => json!({}),
        "tools/list" => list(asked.how),
        "tools/call" => {
            let Some(tool) = tool else {
                return Some(fault(&id, NO_PARAMS, &format!("there is no such tool: there are {}", TOOLS.join(", "))));
            };
            let said = match asked.desk {
                Some(desk) => desk.call(tool, &arguments).await,
                None => Said::no(NO_NAME),
            };
            json!({"content": [{"type": "text", "text": said.text}], "isError": said.refused})
        }
        _ => return Some(fault(&id, NO_METHOD, "this server has no such method")),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string())
}

fn fault(id: &Value, code: i32, text: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": text}}).to_string()
}

/// Serves one client: a message on each line of `input`, its answer on a line of `output` when it is there, so several calls
/// run at once. While [`CALLS_MAX`] are open the next line stays where it is. Ends when the input has ended and every call has
/// its answer, or when nobody reads the answers.
pub(super) async fn serve(desk: &Desk, name: &str, input: impl AsyncRead + Unpin, mut output: impl AsyncWrite + Unpin) -> std::io::Result<()> {
    let mut lines = Lines { input, buffer: Vec::new(), looked: 0, skipping: false };
    let (mut calls, mut open) = (FuturesUnordered::new(), true);
    while open || !calls.is_empty() {
        let line = tokio::select! {
            line = lines.next(), if open && calls.len() < CALLS_MAX => line?,
            Some(answer) = calls.next() => {
                write(&mut output, answer).await?;
                continue;
            }
        };
        match line {
            Line::End => open = false,
            Line::TooLong => write(&mut output, Some(fault(&Value::Null, NO_REQUEST, "this line is longer than 2 MiB"))).await?,
            Line::Whole(line) if line.iter().all(u8::is_ascii_whitespace) => {}
            Line::Whole(line) => calls.push(async move {
                let Ok(line) = String::from_utf8(line) else { return Some(fault(&Value::Null, NO_JSON, "this is no JSON")) };
                answer(Asked { desk: Some(desk), name: Some(name), how: desk.how }, &line).await
            }),
        }
    }
    Ok(())
}

async fn write(output: &mut (impl AsyncWrite + Unpin), answer: Option<String>) -> std::io::Result<()> {
    let Some(mut answer) = answer else { return Ok(()) };
    answer.push('\n');
    output.write_all(answer.as_bytes()).await?;
    output.flush().await
}

enum Line {
    Whole(Vec<u8>),
    /// Longer than [`LINE_MAX`]: it is not kept.
    TooLong,
    End,
}

/// The lines of the input. Nothing is lost when [`Lines::next`] is given up and called again.
struct Lines<R> {
    input: R,
    buffer: Vec<u8>,
    /// How much of the buffer has no line end.
    looked: usize,
    /// The rest of a line that is too long is on its way.
    skipping: bool,
}

impl<R: AsyncRead + Unpin> Lines<R> {
    async fn next(&mut self) -> std::io::Result<Line> {
        loop {
            if let Some(at) = self.buffer[self.looked..].iter().position(|b| *b == b'\n') {
                let mut line: Vec<u8> = self.buffer.drain(..=self.looked + at).collect();
                line.pop();
                self.looked = 0;
                if !std::mem::take(&mut self.skipping) {
                    return Ok(if line.len() > LINE_MAX { Line::TooLong } else { Line::Whole(line) });
                }
                continue;
            }
            self.looked = self.buffer.len();
            if self.skipping || self.looked > LINE_MAX {
                self.buffer.clear();
                self.looked = 0;
                if !std::mem::replace(&mut self.skipping, true) {
                    return Ok(Line::TooLong);
                }
            }
            if self.input.read_buf(&mut self.buffer).await? == 0 {
                self.looked = 0;
                // The last line may have no end.
                return Ok(if self.buffer.is_empty() || self.skipping { Line::End } else { Line::Whole(std::mem::take(&mut self.buffer)) });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::stand_in::server::{json as of_relay, refusal as refused, Answer};
    use super::super::tools::rig::{bench, stored, Bench};
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    async fn desk() -> Bench {
        bench(How::Asked, std::collections::BTreeMap::new(), |_, asked| match asked.line.as_str() {
            "GET /v1/messages/1" => super::super::stand_in::server::Answer::Late(
                Duration::from_millis(400),
                Box::new(of_relay(200, &json!({"number": 1, "from": "vm-1", "kind": "text", "text": "late", "stored_at": 1}))),
            ),
            _ => stored(7),
        })
        .await
    }

    async fn ask(asked: Asked<'_>, message: Value) -> Value {
        serde_json::from_str(&answer(asked, &message.to_string()).await.expect("an answer")).unwrap()
    }

    fn unnamed() -> Asked<'static> {
        Asked { desk: None, name: None, how: How::Pushed }
    }

    fn call(id: Value, tool: &str, arguments: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": arguments}})
    }

    #[tokio::test]
    async fn the_handshake_takes_a_known_version_and_offers_the_newest_for_any_other() {
        for (theirs, ours) in [("2025-06-18", "2025-06-18"), ("2024-11-05", "2024-11-05"), ("2031-01-01", "2025-11-25"), ("", "2025-11-25")] {
            let said = ask(unnamed(), json!({"jsonrpc": "2.0", "id": "a", "method": "initialize", "params": {"protocolVersion": theirs, "capabilities": {}}})).await;
            assert_eq!((&said["id"], &said["jsonrpc"], &said["result"]["protocolVersion"]), (&json!("a"), &json!("2.0"), &json!(ours)));
            assert_eq!((&said["result"]["serverInfo"]["name"], &said["result"]["capabilities"]), (&json!(SERVER), &json!({"tools": {}})));
            assert!(said["result"]["instructions"].as_str().unwrap().contains("messenger: NAME"));
        }
        let said = ask(Asked { name: Some("vm-1"), ..unnamed() }, json!({"jsonrpc": "2.0", "id": 0, "method": "initialize"})).await;
        assert!(said["result"]["instructions"].as_str().unwrap().contains("this chat was the agent `vm-1`") && said["id"] == 0);
        assert_eq!(ask(unnamed(), json!({"jsonrpc": "2.0", "id": 2, "method": "ping"})).await["result"], json!({}));
        assert_eq!(ask(unnamed(), json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})).await["result"], list(How::Pushed));
    }

    #[tokio::test]
    async fn a_call_gives_the_tools_answer_as_a_text() {
        let bench = desk().await;
        let asked = || Asked { desk: Some(&bench.desk), name: Some("lead"), how: How::Asked };
        let said = ask(asked(), call(json!(4), "send", json!({"to": ["vm-1"], "text": "x"}))).await;
        assert_eq!(said, json!({"jsonrpc": "2.0", "id": 4, "result": {"content": [{"type": "text", "text": r#"{"stored":true,"number":7,"to":["vm-1"]}"#}], "isError": false}}));
        let said = ask(asked(), call(json!(5), "send", json!({"text": "x"}))).await;
        assert!(said["result"]["isError"] == true && said["result"]["content"][0]["text"].as_str().unwrap().contains("`send` needs `to`"));
        // A chat without a name has the tools all the same, and each says what is missing.
        for tool in TOOLS {
            let said = ask(unnamed(), call(json!(6), tool, json!({"number": 1}))).await;
            assert_eq!(said["result"], json!({"content": [{"type": "text", "text": json!({"error": NO_NAME}).to_string()}], "isError": true}));
        }
    }

    #[tokio::test]
    async fn what_is_no_request_gets_its_code_and_a_notification_nothing() {
        for (message, id, code) in [
            ("{", Value::Null, NO_JSON),
            ("", Value::Null, NO_JSON),
            (&"[".repeat(100_000), Value::Null, NO_JSON),
            ("[]", Value::Null, NO_REQUEST),
            ("17", Value::Null, NO_REQUEST),
            ("{}", Value::Null, NO_REQUEST),
            (r#"{"id":1}"#, Value::Null, NO_REQUEST),
            (r#"{"id":1,"method":5}"#, Value::Null, NO_REQUEST),
            (r#"{"id":null,"method":"ping"}"#, Value::Null, NO_REQUEST),
            (r#"{"id":{},"method":"ping"}"#, Value::Null, NO_REQUEST),
            (r#"{"id":1,"method":"resources/list"}"#, json!(1), NO_METHOD),
            (r#"{"id":1,"method":"tools/call"}"#, json!(1), NO_PARAMS),
            (r#"{"id":1,"method":"tools/call","params":{"name":"take"}}"#, json!(1), NO_PARAMS),
        ] {
            let said: Value = serde_json::from_str(&answer(unnamed(), message).await.unwrap()).unwrap();
            assert_eq!((&said["id"], &said["error"]["code"], said.get("result")), (&id, &json!(code), None), "{}", &message[..message.len().min(60)]);
        }
        for message in [r#"{"method":"notifications/initialized"}"#, r#"{"method":"notifications/cancelled","params":{"requestId":1}}"#, r#"{"method":"tools/call"}"#, r#"{"id":1,"result":{}}"#, r#"{"id":1,"error":{"code":1}}"#] {
            assert_eq!(answer(unnamed(), message).await, None, "{message}");
        }
    }

    #[test]
    fn what_a_message_holds_beside_the_request_is_not_kept() {
        let plain = call(json!(1), "send", json!({"to": "vm-1", "text": "x"}));
        let mut full = plain.clone();
        let much = json!(vec![json!({"": 0}); 100]);
        full["much"] = much.clone();
        full["params"]["much"] = much.clone();
        full["params"]["_meta"] = much;
        let kept = |message: &Value| Request::of(&message.to_string()).unwrap().unwrap();
        assert_eq!(kept(&full), kept(&plain));
        assert_eq!(kept(&plain), Request { id: json!(1), method: "tools/call".into(), version: "2025-11-25", tool: Some("send"), arguments: json!({"to": "vm-1", "text": "x"}) });
    }

    /// The server's answers to `input`, each line of it.
    async fn served(bench: &Bench, input: &[u8]) -> Vec<Value> {
        let mut output = Vec::new();
        serve(&bench.desk, "lead", input, &mut output).await.unwrap();
        assert!(output.is_empty() || output.ends_with(b"\n"));
        String::from_utf8(output).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    #[tokio::test]
    async fn no_line_ends_the_server_whatever_it_holds() {
        let bench = desk().await;
        let ping = |id: u32| format!("{}\n", json!({"jsonrpc": "2.0", "id": id, "method": "ping"})).into_bytes();
        let long = |n: usize| [vec![b'x'; n], b"\n".to_vec()].concat();
        let fits = |id: u32| {
            let rest = LINE_MAX - ping(id).len() + 1;
            [ping(id)[..ping(id).len() - 1].to_vec(), vec![b' '; rest], b"\n".to_vec()].concat()
        };
        let input = [ping(1), b"\n \r\n".to_vec(), b"\xff\xfe\n".to_vec(), long(LINE_MAX + 1), ping(2), long(3 * LINE_MAX + 77), fits(3), b"{\n".to_vec(), ping(4)].concat();
        let said = served(&bench, &input).await;
        let seen: Vec<(Value, Value)> = said.iter().map(|s| (s["id"].clone(), s["error"]["code"].clone())).collect();
        let (none, ok) = (Value::Null, |id: u32| (json!(id), Value::Null));
        for (what, n) in [((none.clone(), json!(NO_JSON)), 2), ((none, json!(NO_REQUEST)), 2), (ok(1), 1), (ok(2), 1), (ok(3), 1), (ok(4), 1)] {
            assert_eq!(seen.iter().filter(|s| **s == what).count(), n, "{what:?} in {seen:?}");
        }
        assert_eq!(seen.len(), 8);
        // The last line may lack its end, and one that is cut in the middle of what is too long is told once.
        assert_eq!(served(&bench, ping(9).trim_ascii_end()).await.len(), 1);
        assert_eq!(served(&bench, &long(LINE_MAX + 9)[..LINE_MAX + 5]).await.len(), 1);
    }

    /// It is refused while it still comes, so it cannot fill the memory.
    #[tokio::test]
    async fn a_line_without_an_end_is_not_kept() {
        let bench = desk().await;
        let ((mut ours, theirs), (answers, output)) = (tokio::io::duplex(65_536), tokio::io::duplex(65_536));
        let client = async move {
            let mut answers = BufReader::new(answers).lines();
            ours.write_all(&vec![b'x'; LINE_MAX + 100_000]).await.unwrap();
            let line = answers.next_line().await.unwrap().unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["error"]["code"], NO_REQUEST);
        };
        let (end, ()) = tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(serve(&bench.desk, "lead", theirs, output), client) }).await.unwrap();
        assert!(end.is_ok());
    }

    #[tokio::test]
    async fn several_calls_at_once_are_answered_as_they_finish() {
        let bench = desk().await;
        let input = [call(json!("slow"), "read", json!({"number": 1})), json!({"id": "quick", "method": "ping"})].map(|m| format!("{m}\n")).concat();
        let said = served(&bench, input.as_bytes()).await;
        assert_eq!(said.iter().map(|s| s["id"].as_str().unwrap()).collect::<Vec<_>>(), ["quick", "slow"], "the input's end does not cut the slow one off");
        assert!(said[1]["result"]["content"][0]["text"].as_str().unwrap().contains("late"));
    }

    /// A client sends its next line when it has the answer to the last one.
    #[tokio::test]
    async fn an_answer_does_not_wait_for_the_next_line() {
        let bench = desk().await;
        let ((mut ours, theirs), (answers, output)) = (tokio::io::duplex(64), tokio::io::duplex(64));
        let client = async move {
            let mut answers = BufReader::new(answers).lines();
            for id in 0..3 {
                ours.write_all(format!("{}\n", json!({"id": id, "method": "ping"})).as_bytes()).await.unwrap();
                let line = answers.next_line().await.unwrap().unwrap();
                assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], id);
            }
        };
        let (end, ()) = tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(serve(&bench.desk, "lead", theirs, output), client) }).await.unwrap();
        assert!(end.is_ok());
    }

    #[tokio::test]
    async fn a_client_that_is_gone_ends_the_server() {
        let bench = desk().await;
        let (answers, output) = tokio::io::duplex(64);
        drop(answers);
        let (mut ours, theirs) = tokio::io::duplex(64);
        ours.write_all(b"{}\n").await.unwrap();
        let end = tokio::time::timeout(Duration::from_secs(20), serve(&bench.desk, "lead", theirs, output)).await.unwrap();
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    }

    /// A client that asks and asks holds no more memory and no more of the relay's time than one that waits.
    #[tokio::test]
    async fn the_calls_that_run_at_once_have_a_limit_and_every_one_gets_its_answer() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let slow = std::sync::Arc::new(AtomicBool::new(true));
        let still = slow.clone();
        let bench = bench(How::Asked, std::collections::BTreeMap::new(), move |_, _| {
            if still.load(Ordering::SeqCst) { Answer::Silent } else { refused(ai_env_messenger::wire::Code::NoSuchMessage, "no such message") }
        })
        .await;
        let input = (0..200).map(|i| format!("{}\n", call(json!(i), "read", json!({"number": 1})))).collect::<String>();
        let mut output = Vec::new();
        {
            let mut serving = std::pin::pin!(serve(&bench.desk, "lead", input.as_bytes(), &mut output));
            assert!(tokio::time::timeout(Duration::from_secs(2), &mut serving).await.is_err(), "the relay does not answer");
            assert_eq!(bench.relay.asked().len(), CALLS_MAX);
        }
        // Dropped, those calls are gone. A relay that answers gets to all of them.
        slow.store(false, Ordering::SeqCst);
        output.clear();
        serve(&bench.desk, "lead", input.as_bytes(), &mut output).await.unwrap();
        assert_eq!(output.iter().filter(|b| **b == b'\n').count(), 200);
    }
}
