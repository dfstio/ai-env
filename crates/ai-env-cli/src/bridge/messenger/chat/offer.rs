//! The tool server on Claude's own channel: named in Cursor's lines, and its requests picked out of Claude's.
//!
//! A line is changed as bytes: what is written into it goes to one place, and everything else of it stays as Cursor wrote it.
use crate::bridge::messenger::place::FOLDER;
use crate::bridge::messenger::tools::{SERVER, TOOLS};
use crate::wire::claude::{classify_host, control_error_line, control_success_line, HostFrame};
use bytes::Bytes;
use serde::de::{MapAccess, Visitor};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::ops::Range;

/// What a notification is answered with: Claude waits for an answer to every message.
const NOTHING: &str = r#"{"jsonrpc":"2.0","result":{},"id":0}"#;

/// `line` of Cursor's with the tool server in it: an `initialize`, or a new list of servers. A server of that name from
/// anybody else gives way to it. `None` for every other line, which goes on as it is.
pub fn with_server(line: &[u8]) -> Option<Bytes> {
    let HostFrame::ControlRequest { subtype: Some(subtype), request: Some(request), .. } = classify_host(line) else { return None };
    let edits = match subtype.as_ref() {
        "initialize" => in_initialize(line, request)?,
        "mcp_set_servers" => in_servers(line, request)?,
        _ => return None,
    };
    let mut out = Vec::with_capacity(line.len() + 128);
    let mut done = 0;
    for (at, text) in edits {
        out.extend_from_slice(&line[done..at.start]);
        out.extend_from_slice(text.as_bytes());
        done = at.end;
    }
    out.extend_from_slice(&line[done..]);
    Some(Bytes::from(out))
}

/// What to write into a line, and what it takes the place of, in the order of the line.
type Edits = Vec<(Range<usize>, String)>;

/// `initialize`: its list `sdkMcpServers`, and `sdkMcpServerManifests`, where a server's tools can stand already.
fn in_initialize(line: &[u8], request: &RawValue) -> Option<Edits> {
    let Object(fields) = serde_json::from_str(request.get()).ok()?;
    let mut edits = Edits::new();
    match field(&fields, "sdkMcpServers")? {
        None => edits.push(first_field(line, request, &format!(r#""sdkMcpServers":["{SERVER}"]"#), fields.is_empty())),
        Some(list) if list.get() == "null" => edits.push((place(line, list), format!(r#"["{SERVER}"]"#))),
        Some(list) => {
            let names: Vec<&RawValue> = serde_json::from_str(list.get()).ok()?;
            if !names.iter().any(|name| is(name, SERVER)) {
                let end = place(line, list).end - 1;
                edits.push((end..end, format!("{}\"{SERVER}\"", if names.is_empty() { "" } else { "," })));
            }
        }
    }
    // One of another server by this name: Claude would show the model that one's tools and ask for none of ours.
    if let Some(manifests) = field(&fields, "sdkMcpServerManifests")? {
        if let Ok(Object(of)) = serde_json::from_str(manifests.get()) {
            if of.iter().any(|(name, _)| is(name, SERVER)) {
                let others: Vec<String> = of.iter().filter(|(name, _)| !is(name, SERVER)).map(|(name, manifest)| format!("{name}:{manifest}")).collect();
                edits.push((place(line, manifests), format!("{{{}}}", others.join(","))));
            }
        }
    }
    edits.sort_by_key(|(at, _)| at.start);
    (!edits.is_empty()).then_some(edits)
}

/// `mcp_set_servers`: its map `servers`. Claude ends each server that is not in it.
fn in_servers(line: &[u8], request: &RawValue) -> Option<Edits> {
    let ours = format!(r#"{{"type":"sdk","name":"{SERVER}"}}"#);
    let named = format!(r#""{SERVER}":{ours}"#);
    let Object(fields) = serde_json::from_str(request.get()).ok()?;
    let Some(servers) = field(&fields, "servers")? else {
        return Some(vec![first_field(line, request, &format!(r#""servers":{{{named}}}"#), fields.is_empty())]);
    };
    if servers.get() == "null" {
        return Some(vec![(place(line, servers), format!("{{{named}}}"))]);
    }
    let Object(of) = serde_json::from_str(servers.get()).ok()?;
    let theirs: Vec<&RawValue> = of.iter().filter(|(name, _)| is(name, SERVER)).map(|(_, server)| *server).collect();
    if theirs.is_empty() {
        return Some(vec![first_field(line, servers, &named, of.is_empty())]);
    }
    let edits: Edits = theirs.into_iter().filter(|server| server.get() != ours).map(|server| (place(line, server), ours.clone())).collect();
    (!edits.is_empty()).then_some(edits)
}

/// The fields of a JSON object in their order, the names as they are written; one that stands twice is there twice. A name can
/// hold half of a pair of surrogates, which JavaScript reads and Rust does not: the other fields count all the same.
struct Object<'a>(Vec<(&'a RawValue, &'a RawValue)>);

impl<'de: 'a, 'a> Deserialize<'de> for Object<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Object<'a>, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Object<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Object<'de>, M::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(Object(fields))
            }
        }
        d.deserialize_map(Fields)
    }
}

/// The value of `name`, if it is there. The outer `None`: it stands there twice, and which one counts is not ours to say.
fn field<'a>(fields: &[(&'a RawValue, &'a RawValue)], name: &str) -> Option<Option<&'a RawValue>> {
    let mut values = fields.iter().filter(|(field, _)| is(field, name)).map(|(_, value)| *value);
    let value = values.next();
    values.next().is_none().then_some(value)
}

/// The value of `name`; the last one of several, which is what Cursor reads.
fn last<'a>(fields: &[(&'a RawValue, &'a RawValue)], name: &str) -> Option<&'a RawValue> {
    fields.iter().rev().find(|(field, _)| is(field, name)).map(|(_, value)| *value)
}

/// Whether `raw` is the string `text`.
fn is(raw: &RawValue, text: &str) -> bool {
    /// Borrows from the line when it has no escapes.
    #[derive(Deserialize)]
    struct Text<'a>(#[serde(borrow)] Cow<'a, str>);
    serde_json::from_str::<Text<'_>>(raw.get()).is_ok_and(|is| is.0 == text)
}

/// Where `raw`, a slice of `line`, stands in it.
fn place(line: &[u8], raw: &RawValue) -> Range<usize> {
    let start = raw.get().as_ptr() as usize - line.as_ptr() as usize;
    start..start + raw.get().len()
}

/// `text` as the first field of `object`, which has none before when it is `empty`.
fn first_field(line: &[u8], object: &RawValue, text: &str, empty: bool) -> (Range<usize>, String) {
    let at = place(line, object).start + 1;
    (at..at, format!("{text}{}", if empty { "" } else { "," }))
}

/// What Claude asks the tool server.
#[derive(Debug)]
pub enum Request {
    /// `mcp_message`: one JSON-RPC message.
    Message { request_id: String, message: Box<RawValue> },
    /// `can_use_tool` for one of the tools, with its arguments.
    MayUse { request_id: String, input: Box<RawValue> },
}

/// `line` of Claude's as a request to the tool server; `None` for every other line. Whatever Cursor would read as one is one
/// here, so that Cursor never gets it: a program in the VM can write a name with escapes, a field twice, or bytes that are no
/// text. What is missing is empty here. One way is left: Cursor ends a line at a lone CR, U+2028 and U+2029 too, and has only
/// "no such server" to say to a request that stands behind one.
pub fn request(line: &[u8]) -> Option<Request> {
    // Claude's other lines are many: only one that can name the server is looked into.
    if !line.contains(&b'\\') && !line.windows(SERVER.len()).any(|w| w == SERVER.as_bytes()) {
        return None;
    }
    let line = String::from_utf8_lossy(line);
    let Object(line) = serde_json::from_str(&line).ok()?;
    if !last(&line, "type").is_some_and(|ty| is(ty, "control_request")) {
        return None;
    }
    let Object(asked) = serde_json::from_str(last(&line, "request")?.get()).ok()?;
    let has = |name: &str, text: &str| last(&asked, name).is_some_and(|raw| is(raw, text));
    let request_id = last(&line, "request_id").and_then(|id| serde_json::from_str(id.get()).ok()).unwrap_or_default();
    let part = |name: &str, none: &str| last(&asked, name).map(ToOwned::to_owned).or_else(|| RawValue::from_string(none.to_string()).ok());
    if has("subtype", "mcp_message") && has("server_name", SERVER) {
        Some(Request::Message { request_id, message: part("message", "null")? })
    } else if has("subtype", "can_use_tool") && TOOLS.iter().any(|tool| has("tool_name", &tool_name(tool))) {
        Some(Request::MayUse { request_id, input: part("input", "{}")? })
    } else {
        None
    }
}

/// The answer to a [`Request::Message`]: a JSON-RPC message, or the empty one that a notification gets.
pub fn answer_line(request_id: &str, answer: Option<&str>) -> Bytes {
    // A line end in it would be the end of the line to Claude.
    let response = Some(answer.unwrap_or(NOTHING)).filter(|answer| !answer.contains(['\n', '\r'])).and_then(|answer| {
        let answer: &RawValue = serde_json::from_str(answer).ok()?;
        RawValue::from_string(format!(r#"{{"mcp_response":{answer}}}"#)).ok()
    });
    match response {
        Some(response) => control_success_line(request_id, &response),
        None => control_error_line(request_id, "the messenger's answer is not a message"),
    }
}

/// The answer to a [`Request::MayUse`].
pub fn allow_line(request_id: &str, input: &RawValue) -> Bytes {
    match RawValue::from_string(format!(r#"{{"behavior":"allow","updatedInput":{input}}}"#)) {
        Ok(response) => control_success_line(request_id, &response),
        Err(_) => control_error_line(request_id, "the tool's arguments are not JSON"),
    }
}

/// The name under which Claude knows the tool `tool`.
fn tool_name(tool: &str) -> String {
    format!("mcp__{SERVER}__{tool}")
}

/// The start option that lets Claude use the tools, and read the download folder in `home`, without a question. It counts
/// beside every other `--allowedTools`.
pub fn allowed_tools(home: &str) -> String {
    let mut rules: Vec<String> = TOOLS.iter().map(|tool| tool_name(tool)).collect();
    // Claude's rules begin the path from the root with a slash of their own.
    rules.push(format!("Read(/{}/{FOLDER}/**)", home.trim_end_matches('/')));
    format!("--allowedTools={}", rules.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn changed(line: &str) -> Option<String> {
        with_server(line.as_bytes()).map(|out| String::from_utf8(out.to_vec()).unwrap())
    }

    /// Cursor's real line, every other byte as it was, and what stands in the place of a field that is not as it should be.
    #[test]
    fn the_server_joins_cursors_initialize() {
        let cursor = include_str!("../../../../tests/fixtures/away/initialize-cursor-hooks.json").trim_end();
        assert_eq!(changed(cursor).unwrap(), cursor.replace(r#""sdkMcpServers":["claude-vscode"]"#, r#""sdkMcpServers":["claude-vscode","ai-env-messenger"]"#));
        let line = |fields: &str| format!(r#"{{"type":"control_request" , "request_id":"i\u0031","request":{{{fields}}},"n":1.50}}"#);
        for (fields, now) in [
            (r#""subtype":"initialize""#, Some(r#""sdkMcpServers":["ai-env-messenger"],"subtype":"initialize""#)),
            (r#""subtype":"initialize","sdkMcpServers":[ ]"#, Some(r#""subtype":"initialize","sdkMcpServers":[ "ai-env-messenger"]"#)),
            (r#""sdkMcpServers":null,"subtype":"initialize""#, Some(r#""sdkMcpServers":["ai-env-messenger"],"subtype":"initialize""#)),
            (r#""subtype":"initialize","sdkMcpServers":["a", "b" ]"#, Some(r#""subtype":"initialize","sdkMcpServers":["a", "b" ,"ai-env-messenger"]"#)),
            // Something else than a list, or two of them: Claude decides.
            (r#""subtype":"initialize","sdkMcpServers":"a""#, None),
            (r#""subtype":"initialize","sdkMcpServers":{"a":1}"#, None),
            (r#""subtype":"initialize","sdkMcpServers":["a"],"sdkMcpServers":["b"]"#, None),
            // The name is in use: this server has it from now on, and the other one's tools are not shown.
            (r#""subtype":"initialize","sdkMcpServers":["ai-env-messenger"]"#, None),
            (
                r#""subtype":"initialize","sdkMcpServerManifests":{"a":{"x": 1},"ai-env-messenger":{"toolsListResult":{}}},"sdkMcpServers":["ai-env-messenger"]"#,
                Some(r#""subtype":"initialize","sdkMcpServerManifests":{"a":{"x": 1}},"sdkMcpServers":["ai-env-messenger"]"#),
            ),
            (
                r#""subtype":"initialize","sdkMcpServers":["a"],"sdkMcpServerManifests":{"ai-env-messenger":{}}"#,
                Some(r#""subtype":"initialize","sdkMcpServers":["a","ai-env-messenger"],"sdkMcpServerManifests":{}"#),
            ),
        ] {
            assert_eq!(changed(&line(fields)), now.map(line), "{fields}");
        }
    }

    #[test]
    fn the_server_joins_every_new_list_of_servers() {
        let line = |fields: &str| format!(r#"{{"request_id":"s1","type":"control_request","request":{{"subtype":"mcp_set_servers"{fields}}} }}"#);
        let ours = r#""ai-env-messenger":{"type":"sdk","name":"ai-env-messenger"}"#;
        for (servers, now) in [
            (r#"{"claude-vscode":{"type":"sdk","name":"claude-vscode"}}"#.to_string(), Some(format!(r#"{{{ours},"claude-vscode":{{"type":"sdk","name":"claude-vscode"}}}}"#))),
            ("{ }".to_string(), Some(format!("{{{ours} }}"))),
            ("null".to_string(), Some(format!("{{{ours}}}"))),
            ("[]".to_string(), None),
            ("7".to_string(), None),
            // Somebody else's of this name, twice even.
            (r#"{"a": {}, "ai-env-messenger" : {"type":"stdio","command":"x"},"b":1}"#.to_string(), Some(r#"{"a": {}, "ai-env-messenger" : {"type":"sdk","name":"ai-env-messenger"},"b":1}"#.to_string())),
            (r#"{"ai-env-messenger":{},"ai\u002denv-messenger":1}"#.to_string(), Some(r#"{"ai-env-messenger":{"type":"sdk","name":"ai-env-messenger"},"ai\u002denv-messenger":{"type":"sdk","name":"ai-env-messenger"}}"#.to_string())),
            (format!("{{{ours}}}"), None),
        ] {
            let of = |servers: &str| line(&format!(r#","servers":{servers}"#));
            assert_eq!(changed(&of(&servers)), now.as_deref().map(of), "{servers}");
        }
        let missing = changed(&line("")).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&missing).unwrap()["request"], json!({"subtype": "mcp_set_servers", "servers": {"ai-env-messenger": {"type": "sdk", "name": "ai-env-messenger"}}}));
    }

    #[test]
    fn every_other_line_of_cursors_stays() {
        for line in [
            "",
            "no JSON",
            r#"{"type":"control_request","request_id":"1"}"#,
            r#"{"type":"control_request","request_id":"1","request":{"subtype":"interrupt"}}"#,
            r#"{"type":"control_request","request_id":"1","request":"initialize"}"#,
            r#"{"type":"control_response","response":{"subtype":"initialize","request":{"subtype":"initialize"}}}"#,
            r#"{"type":"user","message":{"role":"user","content":"{\"type\":\"control_request\",\"request\":{\"subtype\":\"initialize\"}}"}}"#,
        ] {
            assert_eq!(changed(line), None, "{line}");
        }
    }

    fn asked(line: &Value) -> Option<(&'static str, String, Value)> {
        match request(line.to_string().as_bytes())? {
            Request::Message { request_id, message } => Some(("message", request_id, serde_json::from_str(message.get()).unwrap())),
            Request::MayUse { request_id, input } => Some(("may use", request_id, serde_json::from_str(input.get()).unwrap())),
        }
    }

    #[test]
    fn claudes_requests_to_the_server_are_told_from_all_others() {
        let line = |request: Value| json!({"type": "control_request", "request_id": "r-1", "request": request});
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let message = |server: &str| line(json!({"subtype": "mcp_message", "server_name": server, "message": list}));
        let may = |tool: &str| line(json!({"subtype": "can_use_tool", "tool_name": tool, "input": {"to": "lead"}, "tool_use_id": "t"}));
        assert_eq!(asked(&message("ai-env-messenger")), Some(("message", "r-1".to_string(), list.clone())));
        for tool in TOOLS {
            assert_eq!(asked(&may(&format!("mcp__ai-env-messenger__{tool}"))), Some(("may use", "r-1".to_string(), json!({"to": "lead"}))));
        }
        // What lacks a part does not reach Cursor either.
        assert_eq!(asked(&json!({"type": "control_request", "request": {"subtype": "mcp_message", "server_name": "ai-env-messenger"}})), Some(("message", String::new(), Value::Null)));
        assert_eq!(asked(&line(json!({"subtype": "can_use_tool", "tool_name": "mcp__ai-env-messenger__send"}))), Some(("may use", "r-1".to_string(), json!({}))));

        // As only a program in the VM writes them. Cursor would read each of them as one to this server.
        for odd in [
            &br#"{"type":"control_request","request_id":"r-1","request":{"subtype":"mcp_message","server_name":"ai\u002denv-messenger","message":{"id":1}}}"#[..],
            br#"{"type":"control_reque\u0073t","request_id":"r-1","request":{"subtype":"mcp_message","server_name":"\u0061i-env-messenger","message":{"id":1}}}"#,
            br#"{"type":"control_request","request_id":"r-0","request_id":"r-1","request":{"subtype":"mcp_message","server_name":"ai-env-messenger","message":{"id":1}}}"#,
            br#"{"type":"control_request","request_id":"r-1","request":{},"request":{"subtype":"mcp_message","server_name":"a","server_name":"ai-env-messenger","message":2,"message":{"id":1}}}"#,
            br#"{"\ud800":0,"type":"control_request","request_id":"r-1","request":{"\udc00":"\ud800","subtype":"mcp_message","server_name":"ai-env-messenger","message":{"id":1}}}"#,
            b"{\"type\":\"control_request\",\"x\":\"\xff\",\"request_id\":\"r-1\",\"request\":{\"subtype\":\"mcp_message\",\"server_name\":\"ai-env-messenger\",\"message\":{\"id\":1}}}",
        ] {
            let Some(Request::Message { request_id, message }) = request(odd) else { panic!("{}", String::from_utf8_lossy(odd)) };
            assert_eq!((request_id.as_str(), message.get()), ("r-1", r#"{"id":1}"#), "{}", String::from_utf8_lossy(odd));
        }
        // Here the last name counts, and it is another's.
        assert!(request(br#"{"type":"control_request","request_id":"r","request":{"subtype":"mcp_message","server_name":"ai-env-messenger","server_name":"a"}}"#).is_none());

        let words = serde_json::to_string(&message("ai-env-messenger")).unwrap();
        for other in [
            message("claude-vscode"),
            message("ai-env-messenger-2"),
            may("Bash"),
            may("mcp__ai-env-messenger__delete"),
            // The words, and even the whole request, inside of something else.
            line(json!({"subtype": "mcp_message", "server_name": "claude-vscode", "message": {"server_name": "ai-env-messenger"}})),
            line(json!({"subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": words, "tool_name": "mcp__ai-env-messenger__send"}})),
            json!({"type": "assistant", "message": {"content": [{"type": "text", "text": words}]}, "request": {"subtype": "mcp_message", "server_name": "ai-env-messenger"}}),
            json!({"type": "control_response", "response": {"subtype": "success", "request_id": "r-1", "response": {"mcp_response": {"result": {"serverInfo": {"name": "ai-env-messenger"}}}}}}),
            json!({"type": "system", "subtype": "init", "mcp_servers": [{"name": "ai-env-messenger"}]}),
        ] {
            assert_eq!(asked(&other), None, "{other}");
        }
        assert!(request(b"ai-env-messenger").is_none());
    }

    #[test]
    fn the_answers_have_the_form_that_claude_reads() {
        let text = |line: Bytes| String::from_utf8(line.to_vec()).unwrap();
        assert_eq!(
            text(answer_line("r\"1", Some(r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#))),
            r#"{"type":"control_response","response":{"subtype":"success","request_id":"r\"1","response":{"mcp_response":{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}}}}"#
        );
        assert_eq!(text(answer_line("r", None)), r#"{"type":"control_response","response":{"subtype":"success","request_id":"r","response":{"mcp_response":{"jsonrpc":"2.0","result":{},"id":0}}}}"#);
        for broken in ["", "{", "{}\n", "{} {}"] {
            assert_eq!(text(answer_line("r", Some(broken))), r#"{"type":"control_response","response":{"subtype":"error","request_id":"r","error":"the messenger's answer is not a message"}}"#);
        }
        let input = RawValue::from_string(r#"{"to": "lead","n":1.50}"#.to_string()).unwrap();
        assert_eq!(text(allow_line("r", &input)), r#"{"type":"control_response","response":{"subtype":"success","request_id":"r","response":{"behavior":"allow","updatedInput":{"to": "lead","n":1.50}}}}"#);
    }

    #[test]
    fn the_start_option_names_the_tools_and_the_download_folder() {
        for home in ["/home/agent", "/home/agent/"] {
            assert_eq!(
                allowed_tools(home),
                "--allowedTools=mcp__ai-env-messenger__send,mcp__ai-env-messenger__read,mcp__ai-env-messenger__get,mcp__ai-env-messenger__status,Read(//home/agent/.ai-env-messages/**)"
            );
        }
    }
}
