//! The name of a chat: the owner writes `messenger: NAME` as the first line of a message. `messenger/chats/NAME.json` says
//! which chat has the name, by its access id.
use crate::bridge::messenger::paths::Folder;
use crate::bridge::registry::{ensure_private_dir, read_regular_file, remove_if_present};
use crate::bridge::vm::lock::{try_lock_exclusive, FlockGuard};
use crate::wire::time::{parse_rfc3339_utc, rfc3339_utc, unix_now};
use ai_env_messenger::names::valid_name;
use ai_env_worker::globs::valid_uuid;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::ops::Range;
use std::time::{Duration, Instant};

/// The word before the colon.
const WORD: &str = "messenger";

/// What the owner's line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// `messenger: NAME`, and with `move` also from the chat that has it now.
    Name { name: String, take_over: bool },
    /// `messenger: off`.
    Off,
    /// It begins so and is none of the forms.
    Unclear,
}

/// A line of Cursor's in which the owner speaks of the name.
#[derive(Debug, Clone)]
pub struct NameLine {
    pub asked: Asked,
    /// The message holds nothing else.
    pub alone: bool,
    line: Bytes,
    /// The first line of the owner's text in `line`, as JSON writes it.
    first: Range<usize>,
}

impl NameLine {
    /// `None` for every other line of Cursor's, the owner's messages without such a first line included.
    pub fn of(line: &Bytes) -> Option<NameLine> {
        let (text, only) = typed(line)?;
        // Without its quotes.
        let start = text.get().as_ptr() as usize - line.as_ptr() as usize + 1;
        let raw = text.get().get(1..text.get().len() - 1)?;
        let end = first_line(raw);
        let asked = asked(&serde_json::from_str::<Cow<'_, str>>(&format!("\"{}\"", &raw[..end])).ok()?)?;
        let nothing_else = serde_json::from_str::<Cow<'_, str>>(&format!("\"{}\"", &raw[end..])).is_ok_and(|rest| rest.trim().is_empty());
        Some(NameLine { asked, alone: only && nothing_else, line: line.clone(), first: start..start + end })
    }

    /// The same line with `text` in the place of the first line, every other byte as it was.
    pub fn with(&self, text: &str) -> Bytes {
        let text = serde_json::Value::from(text).to_string();
        Bytes::from([&self.line[..self.first.start], &text.as_bytes()[1..text.len() - 1], &self.line[self.first.end..]].concat())
    }
}

/// Whether the owner wrote `line` himself, be it a picture alone.
pub fn by_owner(line: &[u8]) -> bool {
    content(line).is_some()
}

/// The content of `line`, a message to Claude that the owner wrote.
fn content(line: &[u8]) -> Option<&RawValue> {
    #[derive(Deserialize)]
    struct Line<'a> {
        #[serde(rename = "type", borrow)]
        ty: Cow<'a, str>,
        #[serde(borrow)]
        message: Message<'a>,
        #[serde(borrow, default)]
        origin: Option<Origin<'a>>,
        #[serde(borrow, default)]
        parent_tool_use_id: Option<&'a RawValue>,
        /// Another agent's words, a text that Cursor composed, one that nobody typed.
        #[serde(rename = "isSynthetic", default)]
        synthetic: Option<bool>,
        #[serde(default)]
        client_composed: Option<bool>,
        #[serde(default)]
        text_not_typed: Option<bool>,
    }
    #[derive(Deserialize)]
    struct Message<'a> {
        #[serde(borrow)]
        content: &'a RawValue,
    }
    #[derive(Deserialize)]
    struct Origin<'a> {
        #[serde(borrow)]
        kind: Cow<'a, str>,
    }
    if line.first() != Some(&b'{') {
        return None;
    }
    let l: Line<'_> = serde_json::from_slice(line).ok()?;
    let others = [l.synthetic, l.client_composed, l.text_not_typed].contains(&Some(true)) || l.origin.is_some_and(|o| o.kind != "human") || l.parent_tool_use_id.is_some();
    (l.ty == "user" && !others).then_some(l.message.content)
}

/// What the owner typed in `line`, a message of his to Claude: the last text of its content, before which Cursor puts the
/// opened file and marked text. And whether he gave nothing beside it.
fn typed(line: &[u8]) -> Option<(&RawValue, bool)> {
    #[derive(Deserialize)]
    struct Block<'a> {
        #[serde(rename = "type", borrow)]
        ty: Cow<'a, str>,
        #[serde(borrow, default)]
        text: Option<&'a RawValue>,
    }
    let content = content(line)?;
    if content.get().starts_with('"') {
        return Some((content, true));
    }
    let blocks: Vec<Block<'_>> = serde_json::from_str(content.get()).ok()?;
    let last = blocks.iter().rposition(|b| b.ty == "text")?;
    let text = blocks[last].text.filter(|text| text.get().starts_with('"'))?;
    // What Cursor adds by itself: he may not even know of it.
    let added = |b: &Block<'_>| b.ty == "text" && b.text.is_some_and(|t| t.get().starts_with("\"<ide_"));
    Some((text, blocks.iter().enumerate().all(|(i, b)| i == last || added(b))))
}

/// Where the first line of `raw` ends, the inside of a JSON string.
fn first_line(raw: &str) -> usize {
    let mut at = 0;
    while let Some(next) = raw.get(at..).and_then(|rest| rest.find('\\')).map(|i| at + i) {
        let escape = &raw[next + 1..];
        if escape.starts_with(['n', 'r']) || escape.get(..5).is_some_and(|code| ["u000a", "u000d"].contains(&code.to_ascii_lowercase().as_str())) {
            return next;
        }
        at = next + 2;
    }
    raw.len()
}

/// What `line`, the first one of a message, asks for; `None` when it does not speak of the messenger.
fn asked(line: &str) -> Option<Asked> {
    let (word, rest) = line.split_once(':')?;
    if !word.trim().eq_ignore_ascii_case(WORD) {
        return None;
    }
    let words: Vec<&str> = rest.split_whitespace().collect();
    Some(match words[..] {
        ["off"] => Asked::Off,
        [name] => Asked::Name { name: name.to_string(), take_over: false },
        [name, "move"] => Asked::Name { name: name.to_string(), take_over: true },
        _ => Asked::Unclear,
    })
}

/// Why a chat does not get a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum No {
    /// It is not a name.
    Invalid,
    /// There is no token for it here.
    NoToken,
    /// Another chat has it, since then: a time, or words when its file does not say which chat has it.
    Another { since: String },
    /// The folder could not be read or written.
    Failed(String),
}

/// How long a wrapper waits for another one that gives or takes a name at this moment: that one needs a few milliseconds.
const LOCK_WAIT: Duration = Duration::from_millis(500);
/// How often it looks.
const LOCK_LOOK: Duration = Duration::from_millis(10);

/// `chats/NAME.json`.
#[derive(Serialize, Deserialize)]
struct Entry {
    v: u32,
    /// The chat's access id.
    chat: String,
    since: String,
}

impl Entry {
    /// Its time; the beginning of time for one that is no time, so that any other entry is newer.
    fn time(&self) -> u64 {
        parse_rfc3339_utc(&self.since).unwrap_or(0)
    }
}

/// Which chat has which name.
#[derive(Debug, Clone)]
pub struct Chats(Folder);

impl Chats {
    pub fn new(folder: Folder) -> Chats {
        Chats(folder)
    }

    /// The name of the chat `access`.
    pub fn name_of(&self, access: &str) -> Option<String> {
        let names = self.names_of(access);
        if names.len() < 2 {
            return names.into_iter().next();
        }
        // A wrapper ended between its two steps: the newer name counts, and the other one is free again.
        let Ok(_held) = self.hold() else { return names.into_iter().next() };
        let mut names = self.names_of(access).into_iter();
        let newest = names.next();
        let _ = self.free(names);
        newest
    }

    /// Gives `name` to the chat `access`, and what name it had before back. `Ok(true)`: another chat had it, so it starts anew.
    pub fn take(&self, name: &str, access: &str, take_over: bool) -> Result<bool, No> {
        if !valid_name(name) {
            return Err(No::Invalid);
        }
        if !valid_uuid(access) {
            return Err(No::Failed("this chat has no access id".to_string()));
        }
        if read_regular_file(&self.0.token(name)).map_err(|e| No::Failed(e.to_string()))?.is_none() {
            return Err(No::NoToken);
        }
        let _held = self.hold()?;
        let path = self.0.chat(name);
        let another = match read_regular_file(&path) {
            Ok(None) => None,
            Ok(Some(text)) => match entry(&text) {
                Some(entry) if entry.chat == access => return self.keep(name, access).map(|()| false),
                Some(entry) => Some(entry.since),
                None => Some(format!("an unknown time ({} cannot be read)", path.display())),
            },
            Err(e) => Some(format!("an unknown time ({e})")),
        };
        match another {
            Some(since) if !take_over => return Err(No::Another { since }),
            _ => {}
        }
        // Later than any name that this chat has, whatever the clock says: of two that a crash leaves, this one counts.
        let had = self.names_of(access).first().and_then(|had| self.entry(had)).map_or(0, |entry| entry.time());
        let entry = Entry { v: 1, chat: access.to_string(), since: rfc3339_utc(unix_now().max(had + 1)) };
        let text = serde_json::to_string(&entry).map_err(|e| No::Failed(e.to_string()))?;
        self.0.write(&path, &text).map_err(|e| No::Failed(e.to_string()))?;
        self.keep(name, access)?;
        Ok(another.is_some())
    }

    /// The chat `access` has no name any more. The one that it had.
    pub fn give_back(&self, access: &str) -> Result<Option<String>, No> {
        if self.names_of(access).is_empty() {
            return Ok(None);
        }
        let _held = self.hold()?;
        let names = self.names_of(access);
        self.free(names.iter().cloned())?;
        Ok(names.into_iter().next())
    }

    /// `name` is the one name of the chat `access` from now on.
    fn keep(&self, name: &str, access: &str) -> Result<(), No> {
        self.free(self.names_of(access).into_iter().filter(|other| other != name))
    }

    /// Nobody has these `names` any more.
    fn free(&self, names: impl Iterator<Item = String>) -> Result<(), No> {
        for name in names {
            remove_if_present(&self.0.chat(&name)).map_err(|e| No::Failed(e.to_string()))?;
        }
        Ok(())
    }

    /// The names whose files say `access`, the newest first.
    fn names_of(&self, access: &str) -> Vec<String> {
        // Without an id a chat has no name, whatever stands in a file.
        let files = if valid_uuid(access) { std::fs::read_dir(self.0.chats()).into_iter().flatten().flatten().collect() } else { Vec::new() };
        let names = files.iter().filter_map(|file| file.file_name().to_str()?.strip_suffix(".json").filter(|name| valid_name(name)).map(str::to_string));
        let mut found: Vec<(u64, String)> = names.filter_map(|name| self.entry(&name).filter(|entry| entry.chat == access).map(|entry| (entry.time(), name))).collect();
        found.sort_by(|a, b| b.cmp(a));
        found.into_iter().map(|(_, name)| name).collect()
    }

    fn entry(&self, name: &str) -> Option<Entry> {
        entry(&read_regular_file(&self.0.chat(name)).ok()??)
    }

    /// Held by one wrapper at a time while it changes a name.
    fn hold(&self) -> Result<FlockGuard, No> {
        let folder = self.0.chats();
        let start = Instant::now();
        loop {
            match ensure_private_dir(&folder).and_then(|()| try_lock_exclusive(&folder.join("lock"))) {
                Ok(Some(held)) => return Ok(held),
                Ok(None) if start.elapsed() < LOCK_WAIT => std::thread::sleep(LOCK_LOOK),
                Ok(None) => return Err(No::Failed("another chat takes a name at this moment: write the line again".to_string())),
                Err(e) => return Err(No::Failed(e.to_string())),
            }
        }
    }
}

/// `text` as a file of [`Chats`], when it is one of this version.
fn entry(text: &str) -> Option<Entry> {
    serde_json::from_str::<Entry>(text).ok().filter(|entry| entry.v == 1 && valid_uuid(&entry.chat))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::os::unix::fs::PermissionsExt as _;

    const A: &str = "0199a1b2-0000-7000-8000-00000000000a";
    const B: &str = "0199a1b2-0000-7000-8000-00000000000b";

    /// A message as Cursor writes it, its content `content`.
    fn message(content: Value) -> Value {
        json!({"type": "user", "uuid": "00000001-0000-4000-8000-000000000001", "session_id": "", "parent_tool_use_id": null, "origin": {"kind": "human"}, "message": {"role": "user", "content": content}})
    }

    fn typed(text: &str) -> Value {
        message(json!([{"type": "text", "text": text}]))
    }

    fn of(line: &Value) -> Option<NameLine> {
        NameLine::of(&Bytes::from(line.to_string()))
    }

    fn name(name: &str, take_over: bool) -> Option<Asked> {
        Some(Asked::Name { name: name.to_string(), take_over })
    }

    #[test]
    fn the_owners_first_line_names_the_chat() {
        for (text, asked, alone) in [
            ("messenger: vm-1", name("vm-1", false), true),
            ("  Messenger :  vm-1  \n\n ", name("vm-1", false), true),
            ("MESSENGER:vm-1\r\nStart with the tests.", name("vm-1", false), false),
            ("messenger: vm-1 move", name("vm-1", true), true),
            ("messenger: off", Some(Asked::Off), true),
            ("messenger: off\nand go on", Some(Asked::Off), false),
            ("messenger:", Some(Asked::Unclear), true),
            ("messenger: vm-1 and vm-2", Some(Asked::Unclear), true),
            ("messenger: vm-1 off now", Some(Asked::Unclear), true),
            // Not a name: `Chats::take` says so.
            ("messenger: Lead", name("Lead", false), true),
            ("the messenger: vm-1", None, false),
            ("messenger vm-1", None, false),
            ("Look at this:\nmessenger: vm-1", None, false),
            ("\nmessenger: vm-1", None, false),
            ("", None, false),
        ] {
            for line in [typed(text), message(json!(text))] {
                let got = of(&line);
                assert_eq!((got.as_ref().map(|l| l.asked.clone()), got.is_some_and(|l| l.alone)), (asked.clone(), alone), "{text:?}");
            }
        }
    }

    /// After Stop the messages wait until the owner has written: a picture alone is his word too, what Cursor or a task of
    /// Claude's says is not.
    #[test]
    fn only_the_owner_writes_the_owners_lines() {
        let with = |key: &str, value: Value| {
            let mut line = typed("go on");
            line[key] = value;
            line
        };
        let picture = message(json!([{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}]));
        for (line, his) in [
            (typed("go on"), true),
            (message(json!("go on")), true),
            (picture, true),
            (with("isSynthetic", json!(true)), false),
            (with("client_composed", json!(true)), false),
            (with("text_not_typed", json!(true)), false),
            (with("origin", json!({"kind": "task-notification"})), false),
            (with("parent_tool_use_id", json!("toolu_1")), false),
            (with("type", json!("control_request")), false),
        ] {
            assert_eq!(by_owner(line.to_string().as_bytes()), his, "{line}");
        }
    }

    /// What Cursor puts before the owner's words is not his, and what he attached himself is something else to do.
    #[test]
    fn only_the_last_text_is_the_owners() {
        let (opened, marked) = (json!({"type": "text", "text": "<ide_opened_file>The user opened the file /a.md in the IDE.</ide_opened_file>"}), json!({"type": "text", "text": "<ide_selection>The user selected the lines 1 to 2 from /a.md:\nmessenger: vm-9\n</ide_selection>"}));
        let (line, image) = (json!({"type": "text", "text": "messenger: vm-1"}), json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}));
        let other = json!({"type": "text", "text": "messenger: vm-9"});
        for (content, asked, alone) in [
            (json!([opened, marked, line]), name("vm-1", false), true),
            (json!([image, line]), name("vm-1", false), false),
            (json!([line, image]), name("vm-1", false), false),
            (json!([other, line]), name("vm-1", false), false),
            (json!([line, {"type": "text", "text": "Do it."}]), None, false),
            (json!([other, {"type": "text", "text": ""}]), None, false),
            (json!([image]), None, false),
            (json!([{"type": "text", "text": 7}]), None, false),
            (json!([]), None, false),
            (json!({"text": "messenger: vm-1"}), None, false),
        ] {
            let got = of(&message(content.clone()));
            assert_eq!((got.as_ref().map(|l| l.asked.clone()), got.is_some_and(|l| l.alone)), (asked, alone), "{content}");
        }
    }

    #[test]
    fn nobody_elses_line_names_the_chat() {
        assert!(of(&typed("messenger: vm-1")).is_some());
        for (field, value) in [
            ("isSynthetic", json!(true)),
            ("isSynthetic", json!("yes")),
            ("origin", json!({"kind": "peer"})),
            ("origin", json!({"kind": "task-notification"})),
            ("origin", json!("human")),
            ("client_composed", json!(true)),
            ("text_not_typed", json!(true)),
            ("parent_tool_use_id", json!("toolu_1")),
            ("type", json!("assistant")),
            ("message", json!("messenger: vm-1")),
        ] {
            let mut line = typed("messenger: vm-1");
            line[field] = value;
            assert!(of(&line).is_none(), "{line}");
        }
        let mut line = typed("messenger: vm-1");
        line.as_object_mut().unwrap().remove("origin");
        line["isSynthetic"] = json!(false);
        assert!(of(&line).is_some(), "an older Cursor names no origin");
        for line in ["", "messenger: vm-1", "{", r#"{"type":"control_request","request":{"subtype":"messenger: vm-1"}}"#] {
            assert!(NameLine::of(&Bytes::from(line)).is_none(), "{line}");
        }
    }

    /// The text takes the first line's place, whatever is in it, and every other byte stays: spaces, escapes, the order.
    #[test]
    fn a_text_takes_the_place_of_the_first_line_alone() {
        let line = |text: &str| format!(r#"{{ "type":"user","message":{{"role":"user", "content":[{{"type":"text","text":"<ide_opened_file>messenger: vm-1</ide_opened_file>"}},{{"text":"{text}","type":"text"}}]}},"uuid":"u\u0031","n":1.50}}"#);
        let said = "[This chat is \"vm-1\".\nLook \\ here.]";
        let as_json = r#"[This chat is \"vm-1\".\nLook \\ here.]"#;
        for (first, rest) in [("messenger: vm-1", ""), ("messenger: vm-1", r"\n\nGo on: \u00e4 \ud83d\nmessenger: vm-2"), (r"\u006dessenger:\tvm-1", r"\u000Aand \\n"), ("messenger: vm-1", r"\r\nx")] {
            let named = NameLine::of(&Bytes::from(line(&format!("{first}{rest}")))).expect("a name line");
            assert_eq!(named.asked, Asked::Name { name: "vm-1".to_string(), take_over: false });
            assert_eq!((named.with(said), named.alone), (Bytes::from(line(&format!("{as_json}{rest}"))), rest.is_empty()));
        }
        let plain = NameLine::of(&Bytes::from(message(json!("messenger: off\nAnd now?")).to_string())).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&plain.with(said)).unwrap(), message(json!(format!("{said}\nAnd now?"))));
    }

    /// The folder with a token for each of `names`.
    fn chats(names: &[&str]) -> (tempfile::TempDir, Chats) {
        let dir = tempfile::tempdir().unwrap();
        let folder = Folder::at(dir.path());
        std::fs::create_dir(dir.path().join("tokens")).unwrap();
        for name in names {
            std::fs::write(folder.token(name), "any").unwrap();
        }
        (dir, Chats::new(folder))
    }

    fn put(chats: &Chats, name: &str, access: &str, since: &str) {
        std::fs::create_dir_all(chats.0.chats()).unwrap();
        std::fs::write(chats.0.chat(name), json!({"v": 1, "chat": access, "since": since}).to_string()).unwrap();
    }

    fn there(chats: &Chats) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(chats.0.chats()).into_iter().flatten().map(|f| f.unwrap().file_name().into_string().unwrap()).filter(|n| n != "lock").collect();
        names.sort();
        names
    }

    #[test]
    fn a_name_has_one_chat_and_a_chat_one_name() {
        let (_dir, chats) = chats(&["lead", "vm-1", "vm-2"]);
        assert_eq!((chats.name_of(A), chats.give_back(A)), (None, Ok(None)));
        assert_eq!(chats.take("vm-1", A, false), Ok(false));
        let mode = |path: std::path::PathBuf| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(chats.0.chats()), mode(chats.0.chat("vm-1"))), (0o700, 0o600));
        let entry: Value = serde_json::from_str(&std::fs::read_to_string(chats.0.chat("vm-1")).unwrap()).unwrap();
        let since = entry["since"].as_str().unwrap().to_string();
        assert!(entry == json!({"v": 1, "chat": A, "since": since}) && parse_rfc3339_utc(&since).is_some(), "{entry}");

        assert_eq!(chats.take("vm-1", A, false), Ok(false), "its own already");
        assert_eq!(chats.take("vm-1", B, false), Err(No::Another { since }));
        assert_eq!((chats.name_of(A).as_deref(), chats.name_of(B)), (Some("vm-1"), None));

        // Another name: the first one is free again.
        assert_eq!(chats.take("vm-2", A, false), Ok(false));
        assert_eq!((there(&chats), chats.name_of(A).as_deref()), (vec!["vm-2.json".to_string()], Some("vm-2")));
        assert_eq!(chats.take("vm-1", B, false), Ok(false));

        // Taken over: it starts anew, and the chat that had it has none.
        assert_eq!(chats.take("vm-2", B, true), Ok(true));
        assert_eq!((there(&chats), chats.name_of(A), chats.name_of(B).as_deref()), (vec!["vm-2.json".to_string()], None, Some("vm-2")));
        assert_eq!((chats.give_back(A), chats.give_back(B), chats.name_of(B)), (Ok(None), Ok(Some("vm-2".to_string())), None));
        assert!(there(&chats).is_empty());
        assert_eq!(chats.take("vm-2", A, true), Ok(false), "nobody had it");
    }

    #[test]
    fn a_name_needs_its_grammar_a_token_and_a_chat() {
        let (_dir, chats) = chats(&["vm-1"]);
        for bad in ["Lead", "off", "../vm-1", "", "a b"] {
            assert_eq!(chats.take(bad, A, true), Err(No::Invalid), "{bad}");
        }
        assert_eq!(chats.take("vm-2", A, true), Err(No::NoToken));
        put(&chats, "vm-1", "", "2026-12-28T07:00:00Z");
        for nobody in ["", "x"] {
            assert!(matches!(chats.take("vm-1", nobody, true), Err(No::Failed(why)) if why == "this chat has no access id"));
            assert_eq!((chats.name_of(nobody), chats.give_back(nobody)), (None, Ok(None)));
        }
    }

    /// Nobody can say which chat has it: so another one has, and only a `move` takes it.
    #[test]
    fn a_file_that_cannot_be_read_is_another_chats() {
        let (_dir, chats) = chats(&["vm-1"]);
        std::fs::create_dir(chats.0.chats()).unwrap();
        let path = chats.0.chat("vm-1");
        for text in ["", "{", "[]", r#"{"v":1}"#, &json!({"v": 2, "chat": A, "since": "2026-12-28T07:00:00Z"}).to_string(), &json!({"v": 1, "chat": "x", "since": ""}).to_string()] {
            std::fs::write(&path, text).unwrap();
            let Err(No::Another { since }) = chats.take("vm-1", A, false) else { panic!("{text}: free") };
            assert_eq!(since, format!("an unknown time ({} cannot be read)", path.display()));
            assert_eq!((chats.name_of(A), std::fs::read_to_string(&path).unwrap().as_str()), (None, text), "untouched");
        }
        assert_eq!(chats.take("vm-1", A, true), Ok(true));
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/nonexistent", &path).unwrap();
        assert!(matches!(chats.take("vm-1", A, false), Err(No::Another { since }) if since.contains("is a symlink")));
        assert!(matches!(chats.take("vm-1", A, true), Err(No::Failed(_))), "nothing is written through a link");
    }

    /// A wrapper that ended between its two steps leaves two names for one chat: the newer one counts, the other is free.
    #[test]
    fn of_two_names_the_newer_one_counts() {
        let (_dir, chats) = chats(&["lead", "vm-1", "vm-2"]);
        put(&chats, "vm-1", A, "2026-12-28T07:00:00Z");
        put(&chats, "vm-2", A, "2026-12-28T07:00:01Z");
        put(&chats, "lead", B, "2026-12-28T07:00:09Z");
        assert_eq!((chats.name_of(A).as_deref(), there(&chats)), (Some("vm-2"), vec!["lead.json".to_string(), "vm-2.json".to_string()]));
        // The clock went back since: the name that is taken now is the newer one all the same.
        put(&chats, "vm-2", A, "2099-01-01T00:00:00Z");
        assert_eq!(chats.take("vm-1", A, false), Ok(false));
        let entry = chats.entry("vm-1").unwrap();
        assert_eq!((entry.since.as_str(), there(&chats)), ("2099-01-01T00:00:01Z", vec!["lead.json".to_string(), "vm-1.json".to_string()]));
        put(&chats, "vm-2", A, "2026-12-28T07:00:00Z");
        assert_eq!((chats.give_back(A), there(&chats)), (Ok(Some("vm-1".to_string())), vec!["lead.json".to_string()]));
    }

    /// While another wrapper changes a name, nothing is changed here, and nobody waits for long.
    #[test]
    fn one_wrapper_at_a_time_changes_names() {
        let (_dir, chats) = chats(&["vm-1", "vm-2"]);
        assert_eq!(chats.take("vm-1", A, false), Ok(false));
        put(&chats, "vm-2", A, "2026-01-01T00:00:00Z");
        let held = chats.hold().unwrap();
        let start = Instant::now();
        assert!(matches!(chats.take("vm-1", B, true), Err(No::Failed(why)) if why.contains("at this moment")));
        assert!(matches!(chats.give_back(A), Err(No::Failed(_))));
        assert_eq!(chats.name_of(A).as_deref(), Some("vm-1"));
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
        assert_eq!(there(&chats).len(), 2);
        drop(held);
        assert_eq!((chats.name_of(A).as_deref(), there(&chats).len()), (Some("vm-1"), 1));

        // Twelve chats want one name at once: one gets it.
        let ids: Vec<String> = (0..12).map(|i| format!("0199a1b2-0000-7000-8000-0000000001{i:02}")).collect();
        let won = std::thread::scope(|s| {
            let tries: Vec<_> = ids.iter().map(|id| s.spawn(|| chats.take("vm-2", id, false))).collect();
            tries.into_iter().map(|t| t.join().unwrap()).filter(|end| *end == Ok(false)).count()
        });
        assert_eq!(won, 1);
    }
}
