//! `ai-env messenger compare [--since 24h] [--files]`: the three copies of every message side by side. The record in the
//! bucket is the proof: only the relay writes there, and nothing is ever written twice. The table and the log are compared
//! with it, and every message that they know must be in it.
//!
//! Only ai-env-deployer may read all three: the bucket opens to nobody else, and it holds the policy of ai-env-ops too, which
//! opens the table and the log. So the command runs under `ai-env as deployer`, with that one key and no Touch ID.
//!
//! An index of the table's entries and of the log's lines is held, each text of the log as its hash, and then one message of
//! the record at a time, whose objects stand together in the bucket's list. At most 3 requests are made at once.
use super::aws::{n, s, Aws, Bucket, Event, Fault, Logs, Object, Table};
use super::log::{written, Seen, GROUP};
use super::{listed, stack};
use crate::bridge::identity::{declared, verified, Role};
use crate::bridge::relay::cli::{runtime, say};
use crate::bridge::title::inert;
use crate::errors::{CliError, Result};
use crate::wire::time::{rfc3339_utc, unix_now};
use ai_env_messenger::limits::KEEP_S;
use futures_util::StreamExt as _;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const WHAT: &str = "messenger compare";
/// The messenger's bucket is this and the account; `infra/policies.ts` has the same.
const BUCKET: &str = "ai-env-messenger-";
/// The record's folder.
const RECORD: &str = "record/";
/// What happened within this many seconds can still be on its way to one of the copies.
const FRESH_S: u64 = 120;
/// How much earlier the table and the log are read than the record: their times are of the relay's clock.
const MARGIN_S: u64 = 600;
/// So near to its end each copy goes at a time of its own.
const END_S: u64 = 3_600;
/// A line of the log can be written so much later than the time of what it tells.
const LINE_S: u64 = 60;
/// The newest lines of the log are in the memory of the server until they are sent, seconds later. When it ends they are lost,
/// and a new server's messenger starts some minutes after that: a line can be missing for what happened so long before a start.
const LOST_S: u64 = 900;
/// Requests at once.
const AT_ONCE: usize = 3;

type Outcome<T> = std::result::Result<T, Fault>;

/// `ai-env messenger compare`.
pub(super) fn cmd_compare(since: u64, files: bool) -> Result<()> {
    if since <= FRESH_S {
        return Err(CliError::Usage(format!("{WHAT}: the last {} minutes are not compared, since what happened in them can still be on its way: --since has to be longer", FRESH_S / 60)));
    }
    if !matches!(declared(), Some(Ok(op)) if op.role() == Some(Role::Deployer)) {
        let rest = if files { " --files" } else { "" };
        return Err(CliError::Policy(format!("{WHAT}: only ai-env-deployer may read the record in S3: run ai-env as deployer -- ai-env messenger compare --since {}m{rest} (with the deployer's key from Strongbox)", since / 60)));
    }
    let (ctx, table) = stack(WHAT)?;
    let deployer = ctx.operator(WHAT)?;
    let account = verified()?.account.clone();
    let now = unix_now();
    let work = Compare {
        table: Table { name: table, aws: Aws::of(WHAT, &deployer)? },
        logs: Logs { aws: Aws::of(WHAT, &deployer)? },
        bucket: Bucket { name: format!("{BUCKET}{account}"), account, aws: Aws::of(WHAT, &deployer)? },
        from: now - since.min(KEEP_S - END_S),
        to: now - FRESH_S,
        files,
        say: &say,
        known: HashMap::new(),
        gaps: Vec::new(),
        found: Found::default(),
    };
    runtime()?.block_on(work.run())
}

/// A message's id.
type Id = [u8; 32];

/// What the table and the log know of one message.
#[derive(Default)]
struct Known {
    /// The entries in the table: the sender's and each receiver's.
    entries: Vec<Entry>,
    /// The log's lines of the message itself, mostly one.
    lines: Vec<Line>,
    /// The steps of its receivers in the log, and the files they fetched.
    steps: BTreeSet<Step>,
}

/// An entry of `BOX#<name>`.
struct Entry {
    name: String,
    number: u64,
    /// `from`, `kind`, the text's size, the number of files: what each entry of a message has.
    says: (String, String, u64, u64),
    at: u64,
    side: Side,
}

enum Side {
    /// The sender's: each receiver and the number there.
    Out(BTreeSet<(String, u64)>),
    /// A receiver's: the sender's number, its state and since when.
    In { number: u64, state: String, since: u64 },
}

/// A line of the log that tells of a message.
struct Line {
    at: u64,
    fields: Value,
    text: (usize, Id),
    is_cut: bool,
}

/// A step: the name, its number, what happened, and since when.
type Step = (String, u64, String, u64);

/// A message as `message.json` has it.
#[derive(serde::Deserialize)]
struct Letter {
    id: String,
    from: String,
    to: Vec<String>,
    kind: String,
    text: String,
    files: Vec<File>,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct File {
    name: String,
    size: u64,
    sha256: String,
    key: String,
}

/// The sender's step: the numbers of a message.
#[derive(serde::Deserialize)]
struct Placed {
    id: String,
    name: String,
    number: u64,
    since: u64,
    to: Vec<Place>,
}

#[derive(serde::Deserialize)]
struct Place {
    name: String,
    number: u64,
}

/// What was compared and found.
#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
    messages: u64,
    steps: u64,
    files: u64,
    bytes: u64,
    /// Lines that the log lost around a start of the relay.
    lost: u64,
    /// Sends that ended before the table took them.
    unsent: u64,
    differences: u64,
}

struct Compare<'a> {
    table: Table,
    logs: Logs,
    bucket: Bucket,
    /// The time that is compared, unix seconds.
    from: u64,
    to: u64,
    /// Read every file.
    files: bool,
    say: &'a dyn Fn(&str),
    known: HashMap<Id, Known>,
    /// Each start of the relay's messenger, with the time of the log's last line before it.
    gaps: Vec<(u64, u64)>,
    found: Found,
}

fn id_of(text: &str) -> Option<Id> {
    hex::decode(text).ok()?.try_into().ok()
}

/// `name 5`, for a person.
fn at_number(name: &str, number: u64) -> String {
    format!("{} {number}", listed([inert(name)]))
}

impl Compare<'_> {
    async fn run(mut self) -> Result<()> {
        let span = format!("{} to {}", rfc3339_utc(self.from), rfc3339_utc(self.to));
        // The record last: what the two others know by then is in it.
        let work = async {
            self.read_table().await.map_err(|fault| ("the table", fault))?;
            self.read_log().await.map_err(|fault| ("the log", fault))?;
            self.read_record().await.map_err(|fault| ("S3 or the table", fault))
        };
        if let Err((what, fault)) = work.await {
            return Err(CliError::Aws(format!("{WHAT}: ended before its end, so nothing is proven: {what} could not be read: {}", fault.text)));
        }
        let Found { messages, steps, files, bytes, lost, unsent, differences } = self.found;
        if lost > 0 {
            (self.say)(&format!("[warn] the log lacks {lost} line(s) of the last {} minutes before a start of the relay, whose newest lines go with its memory", LOST_S / 60));
        }
        if unsent > 0 {
            (self.say)(&format!("[-  ] {unsent} send(s) ended before the table took the message: their sender was never told that it is stored"));
        }
        let how = if self.files { "every file was read" } else { "files by their size and S3's SHA-256; --files reads them" };
        let mark = match (differences, messages) {
            (0, 0) => "[-  ]",
            (0, _) => "[ok ]",
            _ => "[NO ]",
        };
        (self.say)(&format!("{mark} {span}: {messages} message(s), {steps} step(s), {files} file(s), {bytes} bytes in the record; {how}"));
        if differences > 0 {
            return Err(CliError::Msg(format!("{WHAT}: {differences} difference(s): see the [NO ] lines")));
        }
        (self.say)(match (messages, lost) {
            (0, _) => "[-  ] nothing to compare in this time",
            (_, 0) => "[ok ] the table and the log agree with the record",
            _ => "[ok ] the table agrees with the record, and so does what the log has",
        });
        Ok(())
    }

    /// A difference of the message `id`.
    fn differs(&mut self, id: &str, text: &str) {
        self.found.differences += 1;
        (self.say)(&format!("[NO ] {}: {text}", inert(id)));
    }

    /// The log lacks what happened at `at`: no fault shortly before a start of the relay, if no later line came until then.
    fn lacks(&mut self, id: &str, at: u64, what: &str) {
        if self.gaps.iter().any(|(last, start)| (last.saturating_sub(LINE_S).max(start.saturating_sub(LOST_S))..=*start).contains(&at)) {
            self.found.lost += 1;
        } else {
            self.differs(id, &format!("the log lacks {what}"));
        }
    }

    /// The entries of every name, from a little before the time on.
    async fn read_table(&mut self) -> Outcome<()> {
        let (from, mut names) = (self.from.saturating_sub(MARGIN_S), Vec::new());
        self.table
            .each("NAMES", None, false, |item| {
                names.push(s(item, "sk").unwrap_or_default().to_string());
                true
            })
            .await?;
        for name in names {
            let (known, mut unread) = (&mut self.known, 0);
            // The numbers of a name grow with the time.
            let entry = |item: &Value| {
                let at = n(item, "at");
                if at.is_some_and(|at| at < from) {
                    return false;
                }
                match entry_of(&name, item) {
                    Some((id, entry)) => known.entry(id).or_default().entries.push(entry),
                    None => unread += 1,
                }
                true
            };
            self.table.each(&format!("BOX#{name}"), None, true, entry).await?;
            if unread > 0 {
                self.differs(&name, &format!("{unread} of the entries of this name in the table cannot be read"));
            }
        }
        Ok(())
    }

    /// The lines of the log, from a little before the time on.
    async fn read_log(&mut self) -> Outcome<()> {
        let from = self.from.saturating_sub(MARGIN_S);
        let (known, gaps) = (&mut self.known, &mut self.gaps);
        let (mut seen, mut last, mut unread) = (Seen::default(), from, 0);
        let lines = |events: Vec<Event>| {
            for event in events {
                if !seen.is_new(&event) {
                    continue;
                }
                let Ok(mut line) = serde_json::from_str::<Value>(&event.line) else {
                    unread += 1;
                    continue;
                };
                let at = written(&event, &line) / 1_000;
                let text = |line: &Value, field: &str| line[field].as_str().unwrap_or_default().to_string();
                let number = |line: &Value, field: &str| line[field].as_u64().unwrap_or(0);
                if let Some(id) = line["id"].as_str().and_then(id_of) {
                    let known = known.entry(id).or_default();
                    let name = (text(&line, "name"), number(&line, "number"));
                    match line["ev"].as_str() {
                        Some("message") => {
                            let words = line["text"].take();
                            let words = words.as_str().unwrap_or_default();
                            known.lines.push(Line { at, text: (words.len(), Sha256::digest(words).into()), is_cut: line["cut"] == true, fields: line });
                        }
                        Some("step") => drop(known.steps.insert((name.0, name.1, text(&line, "state"), number(&line, "since")))),
                        // Its line has no time but its own.
                        Some("fetched") => drop(known.steps.insert((name.0, name.1, format!("fetched-{}", number(&line, "file")), at))),
                        // How a file's bytes went is in the log alone.
                        Some("transfer") => {}
                        _ => unread += 1,
                    }
                } else if line["ev"] == "started" {
                    gaps.push((last, at));
                }
                last = last.max(at);
            }
            true
        };
        self.logs.each(json!({"logGroupName": GROUP, "startTime": from * 1_000}), lines).await?;
        if unread > 0 {
            self.differs("the log", &format!("{unread} of its lines cannot be read"));
        }
        Ok(())
    }

    /// Every message of the record, then what the two others know and it does not.
    async fn read_record(&mut self) -> Outcome<()> {
        let (mut at_work, mut parts) = (String::new(), Vec::new());
        let mut after: Option<String> = None;
        'pages: loop {
            let (objects, more) = self.bucket.page(RECORD, after.as_deref()).await?;
            after = objects.last().map(|o| o.key.clone()).or(after);
            for object in objects {
                let (id, _) = object.key.strip_prefix(RECORD).and_then(|rest| rest.split_once('/')).unwrap_or_default();
                // What belongs to no message comes behind every id.
                if id == "other" {
                    break 'pages;
                }
                if id != at_work {
                    let id = id.to_string();
                    self.message(&std::mem::replace(&mut at_work, id), std::mem::take(&mut parts)).await?;
                }
                parts.push(object);
            }
            if !more {
                break;
            }
        }
        self.message(&at_work, parts).await?;
        let time = self.from..=self.to;
        let mut unknown: Vec<(String, &str)> = Vec::new();
        for (id, known) in &self.known {
            if known.entries.iter().any(|e| time.contains(&e.at)) {
                unknown.push((hex::encode(id), "the table has this message, the record does not"));
            } else if known.lines.iter().any(|l| time.contains(&l.at)) {
                unknown.push((hex::encode(id), "the log has this message, the record does not"));
            } else if known.steps.iter().any(|(.., since)| time.contains(since)) {
                unknown.push((hex::encode(id), "the log has steps of this message, the record does not"));
            }
        }
        unknown.sort();
        unknown.iter().for_each(|(id, text)| self.differs(id, text));
        Ok(())
    }

    /// The message `id`, whose objects are `parts`. Afterwards the index has no message any more that the record has.
    async fn message(&mut self, id: &str, parts: Vec<Object>) -> Outcome<()> {
        if parts.is_empty() {
            return Ok(());
        }
        let rest = |o: &Object| o.key[RECORD.len() + id.len()..].trim_start_matches('/').to_string();
        let letter = parts.iter().find(|o| rest(o) == "message.json");
        let Some(hash) = id_of(id) else {
            self.differs(id, "the record has a folder that is no message's");
            return Ok(());
        };
        let known = self.known.remove(&hash).unwrap_or_default();
        let time = self.from..=self.to;
        let Some(letter) = letter else {
            // S3 ends each object 30 days after it came, so an older message loses its message.json before its later steps. One
            // that was stored within the time has lost nothing yet.
            let is_stored = |o: &Object| rest(o).strip_prefix("step-").and_then(step_of).is_some_and(|(.., what, since)| what == "stored" && time.contains(&since));
            if parts.iter().any(is_stored) || known.entries.iter().any(|e| time.contains(&e.at)) || known.lines.iter().any(|l| time.contains(&l.at)) {
                self.differs(id, "the record has other parts of this message, but not its message.json");
            }
            return Ok(());
        };
        if !time.contains(&letter.modified) {
            return Ok(());
        }
        let mut steps = BTreeSet::new();
        for part in &parts {
            let name = rest(part);
            if let Some(step) = name.strip_prefix("step-") {
                match step_of(step) {
                    Some(step) => drop(steps.insert(step)),
                    None => self.differs(id, &format!("the record has a step of an unknown form: {}", inert(&name))),
                }
            }
        }
        // A send that was cut or refused after its message.json: neither copy took it, and nobody was told that it is stored.
        if steps.is_empty() && known.entries.is_empty() && known.lines.is_empty() && known.steps.is_empty() {
            self.found.unsent += 1;
            return Ok(());
        }
        let placed_key = parts.iter().find(|o| rest(o).ends_with("-stored.json")).map(|o| o.key.as_str());
        let placed = async {
            match placed_key {
                Some(key) => self.bucket.read(key).await,
                None => Ok(None),
            }
        };
        let body_key = format!("MSG#{id}");
        let (written, body, placed) = tokio::try_join!(self.bucket.read(&letter.key), self.table.get(&body_key, "BODY"), placed)?;
        let placed = placed.and_then(|bytes| serde_json::from_slice::<Placed>(&bytes).ok());
        // Stored only now, by a try that came long after the first one: not yet in every copy.
        if placed.as_ref().map(|p| p.since).or(known.entries.first().map(|e| e.at)).is_some_and(|at| at > self.to) {
            return Ok(());
        }
        self.found.messages += 1;
        self.found.steps += steps.len() as u64;
        self.found.bytes += parts.iter().map(|o| o.size).sum::<u64>();
        let Some(letter) = written.and_then(|bytes| serde_json::from_slice::<Letter>(&bytes).ok()).filter(|letter| letter.id == id) else {
            self.differs(id, "its message.json cannot be read, or is of another message");
            return Ok(());
        };
        self.body(id, &letter, body.as_ref());
        let placed = placed.filter(|p| p.id == id && p.name == letter.from && steps.contains(&(p.name.clone(), p.number, "stored".to_string(), p.since)));
        match &placed {
            Some(placed) => self.numbers(id, &letter, placed, &known, &steps),
            None => self.differs(id, "the record has no step that says it was stored, or one that cannot be read"),
        }
        self.states(id, placed.as_ref(), &known, &steps);
        self.steps(id, &known, &steps);
        self.stored_files(id, &letter, &parts).await
    }

    /// The text in the table.
    fn body(&mut self, id: &str, letter: &Letter, body: Option<&Value>) {
        let Some(body) = body else { return self.differs(id, "the table has no text of it") };
        let to: Option<Vec<&str>> = body["to"]["L"].as_array().and_then(|all| all.iter().map(|to| to["S"].as_str()).collect());
        let file = |f: &Value| Some(File { name: s(&f["M"], "name")?.into(), size: n(&f["M"], "size")?, sha256: s(&f["M"], "sha256")?.into(), key: s(&f["M"], "key")?.into() });
        let files: Option<Vec<File>> = body["files"]["L"].as_array().and_then(|all| all.iter().map(file).collect());
        let same = [
            ("sender", s(body, "from") == Some(letter.from.as_str())),
            ("receivers", to.is_some_and(|to| to == letter.to)),
            ("kind", s(body, "kind") == Some(letter.kind.as_str())),
            ("text", s(body, "text") == Some(letter.text.as_str())),
            ("files", files.is_some_and(|files| files == letter.files)),
        ];
        for (what, _) in same.iter().filter(|(_, same)| !same) {
            self.differs(id, &format!("the table has other {what} than the record"));
        }
    }

    /// The numbers of the message: in the entries of the table and in the log's line.
    fn numbers(&mut self, id: &str, letter: &Letter, placed: &Placed, known: &Known, steps: &BTreeSet<Step>) {
        let to: BTreeSet<(String, u64)> = placed.to.iter().map(|to| (to.name.clone(), to.number)).collect();
        if to.iter().map(|(name, _)| name).collect::<BTreeSet<_>>() != letter.to.iter().collect() {
            self.differs(id, "the record's step has other receivers than its message.json");
        }
        let strange: BTreeSet<(String, u64)> = steps.iter().filter(|step| step.2 != "stored").map(|step| (step.0.clone(), step.1)).filter(|who| !to.contains(who)).collect();
        for (name, number) in strange {
            self.differs(id, &format!("the record has steps of {}, which is no receiver of it", at_number(&name, number)));
        }
        let says = (letter.from.clone(), letter.kind.clone(), letter.text.len() as u64, letter.files.len() as u64);
        let mut wanted: BTreeSet<(String, u64)> = to.clone();
        wanted.insert((placed.name.clone(), placed.number));
        for entry in &known.entries {
            let who = at_number(&entry.name, entry.number);
            if !wanted.remove(&(entry.name.clone(), entry.number)) {
                self.differs(id, &format!("the table has the entry {who}, of which the record says nothing"));
                continue;
            }
            let is_same = entry.says == says
                && entry.at == placed.since
                && match &entry.side {
                    Side::Out(theirs) => entry.name == placed.name && *theirs == to,
                    Side::In { number, .. } => to.contains(&(entry.name.clone(), entry.number)) && *number == placed.number,
                };
            if !is_same {
                self.differs(id, &format!("the table's entry {who} says something else than the record"));
            }
        }
        for (name, number) in wanted {
            self.differs(id, &format!("the table has no entry {}", at_number(&name, number)));
        }

        if known.lines.is_empty() {
            self.lacks(id, placed.since, "the message");
        }
        let to: Vec<Value> = placed.to.iter().map(|to| json!({"name": to.name, "number": to.number})).collect();
        let should = json!({"from": letter.from, "number": placed.number, "to": to, "kind": letter.kind, "size": letter.text.len(), "files": letter.files});
        for line in &known.lines {
            for (field, value) in should.as_object().into_iter().flatten() {
                if line.fields[field] != *value {
                    self.differs(id, &format!("the log's line has another `{field}` than the record"));
                }
            }
            let (length, hash) = line.text;
            let same = letter.text.as_bytes().get(..length).is_some_and(|text| <Id>::from(Sha256::digest(text)) == hash);
            if !same || (length < letter.text.len() && !line.is_cut) {
                self.differs(id, "the log's line has another text than the record");
            }
        }
    }

    /// The state of each receiver in the table is the last step of the record.
    fn states(&mut self, id: &str, placed: Option<&Placed>, known: &Known, steps: &BTreeSet<Step>) {
        let mut last: BTreeMap<(&str, u64), Vec<(&str, u64)>> = BTreeMap::new();
        for (name, number, what, since) in steps.iter().filter(|(.., what, since)| what != "stored" && !what.starts_with("fetched-") && *since <= self.to) {
            last.entry((name, *number)).or_default().push((what, *since));
        }
        for entry in &known.entries {
            let Side::In { state, since, .. } = &entry.side else { continue };
            // An entry that the record does not know at all is told already.
            if placed.is_some_and(|p| !p.to.iter().any(|to| to.name == entry.name && to.number == entry.number)) {
                continue;
            }
            let steps = last.get(&(entry.name.as_str(), entry.number)).map(Vec::as_slice).unwrap_or_default();
            if *since > self.to || stands(steps, state, *since, entry.at) {
                continue;
            }
            let theirs = steps.iter().max_by_key(|(what, since)| (*since, is_final(what))).map_or("stored", |(what, _)| what);
            self.differs(id, &format!("the table says that {} is `{}`, the last step of the record is `{}`, or of another time", at_number(&entry.name, entry.number), inert(state), inert(theirs)));
        }
    }

    /// The steps of the record and those of the log, both ways.
    fn steps(&mut self, id: &str, known: &Known, steps: &BTreeSet<Step>) {
        // A fetched file has a time of its own in each of the two.
        let is_fetched = |what: &str| what.starts_with("fetched-");
        let same = |a: &Step, b: &Step| (&a.0, a.1, &a.2) == (&b.0, b.1, &b.2) && (a.3 == b.3 || is_fetched(&a.2));
        let to = self.to;
        for step in steps.iter().filter(|step| step.2 != "stored" && step.3 <= to) {
            if !known.steps.iter().any(|theirs| same(theirs, step)) {
                self.lacks(id, step.3, &format!("the step `{}` of {}", inert(&step.2), at_number(&step.0, step.1)));
            }
        }
        for step in known.steps.iter().filter(|step| step.3 <= to) {
            if !steps.iter().any(|ours| same(ours, step)) {
                self.differs(id, &format!("the log has the step `{}` of {}, the record does not", inert(&step.2), at_number(&step.0, step.1)));
            }
        }
    }

    /// The files of the message: there, with the size and the SHA-256 that it names, and no others.
    async fn stored_files(&mut self, id: &str, letter: &Letter, parts: &[Object]) -> Outcome<()> {
        let key = |k: usize| format!("{RECORD}{id}/file-{k}");
        let wanted: BTreeSet<String> = (1..=letter.files.len()).map(key).collect();
        for part in parts.iter().filter(|o| o.key.contains("/file-") && !wanted.contains(&o.key)) {
            let name = part.key.rsplit('/').next().unwrap_or_default();
            self.differs(id, &format!("the record has {}, which its message.json does not name", inert(name)));
        }
        self.found.files += letter.files.len() as u64;
        let (bucket, read) = (&self.bucket, self.files);
        let looks = letter.files.iter().zip(1..).map(|(file, k)| async move {
            let key = key(k);
            let there = if read { bucket.hash(&key).await? } else { bucket.head(&key).await? };
            let what = match there {
                None => Some("is not in the record"),
                Some(_) if file.key != key => Some("has another key in message.json"),
                Some((size, _)) if size != file.size => Some("has another size than message.json says"),
                Some((_, hash)) if hash.as_ref() != Some(&file.sha256) => Some("has another SHA-256 than message.json says, or S3 names none"),
                Some(_) => None,
            };
            Ok(what.map(|what| (k, what)))
        });
        let looked: Vec<Outcome<Option<(usize, &str)>>> = futures_util::stream::iter(looks).buffered(AT_ONCE).collect().await;
        for found in looked {
            if let Some((k, what)) = found? {
                self.differs(id, &format!("its file {k} {what}"));
            }
        }
        Ok(())
    }
}

/// An entry of the table with the id of its message.
fn entry_of(name: &str, item: &Value) -> Option<(Id, Entry)> {
    let place = |to: &Value| Some((s(&to["M"], "name")?.to_string(), n(&to["M"], "n")?));
    let side = match s(item, "dir")? {
        "out" => Side::Out(item["to"]["L"].as_array()?.iter().map(place).collect::<Option<_>>()?),
        "in" => Side::In { number: n(item, "n")?, state: s(item, "state")?.to_string(), since: n(item, "since")? },
        _ => return None,
    };
    let number = s(item, "sk")?.strip_prefix("N#")?.parse().ok()?;
    let says = (s(item, "from")?.to_string(), s(item, "kind")?.to_string(), n(item, "size")?, n(item, "files")?);
    Some((id_of(s(item, "id")?)?, Entry { name: name.to_string(), number, says, at: n(item, "at")?, side }))
}

/// `<name>-<number>-<since>-<word>.json`, the end of a step's key. A name can have a `-` too, and so has `fetched-<k>`.
fn step_of(key: &str) -> Option<Step> {
    let (mut rest, word) = key.strip_suffix(".json")?.rsplit_once('-')?;
    let mut what = word.to_string();
    if let Some((before, "fetched")) = rest.rsplit_once('-') {
        (rest, what) = (before, format!("fetched-{word}"));
    }
    let (rest, since) = rest.rsplit_once('-')?;
    let (name, number) = rest.rsplit_once('-')?;
    Some((name.to_string(), number.parse().ok()?, what, since.parse().ok()?))
}

fn is_final(state: &str) -> bool {
    matches!(state, "confirmed" | "failed" | "expired")
}

/// Whether `state` since `since` is what `steps` lead to: without any it is `stored`, as at the beginning; else it is one of
/// them, none is later, and none of the same second is an end that it is not.
fn stands(steps: &[(&str, u64)], state: &str, since: u64, stored: u64) -> bool {
    if steps.is_empty() {
        return state == "stored" && since == stored;
    }
    steps.contains(&(state, since)) && steps.iter().all(|(other, at)| *at < since || (*at == since && (*other == state || !is_final(other))))
}

#[cfg(test)]
mod tests {
    use super::super::stand_in_aws::{head_of, item, number, text, Cloud, Copies};
    use super::super::stand_in::server::{assert_signed, Answer, Asked};
    use super::*;
    use ai_env_messenger::wire::State;
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const HOUR: u64 = 3_600;
    /// The words of the messages, which no line may show.
    const WORDS: &str = "the plan of the day, \u{202e}in \"full\"\n";

    struct Ran {
        ended: Result<()>,
        said: String,
    }

    impl Ran {
        fn differences(&self) -> Vec<&str> {
            self.said.lines().filter(|line| line.starts_with("[NO ] ") && !line.contains(" message(s), ")).map(|line| &line["[NO ] ".len()..]).collect()
        }
    }

    /// The command itself, but for its key, over the last day.
    async fn compared(cloud: &Cloud, files: bool) -> Ran {
        compared_since(cloud, files, 24 * HOUR).await
    }

    async fn compared_since(cloud: &Cloud, files: bool, since: u64) -> Ran {
        let (now, said) = (unix_now(), RefCell::new(String::new()));
        let say = |line: &str| *said.borrow_mut() += &format!("{line}\n");
        let work = Compare { table: cloud.table(), logs: cloud.logs(), bucket: cloud.bucket(), from: now - since, to: now - FRESH_S, files, say: &say, known: HashMap::new(), gaps: Vec::new(), found: Found::default() };
        let ended = work.run().await;
        let said = said.into_inner();
        assert!(!said.contains("the plan") && !said.contains("notes"), "no text of a message and no file's name: {said}");
        Ran { ended, said }
    }

    /// Two messages that everybody agrees on: the first to two names with two files, taken and answered; the second still waits.
    fn good() -> (Copies, [String; 2]) {
        let (mut copies, at) = (Copies::default(), unix_now() - 2 * HOUR);
        for (name, low) in [("lead", 3), ("vm-1", 8), ("vm-2", 4)] {
            copies.name(name, low);
        }
        let first = copies.message(at, ("lead", 1), &[("vm-1", 7), ("vm-2", 4)], WORDS, &[b"one", b"two!"]);
        copies.step(&first, "vm-1", 7, State::Handed, at + 5);
        copies.fetched(&first, "vm-1", 7, 2, at + 6);
        copies.line(at + 8, "transfer", json!({"way": "out", "id": first, "name": "vm-1", "number": 7, "file": 2, "bytes": 3, "ms": 20, "end": "done"}));
        copies.step(&first, "vm-1", 7, State::WaitingOwner, at + 7);
        copies.step(&first, "vm-1", 7, State::Confirmed, at + 9);
        copies.step(&first, "vm-2", 4, State::Handed, at + 9);
        let second = copies.message(at + 60, ("vm-1", 8), &[("lead", 2)], WORDS, &[]);
        (copies, [first, second])
    }

    #[tokio::test]
    async fn three_copies_that_agree_are_told_with_their_numbers() {
        let (mut copies, [first, second]) = good();
        // A line that had no room for the whole text.
        relog(&mut copies, "message", |line| (line["text"], line["cut"]) = ("the plan of the day, ".into(), true.into()));
        // An entry that CloudWatch holds twice, and what belongs to no message.
        let twice = copies.log[1].clone();
        copies.log.push(twice);
        copies.line(unix_now() - HOUR, "refused", json!({"name": "vm-1", "code": "paused", "count": 3}));
        copies.line(unix_now() - HOUR, "blocked", json!({"name": "vm-2", "at": 5}));
        // Older than the time that is compared, and so new that it can still be on its way: whatever is missing there.
        let old = copies.message(unix_now() - 30 * HOUR, ("lead", 90), &[("vm-1", 90)], "old", &[]);
        copies.table.retain(|_, item| item["id"]["S"] != old.as_str());
        let new = copies.message(unix_now() - 20, ("lead", 91), &[("vm-1", 91)], "new", &[]);
        copies.log.retain(|(_, line)| !line.contains(&new));
        // Tried first an hour ago, and stored only now.
        let retried = copies.message(unix_now() - 10, ("lead", 92), &[("vm-1", 92)], "again", &[]);
        copies.bucket.get_mut(&format!("record/{retried}/message.json")).unwrap().modified = unix_now() - HOUR;
        copies.log.retain(|(_, line)| !line.contains(&retried));
        copies.step(&first, "vm-2", 4, State::Confirmed, unix_now() - 10);
        let late = Copies::step_key(&first, "vm-2", 4, State::Confirmed, unix_now() - 10);
        copies.bucket.retain(|key, _| *key != late);
        let before = copies.clone();
        copies.step(&second, "lead", 2, State::Handed, unix_now() - 10);
        (copies.table, copies.log) = (before.table, before.log);
        let other = copies.bucket.values().next().unwrap().clone();
        copies.bucket.insert("record/other/0199a1b2-0000-7000-8000-000000000001.json".to_string(), other);

        let cloud = Cloud::with(copies).await;
        for files in [false, true] {
            let ran = compared(&cloud, files).await;
            assert!(ran.ended.is_ok() && ran.differences().is_empty(), "{:?}\n{}", ran.ended, ran.said);
            assert!(ran.said.contains(": 2 message(s), 8 step(s), 2 file(s), ") && ran.said.ends_with("[ok ] the table and the log agree with the record\n"), "{}", ran.said);
            assert_eq!(ran.said.contains("every file was read"), files);
        }
        // Each key signs for its own service, and nothing but reads was asked.
        cloud.dynamo.asked().iter().for_each(|a| assert_signed(a, "dynamodb", "dynamodb.eu-central-1.amazonaws.com", &cloud.id, &cloud.secret));
        cloud.logs.asked().iter().for_each(|a| assert_signed(a, "logs", "logs.eu-central-1.amazonaws.com", &cloud.id, &cloud.secret));
        cloud.s3.asked().iter().for_each(|a| assert_signed(a, "s3", "ai-env-messenger-123456789012.s3.eu-central-1.amazonaws.com", &cloud.id, &cloud.secret));
        assert!(cloud.s3.lines().iter().any(|line| line.contains("&start-after=record%2F")), "more than one page");
    }

    type Change = fn(&mut Copies, &str, u64);

    fn relog(copies: &mut Copies, ev: &str, change: impl Fn(&mut Value)) {
        let of = format!("\"ev\":\"{ev}\"");
        let (_, line) = copies.log.iter_mut().find(|(_, line)| line.contains(&of)).unwrap();
        let mut entry: Value = serde_json::from_str(line).unwrap();
        change(&mut entry);
        *line = entry.to_string();
    }

    fn rewrite(copies: &mut Copies, key: &str, change: impl Fn(&mut Value)) {
        let object = copies.bucket.get_mut(key).unwrap();
        let mut entry: Value = serde_json::from_slice(&object.bytes).unwrap();
        change(&mut entry);
        object.bytes = entry.to_string().into_bytes();
    }

    /// Each copy changed in one place: that one difference is told, and the exit is 1.
    #[tokio::test]
    async fn each_difference_is_told_once() {
        let cases: Vec<(Change, &str)> = vec![
            // The text in the table.
            (|c, id, _| c.table.retain(|(pk, _), _| *pk != format!("MSG#{id}")), "the table has no text of it"),
            (|c, id, _| item(c, &format!("MSG#{id}"), "BODY")["text"] = text("the plan of the day"), "the table has other text than the record"),
            (|c, id, _| item(c, &format!("MSG#{id}"), "BODY")["from"] = text("vm-2"), "the table has other sender than the record"),
            (|c, id, _| item(c, &format!("MSG#{id}"), "BODY")["to"]["L"] = json!([{"S": "vm-1"}]), "the table has other receivers than the record"),
            (|c, id, _| item(c, &format!("MSG#{id}"), "BODY")["kind"] = text("json"), "the table has other kind than the record"),
            (|c, id, _| item(c, &format!("MSG#{id}"), "BODY")["files"]["L"][1]["M"]["size"] = number(5), "the table has other files than the record"),
            // Its entries.
            (|c, _, _| drop(c.table.remove(&("BOX#vm-2".to_string(), "N#000000000004".to_string()))), "the table has no entry `vm-2` 4"),
            (|c, _, _| item(c, "BOX#vm-1", "N#000000000007")["size"] = number(1), "the table's entry `vm-1` 7 says something else than the record"),
            (|c, _, _| item(c, "BOX#vm-1", "N#000000000007")["n"] = number(2), "the table's entry `vm-1` 7 says something else than the record"),
            (|c, _, _| item(c, "BOX#lead", "N#000000000001")["to"]["L"][0]["M"]["n"] = number(6), "the table's entry `lead` 1 says something else than the record"),
            (|c, _, _| item(c, "BOX#vm-1", "N#000000000007")["state"] = text("handed"), "the table says that `vm-1` 7 is `handed`, the last step of the record is `confirmed`, or of another time"),
            (|c, _, at| item(c, "BOX#vm-1", "N#000000000007")["since"] = number(at + 8), "the table says that `vm-1` 7 is `confirmed`, the last step of the record is `confirmed`, or of another time"),
            (|c, _, _| { let copy = item(c, "BOX#vm-1", "N#000000000007").clone(); c.put("BOX#vm-1", "N#000000000099", copy); }, "the table has the entry `vm-1` 99, of which the record says nothing"),
            // The log.
            (|c, _, _| relog(c, "message", |line| line["text"] = "the plan".into()), "the log's line has another text than the record"),
            (|c, _, _| relog(c, "message", |line| (line["text"], line["cut"]) = ("the plan of the night".into(), true.into())), "the log's line has another text than the record"),
            (|c, _, _| relog(c, "message", |line| line["number"] = 5.into()), "the log's line has another `number` than the record"),
            (|c, _, _| relog(c, "message", |line| line["files"][0]["sha256"] = "x".into()), "the log's line has another `files` than the record"),
            (|c, _, _| relog(c, "message", |line| line["to"][0]["name"] = "vm-3".into()), "the log's line has another `to` than the record"),
            (|c, id, _| c.log.retain(|(_, line)| !(line.contains(id) && line.contains("\"message\""))), "the log lacks the message"),
            (|c, id, _| c.log.retain(|(_, line)| !(line.contains(id) && line.contains("waiting_owner"))), "the log lacks the step `waiting_owner` of `vm-1` 7"),
            (|c, id, _| c.log.retain(|(_, line)| !(line.contains(id) && line.contains("\"fetched\""))), "the log lacks the step `fetched-2` of `vm-1` 7"),
            // The record.
            (|c, id, at| drop(c.bucket.remove(&Copies::step_key(id, "vm-1", 7, State::WaitingOwner, at + 7))), "the log has the step `waiting_owner` of `vm-1` 7, the record does not"),
            (|c, id, at| drop(c.bucket.remove(&Copies::step_key(id, "lead", 1, State::Stored, at))), "the record has no step that says it was stored, or one that cannot be read"),
            (|c, id, _| rewrite(c, &format!("record/{id}/message.json"), |letter| letter["id"] = "x".into()), "its message.json cannot be read, or is of another message"),
            (|c, id, _| c.bucket.get_mut(&format!("record/{id}/message.json")).unwrap().bytes.truncate(40), "its message.json cannot be read, or is of another message"),
            (|c, id, _| drop(c.bucket.remove(&format!("record/{id}/file-2"))), "its file 2 is not in the record"),
            (|c, id, _| c.bucket.get_mut(&format!("record/{id}/file-2")).unwrap().bytes.push(b'x'), "its file 2 has another size than message.json says"),
            (|c, id, _| c.bucket.get_mut(&format!("record/{id}/file-2")).unwrap().bytes = b"TWO!".to_vec(), "its file 2 has another SHA-256 than message.json says, or S3 names none"),
            (|c, id, _| c.bucket.get_mut(&format!("record/{id}/file-2")).unwrap().says = Some("none".to_string()), "its file 2 has another SHA-256 than message.json says, or S3 names none"),
            (|c, id, _| { let file = c.bucket[&format!("record/{id}/file-2")].clone(); c.bucket.insert(format!("record/{id}/file-3"), file); }, "the record has file-3, which its message.json does not name"),
            // Another key for its second file, in all three copies.
            (|c, id, _| {
                rewrite(c, &format!("record/{id}/message.json"), |letter| letter["files"][1]["key"] = "record/x/file-2".into());
                item(c, &format!("MSG#{id}"), "BODY")["files"]["L"][1]["M"]["key"] = text("record/x/file-2");
                relog(c, "message", |line| line["files"][1]["key"] = "record/x/file-2".into());
            }, "its file 2 has another key in message.json"),
            // A step of a stranger, which the log has too.
            (|c, id, at| {
                let step = c.bucket[&Copies::step_key(id, "vm-2", 4, State::Handed, at + 9)].clone();
                c.bucket.insert(Copies::step_key(id, "vm-3", 5, State::Handed, at + 9), step);
                c.line(at + 9, "step", json!({"id": id, "name": "vm-3", "number": 5, "state": "handed", "since": at + 9}));
            }, "the record has steps of `vm-3` 5, which is no receiver of it"),
            // With its first step, the table or the log alone to say of when it is.
            (|c, id, _| {
                c.bucket.remove(&format!("record/{id}/message.json"));
                c.table.retain(|_, item| item["id"]["S"] != id);
                c.log.retain(|(_, line)| !line.contains(id));
            }, "the record has other parts of this message, but not its message.json"),
            (|c, id, at| {
                c.bucket.remove(&format!("record/{id}/message.json"));
                c.bucket.remove(&Copies::step_key(id, "lead", 1, State::Stored, at));
                c.log.retain(|(_, line)| !line.contains(id));
            }, "the record has other parts of this message, but not its message.json"),
            (|c, id, at| {
                c.bucket.remove(&format!("record/{id}/message.json"));
                c.bucket.remove(&Copies::step_key(id, "lead", 1, State::Stored, at));
                c.table.retain(|_, item| item["id"]["S"] != id);
            }, "the record has other parts of this message, but not its message.json"),
        ];
        for (change, wanted) in cases {
            let (mut copies, [first, _]) = good();
            change(&mut copies, &first, unix_now() - 2 * HOUR);
            let cloud = Cloud::with(copies).await;
            let ran = compared(&cloud, false).await;
            assert_eq!(ran.differences(), [format!("{first}: {wanted}")], "{}", ran.said);
            assert_eq!(ran.ended.unwrap_err().to_string(), "messenger compare: 1 difference(s): see the [NO ] lines");
            assert!(!ran.said.contains("[ok ]"), "{}", ran.said);
        }
    }

    /// What cannot be read agrees with nothing.
    #[tokio::test]
    async fn entries_and_lines_that_cannot_be_read_are_differences() {
        let (mut copies, _) = good();
        copies.put("BOX#vm-1", "N#000000000050", json!({"odd": text("x")}));
        copies.log.push(((unix_now() - HOUR) * 1_000, "{\"ev\": \"step\", \"id\"".to_string()));
        let ran = compared(&Cloud::with(copies).await, false).await;
        assert_eq!(ran.differences(), ["vm-1: 1 of the entries of this name in the table cannot be read", "the log: 1 of its lines cannot be read"]);
        assert_eq!(ran.ended.unwrap_err().exit_code(), 1);
    }

    /// S3 ends each object 30 days after it came, the table and the log each entry after its own: of a message of 32 days ago
    /// that was taken 3 days later, and of one whose file was fetched on its last day, only the later steps are left.
    #[tokio::test]
    async fn a_message_that_reached_its_30_days_is_no_fault() {
        const DAY: u64 = 24 * HOUR;
        let now = unix_now();
        let (mut copies, _) = good();
        let taken = copies.message(now - 32 * DAY, ("lead", 90), &[("vm-1", 90)], WORDS, &[]);
        copies.step(&taken, "vm-1", 90, State::Handed, now - 29 * DAY);
        copies.step(&taken, "vm-1", 90, State::Confirmed, now - 29 * DAY + 5);
        let fetched = copies.message(now - 30 * DAY - 10 * HOUR, ("lead", 91), &[("vm-1", 91)], WORDS, &[b"one"]);
        copies.step(&fetched, "vm-1", 91, State::Confirmed, now - 30 * DAY - 9 * HOUR);
        copies.fetched(&fetched, "vm-1", 91, 1, now - 11 * HOUR);
        let end = now - 30 * DAY;
        copies.bucket.retain(|_, object| object.modified > end);
        copies.log.retain(|(at, _)| *at > end * 1_000);
        copies.table.retain(|(pk, _), item| pk == "NAMES" || n(item, "at").is_some_and(|at| at > end));
        assert!([&taken, &fetched].iter().all(|id| copies.bucket.keys().any(|key| key.contains(*id)) && !copies.bucket.contains_key(&format!("record/{id}/message.json"))));
        let cloud = Cloud::with(copies).await;
        for since in [24 * HOUR, 30 * DAY - END_S] {
            let ran = compared_since(&cloud, false, since).await;
            assert!(ran.ended.is_ok() && ran.said.contains(": 2 message(s), ") && ran.said.ends_with("[ok ] the table and the log agree with the record\n"), "{since}: {:?}\n{}", ran.ended, ran.said);
        }
    }

    /// With the newest 2 minutes left out there can be nothing, and then nothing agrees either.
    #[tokio::test]
    async fn a_time_without_a_message_does_not_agree() {
        let (mut copies, _) = good();
        let id = copies.message(unix_now() - 60, ("lead", 70), &[("vm-1", 70)], WORDS, &[]);
        copies.table.retain(|_, item| item["id"]["S"] != id.as_str());
        let ran = compared_since(&Cloud::with(copies).await, false, HOUR).await;
        assert!(ran.ended.is_ok() && ran.said.starts_with("[-  ] ") && ran.said.contains(": 0 message(s), ") && ran.said.ends_with("\n[-  ] nothing to compare in this time\n"), "{:?}\n{}", ran.ended, ran.said);
        // Without a message, but not without a difference.
        let (mut copies, [first, second]) = good();
        copies.bucket.clear();
        let ran = compared(&Cloud::with(std::mem::take(&mut copies)).await, false).await;
        assert!(ran.ended.is_err() && ran.differences().len() == 2 && [first, second].iter().all(|id| ran.said.contains(id)) && !ran.said.contains("nothing to compare"), "{}", ran.said);
    }

    #[test]
    fn a_time_that_is_all_too_new_is_refused() {
        for since in [60, FRESH_S] {
            let refusal = cmd_compare(since, false).unwrap_err();
            assert_eq!((refusal.exit_code(), refusal.to_string().as_str()), (2, "messenger compare: the last 2 minutes are not compared, since what happened in them can still be on its way: --since has to be longer"));
        }
    }

    /// The other direction, and a last step that only the table has.
    #[tokio::test]
    async fn what_the_record_does_not_know_is_a_difference() {
        let (mut copies, [first, second]) = good();
        let at = unix_now() - 2 * HOUR;
        copies.bucket.retain(|key, _| !key.contains(&second));
        copies.bucket.remove(&Copies::step_key(&first, "vm-1", 7, State::Confirmed, at + 9));
        let logged = copies.message(at, ("lead", 40), &[("vm-1", 40)], WORDS, &[]);
        copies.bucket.retain(|key, _| !key.contains(&logged));
        copies.table.retain(|_, item| item["id"]["S"] != logged.as_str());
        let stepped = copies.message(at, ("lead", 41), &[("vm-1", 41)], WORDS, &[]);
        copies.step(&stepped, "vm-1", 41, State::Confirmed, at + 5);
        copies.bucket.retain(|key, _| !key.contains(&stepped));
        copies.table.retain(|_, item| item["id"]["S"] != stepped.as_str());
        copies.log.retain(|(_, line)| !(line.contains(&stepped) && line.contains("\"message\"")));
        let ran = compared(&Cloud::with(copies).await, false).await;
        let mut wanted = vec![
            format!("{second}: the table has this message, the record does not"),
            format!("{logged}: the log has this message, the record does not"),
            format!("{stepped}: the log has steps of this message, the record does not"),
        ];
        wanted.sort();
        wanted.insert(0, format!("{first}: the table says that `vm-1` 7 is `confirmed`, the last step of the record is `waiting_owner`, or of another time"));
        wanted.insert(1, format!("{first}: the log has the step `confirmed` of `vm-1` 7, the record does not"));
        assert_eq!(ran.differences(), wanted);
        assert_eq!(ran.ended.unwrap_err().exit_code(), 1);
    }

    /// The newest lines of the log lie in the memory of a server that ends. Without a start behind them their loss is a fault.
    #[tokio::test]
    async fn lines_lost_around_a_start_are_a_number_and_no_fault() {
        for (is_started, lost) in [(true, 3), (false, 0)] {
            let (mut copies, [first, second]) = good();
            let at = unix_now() - 2 * HOUR;
            // The first message's line and its first steps came through; all later ones are lost.
            copies.log.retain(|(ms, _)| *ms <= (at + 7) * 1_000);
            if is_started {
                copies.line(at + 900, "started", json!({"at": at + 900}));
            }
            let ran = compared(&Cloud::with(copies).await, false).await;
            assert_eq!(ran.said.contains(&format!("[warn] the log lacks {lost} line(s) of the last 15 minutes before a start of the relay")), is_started, "{}", ran.said);
            assert_eq!(ran.ended.is_ok(), is_started);
            assert!(!ran.said.contains("the log agree") && ran.said.contains("[ok ] the table agrees with the record, and so does what the log has") == is_started, "{}", ran.said);
            let missing = [format!("{first}: the log lacks the step `confirmed` of `vm-1` 7"), format!("{first}: the log lacks the step `handed` of `vm-2` 4"), format!("{second}: the log lacks the message")];
            let mut told = ran.differences();
            told.sort_unstable();
            let mut wanted = if is_started { Vec::new() } else { missing.to_vec() };
            wanted.sort();
            assert_eq!(told, wanted);
        }
        // Long before the last line that came, a loss is no start's.
        let (mut copies, [first, _]) = good();
        copies.log.remove(0);
        copies.line(unix_now() - HOUR - 300, "refused", json!({"name": "vm-1", "code": "paused", "count": 3}));
        copies.line(unix_now() - HOUR, "started", json!({"at": 1}));
        assert_eq!(compared(&Cloud::with(copies).await, false).await.differences(), [format!("{first}: the log lacks the message")]);
    }

    /// The server's log program was gone for 10 hours, in which 40 messages went. Then the relay started: what had been written
    /// long before that was in nobody's memory any more.
    #[tokio::test]
    async fn a_start_excuses_the_last_minutes_before_it_and_no_more() {
        let (mut copies, at) = (Copies::default(), unix_now() - 20 * HOUR);
        copies.name("lead", 1);
        copies.name("vm-1", 1);
        copies.line(at - 60, "started", json!({"at": at - 60}));
        let sent: Vec<String> = (0..40).map(|k| copies.message(at + k * 900, ("lead", k + 1), &[("vm-1", k + 1)], WORDS, &[])).collect();
        copies.log.truncate(1);
        copies.line(at + 40 * 900, "started", json!({"at": at + 40 * 900}));
        let ran = compared(&Cloud::with(copies).await, false).await;
        assert!(ran.said.contains("[warn] the log lacks 1 line(s) of the last 15 minutes before a start"), "{}", ran.said);
        let (mut told, mut wanted) = (ran.differences(), sent[..39].iter().map(|id| format!("{id}: the log lacks the message")).collect::<Vec<_>>());
        told.sort_unstable();
        wanted.sort();
        assert_eq!(told, wanted);
        assert_eq!(ran.ended.unwrap_err().exit_code(), 1);
    }

    /// The log program read the lines of the last hour only after the start, with one time for all: each line's own time counts.
    #[tokio::test]
    async fn a_line_that_was_read_late_has_its_own_time() {
        let (mut copies, [_, second]) = good();
        let at = unix_now() - 2 * HOUR;
        copies.line(at + 900, "started", json!({"at": at + 900}));
        copies.log.iter_mut().for_each(|(ms, _)| *ms = (at + 1_000) * 1_000);
        copies.log.retain(|(_, line)| !line.contains(&second));
        let ran = compared(&Cloud::with(copies).await, false).await;
        assert!(ran.ended.is_ok() && ran.said.contains("[warn] the log lacks 1 line(s) "), "{:?}\n{}", ran.ended, ran.said);
    }

    #[tokio::test]
    async fn a_send_that_ended_before_the_table_took_it_is_counted_and_no_fault() {
        let (mut copies, _) = good();
        let id = copies.message(unix_now() - HOUR, ("lead", 50), &[("vm-1", 50)], WORDS, &[b"x"]);
        copies.table.retain(|(pk, _), item| pk.starts_with("MSG#") || item["id"]["S"] != id.as_str());
        copies.log.retain(|(_, line)| !line.contains(&id));
        copies.bucket.retain(|key, _| !(key.contains(&id) && key.contains("step-")));
        let ran = compared(&Cloud::with(copies).await, false).await;
        assert!(ran.ended.is_ok() && ran.said.contains("[-  ] 1 send(s) ended before the table took the message"), "{}", ran.said);
        assert!(ran.said.contains(": 2 message(s), "), "{}", ran.said);
    }

    /// S3's own checksum is what it computed when the file came; only the bytes themselves tell of a later harm.
    #[tokio::test]
    async fn with_files_the_bytes_are_read() {
        use base64::Engine as _;
        let (mut copies, [first, _]) = good();
        let file = copies.bucket.get_mut(&format!("record/{first}/file-1")).unwrap();
        file.says = Some(base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b"one")));
        file.bytes = b"0ne".to_vec();
        let cloud = Cloud::with(copies).await;
        assert!(compared(&cloud, false).await.ended.is_ok());
        assert_eq!(compared(&cloud, true).await.differences(), [format!("{first}: its file 1 has another SHA-256 than message.json says, or S3 names none")]);
    }

    #[tokio::test]
    async fn no_more_than_three_requests_are_made_at_once() {
        let (mut copies, _) = good();
        copies.message(unix_now() - HOUR, ("lead", 3), &[("vm-1", 9)], WORDS, &[b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8"]);
        let cloud = Cloud::with(copies.clone()).await;
        let begun = Arc::new(Mutex::new(Vec::new()));
        cloud.odd({
            let begun = begun.clone();
            move |_, asked| {
                let object = &copies.bucket[asked.line.strip_prefix("HEAD /")?];
                begun.lock().unwrap().push(Instant::now());
                Some(Answer::Late(Duration::from_millis(150), Box::new(head_of(object))))
            }
        });
        assert!(compared(&cloud, false).await.ended.is_ok());
        // Whoever begins as the fourth has waited for one of the three before it, whose answers take 150 ms at least.
        let begun = begun.lock().unwrap();
        assert!(begun.len() == 10 && begun.windows(4).all(|w| w[3] - w[0] > Duration::from_millis(140)), "{begun:?}");
        assert!(begun.windows(3).any(|w| w[2] - w[0] < Duration::from_millis(140)), "and three do go at once: {begun:?}");
    }

    /// Whatever AWS answers in the place of any one request: never "agrees", never a panic.
    #[tokio::test]
    async fn an_answer_that_is_cut_huge_or_of_another_form_never_agrees() {
        type Which = fn(&'static str, &Asked) -> bool;
        let kinds: [(&str, Which); 8] = [
            ("names", |s, a| s == "table" && a.json()["ExpressionAttributeValues"][":pk"]["S"] == "NAMES"),
            ("box", |s, a| s == "table" && a.json()["ExpressionAttributeValues"][":pk"]["S"].as_str().is_some_and(|pk| pk.starts_with("BOX#"))),
            ("body", |s, a| s == "table" && a.json()["Key"]["sk"]["S"] == "BODY"),
            ("log", |s, _| s == "logs"),
            ("list", |s, a| s == "s3" && a.line.contains("list-type")),
            ("message", |s, a| s == "s3" && a.line.ends_with("/message.json")),
            ("step", |s, a| s == "s3" && a.line.ends_with("-stored.json")),
            ("file", |s, a| s == "s3" && a.line.starts_with("HEAD")),
        ];
        type Say = fn(&Asked) -> Answer;
        let answers: [(&str, Say); 9] = [
            ("lost", |_| Answer::Raw(Vec::new())),
            ("cut", |_| Answer::Raw(b"HTTP/1.1 200 X\r\ncontent-length: 500\r\n\r\n{\"Items\": [".to_vec())),
            ("cut without a length", |_| Answer::Raw(b"HTTP/1.1 200 X\r\nconnection: close\r\n\r\n{\"Items\": [{\"sk\"".to_vec())),
            ("a fault of AWS", |_| Answer::Whole(500, Vec::new(), b"<Error><Code>InternalError</Code></Error>".to_vec())),
            ("a refusal", |_| Answer::Whole(403, Vec::new(), b"{\"__type\": \"AccessDeniedException\"}".to_vec())),
            ("a page of a proxy", |_| Answer::Whole(200, Vec::new(), b"<html><body>Sign in</body></html>".to_vec())),
            ("another form", |_| Answer::Whole(200, Vec::new(), b"{\"Items\": [7, {\"sk\": 5}], \"events\": [{\"timestamp\": \"x\"}], \"Item\": []}".to_vec())),
            ("nothing", |_| Answer::Whole(200, Vec::new(), Vec::new())),
            ("huge", |_| Answer::Whole(200, Vec::new(), vec![b' '; super::super::aws::LARGE + 1])),
        ];
        let runs = kinds.iter().flat_map(|kind| answers.iter().map(move |answer| (kind, answer))).map(|((kind, which), (name, say))| async move {
            let (copies, _) = good();
            let cloud = Cloud::with(copies).await;
            let (which, say) = (*which, *say);
            cloud.odd(move |service, asked| which(service, asked).then(|| say(asked)));
            let ran = compared(&cloud, false).await;
            let code = ran.ended.as_ref().err().map(CliError::exit_code);
            assert!(matches!(code, Some(1 | 7)), "{kind}, {name}: {:?}\n{}", ran.ended, ran.said);
            // Whatever AWS did not answer says nothing of the copies.
            let is_none = ["lost", "a fault of AWS", "a refusal"].contains(name);
            assert!(!is_none || (code == Some(7) && ran.differences().is_empty()), "{kind}, {name}: {:?}\n{}", ran.ended, ran.said);
            assert!(!ran.said.contains("[ok ]"), "{kind}, {name}: {}", ran.said);
        });
        futures_util::stream::iter(runs).buffer_unordered(12).collect::<Vec<()>>().await;
    }

    #[test]
    fn a_steps_key_is_read_from_its_end() {
        let step = |name: &str, number, what: &str, since| Some((name.to_string(), number, what.to_string(), since));
        assert_eq!(step_of("vm-1-5-1766900000-waiting_owner.json"), step("vm-1", 5, "waiting_owner", 1_766_900_000));
        assert_eq!(step_of("a-7-8-5-1766900000-fetched-12.json"), step("a-7-8", 5, "fetched-12", 1_766_900_000));
        for bad in ["", ".json", "x.json", "5-6-stored.json", "vm-x-6-stored.json", "vm-5-x-stored.json", "vm-5-6-stored", "fetched-1.json", "5-fetched-1.json", "-fetched-é.json"] {
            assert_eq!(step_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_state_stands_only_as_the_last_step() {
        assert!(stands(&[], "stored", 5, 5) && !stands(&[], "handed", 5, 5) && !stands(&[], "stored", 6, 5));
        let steps = [("handed", 5), ("confirmed", 5)];
        assert!(stands(&steps, "confirmed", 5, 1) && !stands(&steps, "handed", 5, 1), "of one second the end is the last");
        assert!(stands(&[("waiting_owner", 5), ("handed", 5)], "handed", 5, 1));
        assert!(!stands(&[("handed", 5), ("failed", 6)], "handed", 5, 1) && !stands(&steps, "stored", 1, 1));
    }
}
