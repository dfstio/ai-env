//! The record in the bucket (`contract.md`, section 5): its keys, its entries, and the small queue for those that nobody
//! waits for.
//!
//! The same step gives the same key and the same bytes, so whoever is in doubt writes it again. Nothing here holds a
//! token, a link or a refused text.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ai_env_messenger::wire::{Code, Kind, NewMessage, State};
use bytes::Bytes;
use serde::Serialize;
use serde_json::{json, Map, Value};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

use super::aws::s3::{Bucket, Put};
use super::aws::Fault;
use super::face::House;
use super::store::{Body, Entry, Kept, Placed};

/// Entries that wait for the bucket at the same time.
pub const QUEUE_MAX: usize = 128;
/// Those of them at most that waited for a place: a long sweep leaves the others to entries that cannot wait.
const PATIENT_MAX: usize = QUEUE_MAX / 2;
/// Names that refusals are counted under; those of more are counted under [`NOBODY`].
pub const REFUSED_NAMES_MAX: usize = 64;
/// The bytes of a full queue: a step with 20 receivers has less than 2 KiB, and the hour's refusals less than 64.
pub const QUEUE_BYTES: usize = QUEUE_MAX * 2_048 + 65_536;
/// Where refusals are counted that no good signature gave a name.
pub const NOBODY: &str = "-";
/// An entry that the bucket refuses this often is given up. One that it does not answer for is not.
const TRIES: u32 = 8;
/// The longest pause between two tries.
const PAUSE_MAX: Duration = Duration::from_secs(60);

/// Unix seconds of `t`.
pub fn unix(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    parts.iter().for_each(|part| hash.update(part));
    let mut out = [0; 32];
    out.copy_from_slice(hash.finish().as_ref());
    out
}

/// A message's id, which no agent sees: made of its sender and the id that the sender's program chose, so a retry finds what
/// the first try left.
pub fn message_id(from: &str, client_id: &str) -> String {
    hex::encode(sha256(&[from.as_bytes(), &[0], client_id.as_bytes()]))
}

/// What tells the same request from another one with the same id.
pub fn request_hash(new: &NewMessage) -> Option<String> {
    serde_json::to_vec(new).ok().map(|bytes| hex::encode(sha256(&[&bytes])))
}

/// Where an upload lies until its message comes.
pub fn upload_key(name: &str, upload: &str) -> String {
    format!("upload/{name}/{upload}")
}

/// Where a message's file `k`, from 1, lies.
pub fn file_key(id: &str, k: usize) -> String {
    format!("record/{id}/file-{k}")
}

/// One entry of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entered {
    /// Its key.
    pub key: String,
    /// Its bytes.
    pub bytes: Bytes,
}

fn entered(key: String, what: &Value) -> Entered {
    Entered { key, bytes: what.to_string().into() }
}

/// The message itself. It has no number, no time and no version, because a retry must give the same bytes; what it answers is
/// a number too, and stands in the table alone.
pub fn message(id: &str, from: &str, new: &NewMessage, files: &[Kept]) -> Option<Entered> {
    #[derive(Serialize)]
    struct File<'a> {
        name: &'a str,
        size: u64,
        sha256: &'a str,
        key: &'a str,
    }
    #[derive(Serialize)]
    struct Message<'a> {
        id: &'a str,
        from: &'a str,
        to: &'a [String],
        kind: Kind,
        text: &'a str,
        files: Vec<File<'a>>,
    }
    let files = files.iter().map(|f| File { name: &f.name, size: f.size, sha256: &f.sha256, key: &f.key }).collect();
    let bytes = serde_json::to_vec(&Message { id, from, to: &new.to, kind: new.kind, text: &new.text, files }).ok()?;
    Some(Entered { key: format!("record/{id}/message.json"), bytes: bytes.into() })
}

/// A state's word, as on the wire.
pub fn state_word(state: State) -> &'static str {
    match state {
        State::Stored => "stored",
        State::Handed => "handed",
        State::WaitingOwner => "waiting_owner",
        State::Confirmed => "confirmed",
        State::Failed => "failed",
        State::Expired => "expired",
        State::Unknown => "unknown",
    }
}

/// A code's word, as on the wire.
pub fn code_word(code: Code) -> &'static str {
    match code {
        Code::TokenRefused => "token_refused",
        Code::TokenEnded => "token_ended",
        Code::TokenReplaced => "token_replaced",
        Code::TokenRevoked => "token_revoked",
        Code::NotAllowed => "not_allowed",
        Code::NoSuchMessage => "no_such_message",
        Code::BadRequest => "bad_request",
        Code::TooLarge => "too_large",
        Code::BadJson => "bad_json",
        Code::SecretFound => "secret_found",
        Code::IdReused => "id_reused",
        Code::FileMissing => "file_missing",
        Code::FileUnchecked => "file_unchecked",
        Code::BadState => "bad_state",
        Code::Paused => "paused",
        Code::InboxFull => "inbox_full",
        Code::FilesUsedUp => "files_used_up",
        Code::Busy => "busy",
        Code::Elsewhere => "elsewhere",
        Code::Off => "off",
        Code::StoreFault => "store_fault",
        Code::SourceFault => "source_fault",
        Code::Unknown => "unknown",
    }
}

fn step_key(id: &str, name: &str, number: u64, since: u64, word: &str) -> String {
    format!("record/{id}/step-{name}-{number}-{since}-{word}.json")
}

/// The sender's first step, with every number of the message.
pub fn stored(from: &str, placed: &Placed) -> Entered {
    let to: Vec<Value> = placed.to.iter().map(|(name, number)| json!({"name": name, "number": number})).collect();
    let what = json!({"id": placed.id, "name": from, "number": placed.number, "state": "stored", "since": placed.at, "to": to});
    entered(step_key(&placed.id, from, placed.number, placed.at, "stored"), &what)
}

/// What a receiver's entry became.
pub fn step(name: &str, entry: &Entry) -> Entered {
    let word = state_word(entry.state);
    let what = json!({"id": entry.id, "name": name, "number": entry.number, "state": word, "since": entry.since});
    entered(step_key(&entry.id, name, entry.number, entry.since, word), &what)
}

/// `name` was given file `k` of a message. Whether all of it arrived, only the log says.
pub fn fetched(name: &str, entry: &Entry, k: u32, now: u64) -> Entered {
    let what = json!({"id": entry.id, "name": name, "number": entry.number, "fetched": k, "since": now});
    entered(step_key(&entry.id, name, entry.number, now, &format!("fetched-{k}")), &what)
}

/// What belongs to no message: `what` happened at `at`. The key is a version 7 uuid of the time and the bytes, so the same
/// thing has one key, also when two processes write it.
pub fn other(at: u64, what: &Value) -> Entered {
    let bytes = what.to_string();
    let hash = sha256(&[bytes.as_bytes()]);
    let mut drawn = [0; 10];
    drawn.copy_from_slice(&hash[..10]);
    let id = uuid::Builder::from_unix_timestamp_millis(at.saturating_mul(1_000), &drawn).into_uuid();
    Entered { key: format!("record/other/{id}.json"), bytes: bytes.into() }
}

/// A line of the log: when, what, and `rest`.
pub fn line(now: SystemTime, ev: &str, rest: Value) -> Map<String, Value> {
    let mut line = Map::new();
    line.insert("ts".into(), crate::reqlog::rfc3339_ms(now).into());
    line.insert("ev".into(), ev.into());
    if let Value::Object(rest) = rest {
        line.extend(rest);
    }
    line
}

/// What a log line says of a message.
pub fn message_line(placed: &Placed, body: Body) -> Value {
    let to: Vec<Value> = placed.to.iter().map(|(name, number)| json!({"name": name, "number": number})).collect();
    let files: Vec<Value> = body.files.iter().map(|f| json!({"name": f.name, "size": f.size, "sha256": f.sha256, "key": f.key})).collect();
    let mut line = json!({"id": placed.id, "from": body.from, "number": placed.number, "to": to, "kind": body.kind, "size": body.text.len(), "files": files});
    // Where the whole text is, if this one has to be cut.
    line["key"] = format!("record/{}/message.json", placed.id).into();
    // Moved, not copied: it can be 128 KiB.
    line["text"] = Value::String(body.text);
    line
}

/// Counts of refused requests, by name and code.
pub type Counts = BTreeMap<String, BTreeMap<&'static str, u64>>;

/// Refused requests: counted here, never written one by one, so nobody can fill the record with them.
#[derive(Debug, Default)]
pub struct Refusals {
    /// Since the last [`Refusals::minute`].
    minute: Counts,
    /// Since `since`.
    hour: Counts,
    since: u64,
}

fn add(counts: &mut Counts, name: &str, code: &'static str, n: u64) {
    let name = if counts.contains_key(name) || counts.len() < REFUSED_NAMES_MAX { name } else { NOBODY };
    let count = counts.entry(name.to_string()).or_default().entry(code).or_default();
    *count = count.saturating_add(n);
}

impl Refusals {
    /// One more.
    pub fn count(&mut self, name: Option<&str>, code: Code, now: u64) {
        if self.hour.is_empty() {
            self.since = now;
        }
        let (name, code) = (name.unwrap_or(NOBODY), code_word(code));
        add(&mut self.minute, name, code, 1);
        add(&mut self.hour, name, code, 1);
    }

    /// What came since the last call.
    pub fn minute(&mut self) -> Counts {
        std::mem::take(&mut self.minute)
    }

    /// Takes back what the table did not take.
    pub fn back(&mut self, name: &str, counts: &BTreeMap<&'static str, u64>) {
        counts.iter().for_each(|(code, n)| add(&mut self.minute, name, code, *n));
    }

    /// The entry for the record, once an hour of the clock has ended, or now if `end`.
    pub fn hour(&mut self, now: u64, end: bool) -> Option<Entered> {
        if self.hour.is_empty() || (now / 3_600 == self.since / 3_600 && !end) {
            return None;
        }
        let counts = std::mem::take(&mut self.hour);
        Some(other(now, &json!({"ev": "refused", "since": self.since, "until": now, "counts": counts})))
    }
}

/// The bucket's side of the record.
pub struct Record {
    bucket: Bucket,
    /// Unbounded, but nothing goes in without one of `places`.
    queue: mpsc::UnboundedSender<Job>,
    places: Arc<Semaphore>,
    patient: Arc<Semaphore>,
    numbers: Arc<Numbers>,
}

struct Job {
    entered: Entered,
    /// Given back when the entry is written or given up.
    _place: OwnedSemaphorePermit,
    _patient: Option<OwnedSemaphorePermit>,
}

struct Numbers {
    house: Arc<dyn House>,
    lost: AtomicU64,
    good: AtomicU64,
}

impl Record {
    /// The record in `bucket`, and its queue, which ends with this value.
    pub fn new(bucket: Bucket, house: Arc<dyn House>) -> Record {
        let (queue, jobs) = mpsc::unbounded_channel();
        let numbers = Arc::new(Numbers { house, lost: AtomicU64::new(0), good: AtomicU64::new(0) });
        tokio::spawn(work(bucket.clone(), jobs, Arc::clone(&numbers)));
        Record { bucket, queue, places: Arc::new(Semaphore::new(QUEUE_MAX)), patient: Arc::new(Semaphore::new(PATIENT_MAX)), numbers }
    }

    /// Writes an entry now.
    pub async fn write(&self, entered: Entered) -> Result<Put, Fault> {
        let put = self.bucket.put(&entered.key, entered.bytes, "application/json").await?;
        self.numbers.wrote();
        Ok(put)
    }

    /// Puts an entry into the queue; when that is full, the entry is lost and counted.
    pub fn later(&self, entered: Entered) {
        match Arc::clone(&self.places).try_acquire_owned() {
            Ok(place) => self.put(entered, place, None),
            Err(_) => self.numbers.lose("the queue is full"),
        }
    }

    /// The same for work that can wait until the queue has a place.
    pub async fn queue(&self, entered: Entered) {
        let Ok(patient) = Arc::clone(&self.patient).acquire_owned().await else { return };
        if let Ok(place) = Arc::clone(&self.places).acquire_owned().await {
            self.put(entered, place, Some(patient));
        }
    }

    fn put(&self, entered: Entered, place: OwnedSemaphorePermit, patient: Option<OwnedSemaphorePermit>) {
        if self.queue.send(Job { entered, _place: place, _patient: patient }).is_err() {
            self.numbers.lose("the queue has ended");
        }
    }

    /// Waits for the end of the queue's task.
    pub async fn queue_ended(&self) {
        self.queue.closed().await;
    }

    /// Waits until the queue is empty, at most `within`. Whether it is.
    pub async fn drain(&self, within: Duration) -> bool {
        tokio::time::timeout(within, self.places.acquire_many(QUEUE_MAX as u32)).await.is_ok()
    }

    /// Entries that wait or are being written.
    pub fn waiting(&self) -> usize {
        QUEUE_MAX - self.places.available_permits()
    }

    /// Entries that were given up.
    pub fn lost(&self) -> u64 {
        self.numbers.lost.load(Ordering::Relaxed)
    }

    /// The bucket took a write, whoever asked for it.
    pub fn wrote(&self) {
        self.numbers.wrote();
    }

    /// The last write that the bucket took, unix seconds; 0 for none.
    pub fn last_good(&self) -> u64 {
        self.numbers.good.load(Ordering::Relaxed)
    }
}

impl Numbers {
    fn wrote(&self) {
        self.good.store(unix(self.house.now()), Ordering::Relaxed);
    }

    fn lose(&self, why: &str) {
        self.lost.fetch_add(1, Ordering::Relaxed);
        tracing::error!("messenger: an entry of the record is lost: {why}");
    }
}

/// The queue's other end: one entry after the other, each until it is written. While the bucket does not answer, all wait;
/// an entry that it refuses again and again is given up, so that the next ones get their turn.
async fn work(bucket: Bucket, mut jobs: mpsc::UnboundedReceiver<Job>, numbers: Arc<Numbers>) {
    while let Some(job) = jobs.recv().await {
        let mut refused = 0;
        let mut pause = Duration::from_secs(1);
        loop {
            match bucket.put(&job.entered.key, job.entered.bytes.clone(), "application/json").await {
                Ok(Put::Written | Put::Same) => break numbers.wrote(),
                Ok(Put::Other) => break numbers.lose("something else is there"),
                Err(Fault::Unavailable | Fault::NoKeys) => {}
                Err(Fault::Refused(_) | Fault::Malformed) => refused += 1,
            }
            if refused == TRIES {
                break numbers.lose("the bucket refuses it");
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(PAUSE_MAX);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_env_messenger::limits::{PER_HOUR_DEFAULT, RECEIVERS_MAX};
    use ai_env_messenger::names::NAME_MAX;
    use ai_env_worker::globs::valid_uuid7;

    const AT: u64 = 1_800_000_000;

    fn new() -> NewMessage {
        let id = uuid::Uuid::now_v7().to_string();
        NewMessage { id, to: vec!["vm-2".into(), "lead".into()], kind: Kind::Markdown, text: "a\nb".into(), reply_to: Some(4), files: vec!["u".into()] }
    }

    fn kept() -> Kept {
        Kept { name: "a.md".into(), size: 3, sha256: "0a".repeat(32), key: file_key("m", 1), version: "v1".into() }
    }

    fn json_of(entered: &Entered) -> Value {
        serde_json::from_slice(&entered.bytes).expect("json")
    }

    /// The words of the wire, not their own.
    #[test]
    fn a_code_and_a_state_have_the_words_of_the_wire() {
        use Code::*;
        let codes = [
            TokenRefused, TokenEnded, TokenReplaced, TokenRevoked, NotAllowed, NoSuchMessage, BadRequest, TooLarge, BadJson, SecretFound, IdReused, FileMissing, FileUnchecked,
            BadState, Paused, InboxFull, FilesUsedUp, Busy, Elsewhere, Off, StoreFault, Unknown,
        ];
        for code in codes {
            assert_eq!(serde_json::to_value(code).ok(), Some(code_word(code).into()));
        }
        for state in [State::Stored, State::Handed, State::WaitingOwner, State::Confirmed, State::Failed, State::Expired, State::Unknown] {
            assert_eq!(serde_json::to_value(state).ok(), Some(state_word(state).into()));
        }
    }

    #[test]
    fn an_id_is_its_senders_and_its_requests() {
        let id = message_id("vm-1", "x");
        assert_eq!((id.len(), &id), (64, &message_id("vm-1", "x")));
        assert_eq!(id, hex::encode(sha256(&[b"vm-1\0x"])));
        assert_ne!(id, message_id("vm-2", "x"));
        assert_ne!(message_id("a", "bx"), message_id("ab", "x"), "the zero byte parts them");
        let (one, mut two) = (new(), new());
        two.id = one.id.clone();
        assert_eq!(request_hash(&one), request_hash(&two));
        two.reply_to = None;
        assert_ne!(request_hash(&one), request_hash(&two));
    }

    /// A retry after a fault has another time, and S3 gives a copy another version: neither may change a byte.
    #[test]
    fn the_message_has_the_same_bytes_at_each_try() {
        let new = new();
        let first = message("m", "vm-1", &new, &[kept()]).expect("json");
        let again = message("m", "vm-1", &new, &[Kept { version: "v2".into(), ..kept() }]).expect("json");
        assert_eq!(first, again);
        assert_eq!(first.key, "record/m/message.json");
        let files = json!([{"name": "a.md", "size": 3, "sha256": "0a".repeat(32), "key": "record/m/file-1"}]);
        let expected = json!({"id": "m", "from": "vm-1", "to": ["vm-2", "lead"], "kind": "markdown", "text": "a\nb", "files": files});
        assert_eq!(json_of(&first), expected, "no number, no time, no version, and not the client's id");
    }

    #[test]
    fn a_step_has_one_key_and_one_text() {
        let placed = Placed { id: "m".into(), number: 7, at: AT, to: vec![("vm-2".into(), 3), ("lead".into(), 40)] };
        let first = stored("vm-1", &placed);
        assert_eq!((first.clone(), first.key.as_str()), (stored("vm-1", &placed), "record/m/step-vm-1-7-1800000000-stored.json"));
        assert_eq!(json_of(&first)["to"], json!([{"name": "vm-2", "number": 3}, {"name": "lead", "number": 40}]));
        let entry = Entry {
            number: 3,
            side: super::super::store::Side::In,
            id: "m".into(),
            from: "vm-1".into(),
            to: vec![],
            kind: Kind::Text,
            size: 1,
            json: 1,
            files: 1,
            re: None,
            state: State::WaitingOwner,
            since: AT + 5,
            at: AT,
            handed: true,
        };
        let waits = step("vm-2", &entry);
        assert_eq!(waits.key, "record/m/step-vm-2-3-1800000005-waiting_owner.json");
        assert_eq!(json_of(&waits), json!({"id": "m", "name": "vm-2", "number": 3, "state": "waiting_owner", "since": AT + 5}));
        assert_eq!(fetched("vm-2", &entry, 2, AT + 9).key, "record/m/step-vm-2-3-1800000009-fetched-2.json");
    }

    #[test]
    fn what_belongs_to_no_message_has_a_key_of_its_time_and_text() {
        let what = json!({"ev": "blocked", "at": AT, "name": "vm-1"});
        let entry = other(AT, &what);
        assert_eq!(entry, other(AT, &what), "a restart writes it under the same key");
        assert_ne!(entry.key, other(AT, &json!({"ev": "blocked", "at": AT, "name": "vm-2"})).key);
        let id = entry.key.strip_prefix("record/other/").and_then(|k| k.strip_suffix(".json")).expect("its place");
        assert!(valid_uuid7(id), "{id}");
        assert!(id < other(AT + 1, &what).key.strip_prefix("record/other/").expect("its place"), "in the order of time");
    }

    #[test]
    fn a_log_line_of_a_message_says_all_but_the_versions() {
        let placed = Placed { id: "m".into(), number: 7, at: AT, to: vec![("vm-2".into(), 3)] };
        let body = Body { from: "vm-1".into(), to: vec!["vm-2".into()], kind: Kind::Json, text: "{}".into(), files: vec![kept()], at: AT };
        let line = Value::Object(line(SystemTime::UNIX_EPOCH + Duration::from_secs(AT), "message", message_line(&placed, body)));
        let files = json!([{"name": "a.md", "size": 3, "sha256": "0a".repeat(32), "key": "record/m/file-1"}]);
        let expected = json!({
            "ts": "2027-01-15T08:00:00.000Z", "ev": "message", "id": "m", "from": "vm-1", "number": 7, "to": [{"name": "vm-2", "number": 3}],
            "kind": "json", "size": 2, "text": "{}", "key": "record/m/message.json", "files": files,
        });
        assert_eq!(line, expected);
    }

    #[test]
    fn refusals_are_counted_and_not_kept_one_by_one() {
        let mut refusals = Refusals::default();
        let start = AT / 3_600 * 3_600 + 10;
        for _ in 0..PER_HOUR_DEFAULT {
            refusals.count(Some("vm-1"), Code::NotAllowed, start);
        }
        refusals.count(None, Code::TokenRefused, start + 1);
        let minute = refusals.minute();
        assert_eq!(minute["vm-1"]["not_allowed"], u64::from(PER_HOUR_DEFAULT));
        assert_eq!(minute[NOBODY]["token_refused"], 1);
        assert!(refusals.minute().is_empty());
        // The table did not take them: they are counted again, for the table and not for the hour.
        refusals.back("vm-1", &minute["vm-1"]);
        assert_eq!(refusals.minute()["vm-1"], minute["vm-1"]);
        assert_eq!(refusals.hour(start + 3_500, false), None, "the same hour of the clock");
        let hour = json_of(&refusals.hour(start + 3_600, false).expect("the next hour"));
        assert_eq!(hour, json!({"ev": "refused", "since": start, "until": start + 3_600, "counts": {"-": {"token_refused": 1}, "vm-1": {"not_allowed": 60}}}));
        assert_eq!(refusals.hour(start + 7_200, true), None, "nothing since");
        refusals.count(None, Code::Busy, start);
        assert!(refusals.hour(start, true).is_some(), "the end does not wait for the hour");
    }

    #[test]
    fn refusals_of_many_names_take_no_more_than_their_place() {
        let mut refusals = Refusals::default();
        for n in 0..10 * REFUSED_NAMES_MAX {
            refusals.count(Some(&format!("vm-{n}")), Code::Busy, AT);
        }
        let minute = refusals.minute();
        assert_eq!(minute.len(), REFUSED_NAMES_MAX + 1);
        assert_eq!(minute.values().map(|codes| codes["busy"]).sum::<u64>(), 10 * REFUSED_NAMES_MAX as u64, "none is lost");
        assert_eq!(minute["vm-1"]["busy"], 1);
    }

    /// [`QUEUE_BYTES`] counts on it.
    #[test]
    fn the_largest_entries_fit_their_places() {
        let long = "a".repeat(NAME_MAX);
        let to = (0..RECEIVERS_MAX).map(|_| (long.clone(), 999_999_999_999)).collect();
        let step = stored(&long, &Placed { id: "a".repeat(64), number: 999_999_999_999, at: AT, to });
        assert!(step.key.len() + step.bytes.len() < 2_048, "{}", step.bytes.len());
        let mut refusals = Refusals::default();
        for n in 0..=REFUSED_NAMES_MAX {
            for code in [
                Code::TokenRefused, Code::TokenEnded, Code::TokenReplaced, Code::TokenRevoked, Code::NotAllowed, Code::NoSuchMessage,
                Code::BadRequest, Code::TooLarge, Code::BadJson, Code::SecretFound, Code::IdReused,
            ] {
                refusals.count(Some(&format!("{:a<24}", n)), code, AT);
            }
            for code in [
                Code::FileMissing, Code::FileUnchecked, Code::BadState, Code::Paused, Code::InboxFull, Code::FilesUsedUp,
                Code::Busy, Code::Elsewhere, Code::Off, Code::StoreFault, Code::Unknown,
            ] {
                refusals.count(Some(&format!("{:a<24}", n)), code, AT);
            }
        }
        refusals.hour.values_mut().for_each(|codes| codes.values_mut().for_each(|n| *n = u64::from(u32::MAX)));
        assert!(refusals.hour(AT, true).expect("an entry").bytes.len() < 65_536);
    }
}
