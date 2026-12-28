//! What stands behind the face: what each request does, in the order of `contract.md`, sections 3 to 5.
//!
//! The table decides, the bucket keeps the record, and this process holds nothing that a restart would lose but the last
//! minutes' counts and the queue of the record. A caller that goes away frees what its request holds. Only a step that has
//! begun at the table is brought to its end without it ([`Service::finish`]): the same request again finds it there.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ai_env_messenger::limits::{DOWNLOAD_LINK_S, FILE_DAY_MIN, KEEP_S, SEND_S, UPLOAD_LINK_S, WAIT_S};
use ai_env_messenger::secrets::{self, Scan, SCAN_MEMORY, TEXT_HEAD};
use ai_env_messenger::token::{looks_like, Verified};
use ai_env_messenger::wire::{
    Code, Delivery, Download, FileInfo, FileToUpload, Head, NewMessage, Present, Presented, ReceiverState, Report, Reported, State, Status, Stored, Upload, UploadRequest,
    Uploads, Waiting,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use super::aws::s3::{Bucket, Put};
use super::aws::{Aws, Fault};
use super::face::{House, Refused, Route, Work};
use super::hub::{message_place, Hub, Listener};
use super::log::Log;
use super::record::{self, Record, Refusals};
use super::room::{Held, Place, Room};
use super::store::{Announced, Before, Body, Control, Entry, Kept, Newest, NotReported, NotSent, Page, Placed, Sending, Side, Store};
use crate::limits::TokenBucket;

/// The owner's entries count this long; then the messenger is off.
const CONTROL_GOOD: Duration = Duration::from_secs(60);
/// One look at them, shorter than the time to the next.
const CONTROL_LIMIT: Duration = Duration::from_secs(9);
/// Requests of one name at once, and a minute.
const REQUESTS: (u32, u32) = (20, 300);
/// The whole of a send, its files included.
const SEND_LIMIT: Duration = Duration::from_secs(SEND_S);
/// Sends whose files are at work at the same time, each of another name: each holds one connection to the bucket, and the
/// client has four.
const FILE_WORK: usize = 2;
/// Sends at work in the table at the same time. More would only wait for the four connections, each with up to 63 writes.
pub const TABLE_SENDS: usize = 4;
/// What such a send holds besides its text, with 20 receivers.
pub const TABLE_SEND_MEMORY: usize = 262_144;
/// What a request can wait for a place that it needs besides its own.
const PLACE_LIMIT: Duration = Duration::from_secs(5);
/// Work on more bytes than this is not done on the relay's two worker threads. An answer up to this size needs no place.
const SMALL: usize = 16_384;
/// Work for the processor at the same time.
const CPU_WORK: usize = 2;
/// The orderly end takes at most this long.
const END_LIMIT: Duration = Duration::from_secs(5);
/// Entries, names and expiries for each look at the table.
const WAITING_PAGE: usize = 50;
const NAMES_PAGE: u32 = 100;
const EXPIRE_PAGE: usize = 50;

/// What the service holds beside the two rooms, at most: the scans of files with a piece on its way and one at work, the
/// scans of texts, the sends at work in the table, and the queue of the record.
pub const MEMORY_MAX: usize = FILE_WORK * (SCAN_MEMORY + 3 * 65_536) + CPU_WORK * SCAN_MEMORY + TABLE_SENDS * TABLE_SEND_MEMORY + record::QUEUE_BYTES;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Work for the processor, away from the relay's worker threads, a few at once.
#[derive(Clone)]
pub struct Cpu(Arc<Semaphore>);

impl Cpu {
    /// None if `work` panicked: that ends this one request.
    async fn run<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let turn = Arc::clone(&self.0).acquire_owned().await.ok()?;
        let work = move || {
            let _turn = turn;
            work()
        };
        tokio::task::spawn_blocking(work).await.ok()
    }

    /// The same for work on `bytes`, which is done at once if they are few.
    pub(super) async fn weigh<T: Send + 'static>(&self, bytes: u64, work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        if bytes <= SMALL as u64 {
            return Some(work());
        }
        self.run(work).await
    }
}

/// Who asks: a name with its newest token.
#[derive(Debug, Clone)]
pub struct Caller {
    /// The name.
    pub name: String,
    /// Whom it may write to, sorted.
    pub to: Vec<String>,
    /// Messages an hour to each of them.
    pub per_hour: u32,
    /// The token's start, number, end and key.
    pub iat: u64,
    /// Its number.
    pub jti: String,
    /// Its end.
    pub exp: u64,
    /// Its key.
    pub kid: String,
    /// The name's part of the room for requests.
    pub room: Room,
    /// The name's one turn for files.
    files: Arc<Semaphore>,
}

impl Caller {
    async fn place(&self, bytes: usize) -> Result<Place, Refused> {
        self.room.take(bytes, PLACE_LIMIT).await.ok_or_else(|| no(Code::Busy))
    }
}

/// The newest token of a name, as the table says it, and the name's requests.
struct Known {
    iat: u64,
    jti: String,
    exp: u64,
    requests: TokenBucket,
    /// One request of the largest kind has its place in it, or several small ones.
    room: Room,
    /// One send with files at a time.
    files: Arc<Semaphore>,
}

/// The owner's switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switch {
    /// On or off.
    pub on: bool,
    /// Since when: [`super::health::Health::switched_on`] asks.
    pub at: u64,
}

/// Numbers for the status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Numbers {
    /// Who listens.
    pub listeners: usize,
    /// Entries that wait for the bucket.
    pub waiting: usize,
    /// Entries of the record that were given up.
    pub lost: u64,
    /// The last write that the bucket took, unix seconds; 0 for none since the start.
    pub bucket_good: u64,
    /// The same of the table.
    pub table_good: u64,
}

struct Parts {
    house: Arc<dyn House>,
    aws: Aws,
    store: Store,
    bucket: Bucket,
    log: Log,
    record: Record,
    hub: Hub,
    room: Room,
    lines: Room,
    large_lines: Room,
    cpu: Cpu,
    /// The owner's entries and when they were read.
    control: Mutex<Option<(Arc<Control>, Instant)>>,
    names: Mutex<HashMap<String, Known>>,
    refusals: Mutex<Refusals>,
    file_work: Arc<Semaphore>,
    /// The warning that an upload is not there: one a minute.
    not_there: Mutex<TokenBucket>,
    table_sends: Arc<Semaphore>,
    table_good: AtomicU64,
    ended: AtomicBool,
}

/// The messenger's work. Cheap to clone.
#[derive(Clone)]
pub struct Service(Arc<Parts>);

/// A new message on its way, with the places that its texts take.
struct Letter {
    new: NewMessage,
    hash: String,
    places: Vec<Place>,
}

/// A refusal with the text of its code. The texts name nobody and hold nothing of a request.
fn no(code: Code) -> Refused {
    let text = match code {
        Code::TokenReplaced => "A newer token of this name is in use. Take the newest one.",
        Code::TokenRevoked => "The owner revoked this name or this token.",
        Code::NotAllowed => "A name in `to` is not in the list of this token.",
        Code::NoSuchMessage => "You have no message or file of this number.",
        Code::TooLarge => "Too large or too many. A text has at most 128 KiB, a message at most 20 receivers and 10 files, a file at most 100 MB.",
        Code::BadJson => "The text says that it is JSON, and it is not one JSON value.",
        Code::IdReused => "This id came before with another content. A new message needs a new id.",
        Code::FileMissing => "An upload is missing, it went with another message, or it is not what was announced. Upload the file again.",
        Code::FileUnchecked => "The files could not be checked in time. Try again.",
        Code::BadState => "This state cannot follow the present one.",
        Code::Paused => "Too many messages in this direction. It rests for a while.",
        Code::InboxFull => "Too many of your messages wait there. Send more when some of them were taken.",
        Code::FilesUsedUp => "The files of this name used up the day's 1 GB, of which each takes at least 100 KB. The next day (UTC) begins anew.",
        Code::Busy => "Too many requests at once. Try again in a moment.",
        Code::Off => "The messenger is off. Try again later.",
        Code::StoreFault => "The messenger could not record it. Send the same request again.",
        _ => "The request is not of its form.",
    };
    Refused { code, text: text.into(), name: None, until: None }
}

fn at_fault(fault: Fault) -> Refused {
    tracing::warn!("messenger: {fault}");
    no(Code::StoreFault)
}

/// A secret of this kind stands `place`.
fn secret(place: &str, what: &str) -> Refused {
    Refused { text: format!("{place} holds {what}. It was not sent and not kept."), ..no(Code::SecretFound) }
}

/// What the filter says of a text: both of its questions.
fn find_secret(text: &str) -> Option<&'static str> {
    secrets::find(text).map(|rule| rule.text()).or_else(|| looks_like(text).then_some("a messenger token"))
}

fn stored(placed: &Placed) -> Stored {
    Stored { number: placed.number, stored_at: placed.at, expires_at: placed.at.saturating_add(WAIT_S) }
}

fn infos(files: Vec<Kept>) -> Vec<FileInfo> {
    (1..).zip(files).map(|(index, f)| FileInfo { index, name: f.name, size: f.size, sha256: f.sha256 }).collect()
}

/// A message as the holder of `entry` gets it: a receiver does not learn who else got it, a sender asks for states elsewhere.
pub(super) fn delivery(entry: &Entry, body: Body) -> Delivery {
    let received = entry.side == Side::In;
    Delivery {
        number: entry.number,
        from: body.from,
        to: if received { vec![] } else { body.to },
        kind: body.kind,
        text: body.text,
        reply_to: entry.re,
        files: infos(body.files),
        stored_at: entry.at,
        state: received.then_some(entry.state),
        again: received && entry.handed && !entry.state.is_final(),
    }
}

/// A file as the filter reads it: whole, in pieces, both questions, a token over the edge of two pieces found too.
struct FileScan {
    scan: Scan,
    /// The end of the file so far, without blanks, for [`looks_like`].
    tail: String,
}

/// How much of a file's end the next piece is read with: what [`looks_like`] looks for has 64 signs, and some line ends as
/// JSON writes them may stand between.
const TAIL: usize = 512;

impl FileScan {
    fn new() -> FileScan {
        FileScan { scan: Scan::new(), tail: String::with_capacity(TAIL + SMALL) }
    }

    fn piece(&mut self, piece: &[u8]) -> Option<&'static str> {
        for part in piece.chunks(SMALL) {
            // ASCII only, so that every place of it is one where it can be cut.
            self.tail.extend(part.iter().filter(|b| !b.is_ascii_whitespace()).map(|b| if b.is_ascii_graphic() { char::from(*b) } else { '?' }));
            if looks_like(&self.tail) {
                return Some("a messenger token");
            }
            self.tail.drain(..self.tail.len().saturating_sub(TAIL));
        }
        self.scan.piece(piece).map(|rule| rule.text())
    }

    fn finish(self) -> Option<&'static str> {
        self.scan.finish().map(|rule| rule.text())
    }
}

/// A request from its body. The lists of these types end at their limits, so it never takes many times the body's place.
fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Refused> {
    // serde's own text would repeat a part of the body.
    serde_json::from_slice(body).map_err(|_| no(Code::BadRequest))
}

impl Service {
    /// The messenger's work on `aws`. `room` is for requests and their answers, `lines` for the listeners' lines. It takes
    /// nothing before the first good [`Service::poll_control`]. Needs a running tokio.
    pub fn new(house: Arc<dyn House>, aws: Aws, log: Log, room: Room, lines: Room) -> Service {
        let (table, bucket) = (aws.table(), aws.bucket());
        Service(Arc::new(Parts {
            record: Record::new(bucket.clone(), Arc::clone(&house)),
            house,
            aws,
            store: Store::new(table),
            bucket,
            log,
            hub: Hub::default(),
            room,
            large_lines: lines.part(lines.free() / 4 * 3),
            lines,
            cpu: Cpu(Arc::new(Semaphore::new(CPU_WORK))),
            control: Mutex::default(),
            names: Mutex::default(),
            refusals: Mutex::default(),
            file_work: Arc::new(Semaphore::new(FILE_WORK)),
            not_there: Mutex::new(TokenBucket::new(1, 1, Instant::now())),
            table_sends: Arc::new(Semaphore::new(TABLE_SENDS)),
            table_good: AtomicU64::new(0),
            ended: AtomicBool::new(false),
        }))
    }

    pub(super) fn now(&self) -> u64 {
        record::unix(self.0.house.now())
    }

    pub(super) fn store(&self) -> &Store {
        &self.0.store
    }

    /// The room for a line whose text has `json` bytes. The large ones have a part of it: when readers that take nothing
    /// have filled that, a small message still finds a place.
    pub(super) fn lines(&self, json: u64) -> &Room {
        if json > SMALL as u64 {
            &self.0.large_lines
        } else {
            &self.0.lines
        }
    }

    pub(super) fn cpu(&self) -> &Cpu {
        &self.0.cpu
    }

    pub(super) fn hub(&self) -> &Hub {
        &self.0.hub
    }

    /// The table took a write.
    fn wrote(&self) {
        self.0.table_good.store(self.now(), Ordering::Relaxed);
    }

    fn log(&self, ev: &str, rest: Value) {
        self.0.log.write(record::line(self.0.house.now(), ev, rest));
    }

    /// The owner's entries, while they are fresh.
    fn control(&self) -> Option<Arc<Control>> {
        lock(&self.0.control).as_ref().filter(|(_, at)| at.elapsed() < CONTROL_GOOD).map(|(control, _)| Arc::clone(control))
    }

    /// The owner's switch as it was read last, while that is fresh.
    pub fn switch(&self) -> Option<Switch> {
        self.control().map(|control| Switch { on: control.on, at: control.at })
    }

    /// Waits for the end of the record's queue, which only a fault of its program brings while this service is there.
    pub async fn queue_ended(&self) {
        self.0.record.queue_ended().await;
    }

    /// Whether the owner blocked this name, as he last said, however long ago that was: whoever asks here was let in while it
    /// was fresh, and what is held back by mistake would not be looked at again.
    pub(super) fn blocks(&self, name: &str) -> bool {
        lock(&self.0.control).as_ref().is_none_or(|(control, _)| control.blocks(name))
    }

    /// Entries that `name` received above `after` and that are not at their end.
    pub(super) async fn page(&self, name: &str, after: u64, limit: usize) -> Result<Page, Fault> {
        self.0.store.waiting(name, after, limit, self.now()).await
    }

    /// Reads the owner's entries, every 10 s, whether the messenger is on or not; the answer is the switch. Then every
    /// listener whose token or name does not count any more is ended.
    pub async fn poll_control(&self) -> Result<Switch, Fault> {
        let read = tokio::time::timeout(CONTROL_LIMIT, self.0.store.control()).await.unwrap_or(Err(Fault::Unavailable));
        let switch = read.map(|control| {
            let switch = Switch { on: control.on, at: control.at };
            self.heed(control);
            switch
        });
        self.end_listeners();
        switch
    }

    /// Takes in what the owner changed, and writes it down.
    fn heed(&self, new: Control) {
        let new = Arc::new(new);
        let before = lock(&self.0.control).replace((Arc::clone(&new), Instant::now())).map(|(control, _)| control);
        if before.is_none() {
            self.note("started", self.now(), json!({}));
        }
        // After a start all is new. The entries that were written before have the same keys.
        let old = before.unwrap_or_default();
        if (new.on, new.at) != (old.on, old.at) {
            self.note(if new.on { "switched_on" } else { "switched_off" }, new.at, json!({}));
        }
        for (name, block) in &new.blocked {
            let was = old.blocked.get(name);
            if was.map(|b| b.at) != Some(block.at) {
                self.note("blocked", block.at, json!({"name": name}));
            }
            if block.released > 0 && was.map(|b| b.released) != Some(block.released) {
                self.note("released", block.released, json!({"name": name}));
            }
        }
        if new.blocked != old.blocked {
            self.0.hub.owner_changed();
        }
    }

    /// Something that belongs to no message, for the record and the log. What is older than the record itself is left out.
    fn note(&self, ev: &str, at: u64, rest: Value) {
        if at.saturating_add(KEEP_S) < self.now() {
            return;
        }
        let mut what = json!({"ev": ev, "at": at});
        if let (Value::Object(what), Value::Object(rest)) = (&mut what, rest) {
            what.extend(rest);
        }
        self.0.record.later(record::other(at, &what));
        self.log(ev, what);
    }

    /// Whether the owner's switch, the keys for AWS and this process let anybody in.
    fn is_open(&self) -> Result<(), Refused> {
        let keys = self.0.aws.keys_until().is_some_and(|until| until > self.now());
        let on = self.control().is_some_and(|control| control.on);
        if self.0.ended.load(Ordering::Relaxed) || !keys || !on {
            return Err(no(Code::Off));
        }
        Ok(())
    }

    fn end_listeners(&self) {
        let (Some(control), Some((key, revoked)), Ok(())) = (self.control(), self.0.house.keys(), self.is_open()) else {
            return self.0.hub.end(|_, _| Some(Code::Off));
        };
        self.0.hub.end(|name, seat| {
            let gone = !key.ring.iter().any(|k| k.kid == seat.kid) || revoked.revoked.holds(&seat.jti, &seat.kid);
            if gone || control.refuses(name, seat.iat) {
                return Some(Code::TokenRevoked);
            }
            self.replaced(name, seat.iat, &seat.jti).then_some(Code::TokenReplaced)
        });
    }

    /// Whether a newer token of this name is known here.
    fn replaced(&self, name: &str, iat: u64, jti: &str) -> bool {
        lock(&self.0.names).get(name).is_some_and(|known| known.iat > iat || (known.iat == iat && known.jti != jti))
    }

    /// Keeps the newest token of a name, and ends the listener of an older one.
    fn learn(&self, name: &str, iat: u64, jti: &str, exp: u64) {
        {
            let mut names = lock(&self.0.names);
            let requests = || TokenBucket::new(REQUESTS.0, REQUESTS.1, Instant::now());
            let room = || self.0.room.part(message_place(u64::MAX));
            let new = || Known { iat: 0, jti: String::new(), exp: 0, requests: requests(), room: room(), files: Arc::new(Semaphore::new(1)) };
            let known = names.entry(name.to_string()).or_insert_with(new);
            if iat > known.iat {
                (known.iat, known.jti, known.exp) = (iat, jti.to_string(), exp);
            }
        }
        self.0.hub.end(|other, seat| (other == name && self.replaced(name, seat.iat, &seat.jti)).then_some(Code::TokenReplaced));
    }

    /// The name's state, then its requests: an older token cannot use up what the newest one may ask.
    async fn known(&self, token: Verified) -> Result<Caller, Refused> {
        self.is_open()?;
        let Verified { claims, kid } = token;
        let control = self.control().ok_or_else(|| no(Code::Off))?;
        if control.refuses(&claims.sub, claims.iat) {
            return Err(no(Code::TokenRevoked));
        }
        if self.replaced(&claims.sub, claims.iat, &claims.jti) {
            return Err(no(Code::TokenReplaced));
        }
        let first = lock(&self.0.names).get(&claims.sub).is_none_or(|known| known.iat < claims.iat);
        if first {
            match self.0.store.newest(&claims.sub, claims.iat, &claims.jti, claims.exp, self.now()).await.map_err(at_fault)? {
                Newest::Yes(_) => {
                    self.wrote();
                    self.learn(&claims.sub, claims.iat, &claims.jti, claims.exp);
                }
                Newest::Replaced => {
                    // So that the next request with this token costs no call.
                    if let Ok(Some(name)) = self.0.store.name(&claims.sub).await {
                        self.learn(&claims.sub, name.iat, &name.jti, name.exp);
                    }
                    return Err(no(Code::TokenReplaced));
                }
            }
        }
        let of_name = lock(&self.0.names).get_mut(&claims.sub).map(|known| (known.requests.take(Instant::now()), known.room.clone(), Arc::clone(&known.files)));
        let (may, room, files) = of_name.ok_or_else(|| no(Code::StoreFault))?;
        if !may {
            return Err(Refused { until: Some(self.now() + 1), ..no(Code::Busy) });
        }
        Ok(Caller { name: claims.sub, to: claims.to, per_hour: claims.per_hour, iat: claims.iat, jti: claims.jti, exp: claims.exp, kid, room, files })
    }

    /// Counts what is refused.
    fn counted<T>(&self, name: Option<&str>, result: Result<T, Refused>) -> Result<T, Refused> {
        result.inspect_err(|refused| lock(&self.0.refusals).count(name, refused.code, self.now()))
    }

    /// Runs `work` to its end, also when the caller goes away in the middle.
    async fn finish<T: Send + 'static>(&self, work: impl std::future::Future<Output = Result<T, Refused>> + Send + 'static) -> Result<T, Refused> {
        tokio::spawn(work).await.unwrap_or_else(|_| Err(no(Code::StoreFault)))
    }

    /// A request's body, and its place.
    async fn read<T: DeserializeOwned + Send + 'static>(&self, body: Held) -> Result<(T, Option<Place>), Refused> {
        let size = body.bytes.len() as u64;
        let (value, place) = self.0.cpu.weigh(size, move || (parse(&body.bytes), body.place)).await.ok_or_else(|| no(Code::StoreFault))?;
        Ok((value?, place))
    }

    /// An answer. A large one has a place in the room until it has left.
    async fn json<T: Serialize>(&self, caller: &Caller, value: &T) -> Result<Held, Refused> {
        let bytes = serde_json::to_vec(value).map_err(|_| no(Code::StoreFault))?;
        let place = if bytes.len() > SMALL { Some(caller.place(bytes.len()).await?) } else { None };
        Ok(Held { bytes: bytes.into(), place })
    }

    async fn present(&self, caller: &Caller, body: Held) -> Result<Held, Refused> {
        let (asked, _) = self.read::<Present>(body).await?;
        asked.check().map_err(no)?;
        if let Some(id) = &asked.fresh {
            self.0.store.begin_anew(&caller.name, id, self.now()).await.map_err(at_fault)?;
            self.wrote();
            // Nobody waits for the end of what was sent to the holder before. What a restart leaves of it, the sweep ends.
            let (service, name) = (self.clone(), caller.name.clone());
            tokio::spawn(async move { service.expire(&name).await });
        }
        let (mut waiting, mut after) = (0, 0);
        loop {
            let page = self.page(&caller.name, after, WAITING_PAGE).await.map_err(at_fault)?;
            waiting += page.entries.iter().filter(|entry| !self.blocks(&entry.from)).count();
            match page.entries.last() {
                Some(last) if page.more => after = last.number,
                _ => break,
            }
        }
        let waiting = u32::try_from(waiting).unwrap_or(u32::MAX);
        self.json(caller, &Presented { name: caller.name.clone(), now: self.now(), exp: caller.exp, waiting }).await
    }

    async fn files(&self, caller: &Caller, body: Held) -> Result<Held, Refused> {
        let (asked, _place) = self.read::<UploadRequest>(body).await?;
        asked.check().map_err(no)?;
        // A name is a text too: it is shown, recorded and logged.
        let names: Vec<String> = asked.files.iter().map(|f| f.name.clone()).collect();
        let found = self.0.cpu.run(move || names.iter().find_map(|name| find_secret(name))).await.ok_or_else(|| no(Code::StoreFault))?;
        if let Some(what) = found {
            return Err(secret("A file's name", what));
        }
        let now = self.now();
        let bytes = asked.files.iter().map(|f| f.size.max(FILE_DAY_MIN)).sum();
        if !self.0.store.day(&caller.name, bytes, now).await.map_err(at_fault)? {
            return Err(Refused { until: Some((now / 86_400 + 1) * 86_400), ..no(Code::FilesUsedUp) });
        }
        let mut uploads = Vec::with_capacity(asked.files.len());
        for file in &asked.files {
            let upload = uuid::Uuid::now_v7().to_string();
            self.0.store.announce(&caller.name, &upload, file, now).await.map_err(at_fault)?;
            let link = self.0.bucket.upload_link(&record::upload_key(&caller.name, &upload), file.size, &file.sha256, UPLOAD_LINK_S).map_err(at_fault)?;
            uploads.push(Upload { upload, url: link.url, headers: link.headers, expires_at: now + UPLOAD_LINK_S });
        }
        self.wrote();
        self.json(caller, &Uploads { uploads }).await
    }

    /// The whole of a send. Up to the table everything can be cut off at any place: the same request again writes the same
    /// bytes under the same keys.
    async fn send(&self, caller: &Caller, body: Held) -> Result<Held, Refused> {
        let by = Instant::now() + SEND_LIMIT;
        let sent = tokio::time::timeout_at(by, self.send_by(caller, body, by)).await;
        self.json(caller, &sent.unwrap_or_else(|_| Err(no(Code::StoreFault)))?).await
    }

    async fn send_by(&self, caller: &Caller, body: Held, by: Instant) -> Result<Stored, Refused> {
        let control = self.control().ok_or_else(|| no(Code::Off))?;
        let size = body.bytes.len();
        let mut letter = self.open_letter(body).await?;
        // What was stored was allowed then: a retry gets its first answer, also with a newer token that has a shorter list.
        match self.0.store.before(&caller.name, &letter.new.id, &letter.hash).await.map_err(at_fault)? {
            Before::Nothing => {}
            Before::Same(placed) => {
                self.tell_again(&caller.name, &placed).await;
                return Ok(stored(&placed));
            }
            Before::Other => return Err(no(Code::IdReused)),
        }
        if letter.new.to.iter().any(|name| !caller.to.contains(name)) {
            return Err(no(Code::NotAllowed));
        }
        let looked = self.0.cpu.run(move || (find_secret(&letter.new.text), letter)).await.ok_or_else(|| no(Code::StoreFault))?;
        letter = looked.1;
        if let Some(what) = looked.0 {
            return Err(secret("The text", what));
        }
        if let (Some(number), Some(to)) = (letter.new.reply_to, letter.new.to.first()) {
            let entry = self.entry(caller, number).await?;
            let theirs = if entry.side == Side::In { entry.from == *to } else { entry.to.iter().any(|(name, _)| name == to) };
            if !theirs {
                return Err(no(Code::NoSuchMessage));
            }
        }
        let id = record::message_id(&caller.name, &letter.new.id);
        // Nothing goes to the bucket for a message that cannot be sent, and it takes no upload.
        let may = self.0.store.may_send(&id, &caller.name, &letter.new.to, caller.per_hour, &control.lifted, self.now()).await;
        may.map_err(|e| self.not_sent(&caller.name, e))?;
        let mut files = Vec::new();
        if !letter.new.files.is_empty() {
            // While the files are at work, this send holds its text and no more, so that it keeps no other one waiting.
            letter.places.iter_mut().for_each(|place| place.shrink(letter.new.text.len() + SMALL));
            files = tokio::time::timeout_at(by, self.files_of(caller, &id, &letter.new.files, by)).await.unwrap_or_else(|_| Err(no(Code::FileUnchecked)))?;
            letter.places.push(caller.place(2 * size).await?);
        }
        let (name, key) = (caller.name.clone(), id.clone());
        let made = self.0.cpu.weigh(size as u64, move || (record::message(&key, &name, &letter.new, &files), letter, files)).await;
        let Some((Some(message), letter, files)) = made else { return Err(no(Code::StoreFault)) };
        if self.0.record.write(message).await.map_err(at_fault)? == Put::Other {
            return Err(no(Code::IdReused));
        }
        let Letter { new, hash, places } = letter;
        let body = Body { from: caller.name.clone(), to: new.to, kind: new.kind, text: new.text, files, at: self.now() };
        let sending = Sending { id, client_id: new.id, hash, body, re: new.reply_to, per_hour: caller.per_hour };
        let service = self.clone();
        let turn = tokio::time::timeout(PLACE_LIMIT, Arc::clone(&self.0.table_sends).acquire_owned()).await;
        let Ok(Ok(turn)) = turn else { return Err(no(Code::Busy)) };
        let work = async move {
            let (_places, _turn) = (places, turn);
            service.enter(sending, &control).await
        };
        self.finish(work).await
    }

    /// Reads a new message and checks its form.
    async fn open_letter(&self, body: Held) -> Result<Letter, Refused> {
        let size = body.bytes.len() as u64;
        let open = move || {
            let new: NewMessage = parse(&body.bytes)?;
            drop(body.bytes);
            new.check().map_err(no)?;
            let hash = record::request_hash(&new).ok_or_else(|| no(Code::BadRequest))?;
            Ok(Letter { new, hash, places: body.place.into_iter().collect() })
        };
        self.0.cpu.weigh(size, open).await.unwrap_or_else(|| Err(no(Code::StoreFault)))
    }

    /// The table's part of a send: once it has begun it is brought to its end, and the receivers and the record hear of it.
    async fn enter(&self, sending: Sending, control: &Control) -> Result<Stored, Refused> {
        match self.0.store.send(&sending, &control.lifted).await {
            Ok(placed) => {
                self.wrote();
                self.tell(&sending.body.from, &placed);
                self.log("message", record::message_line(&placed, sending.body));
                Ok(stored(&placed))
            }
            // Its own retry was faster.
            Err(NotSent::Before(Before::Same(placed))) => Ok(stored(&placed)),
            Err(e) => {
                if e == NotSent::Fault(Fault::Unavailable) {
                    // It may be there after all: whoever listens has a look.
                    sending.body.to.iter().for_each(|name| self.0.hub.news(name));
                }
                Err(self.not_sent(&sending.body.from, e))
            }
        }
    }

    /// The message is in both stores: its receivers are woken, and the record gets the step with its numbers.
    fn tell(&self, from: &str, placed: &Placed) {
        placed.to.iter().for_each(|(name, _)| self.0.hub.news(name));
        self.0.record.later(record::stored(from, placed));
    }

    /// The same for a request that comes again: whatever ended its first try may have ended that before the others heard of the
    /// message. If its step is missing, so is its line in the log, or both are only on their way.
    async fn tell_again(&self, from: &str, placed: &Placed) {
        placed.to.iter().for_each(|(name, _)| self.0.hub.news(name));
        let step = record::stored(from, placed);
        match self.0.record.write(step.clone()).await {
            Ok(Put::Written) => {
                if let Ok(Some(body)) = self.0.store.body(&placed.id, self.now()).await {
                    self.log("message", record::message_line(placed, body));
                }
            }
            Ok(Put::Same | Put::Other) => {}
            Err(_) => self.0.record.later(step),
        }
    }

    /// What the sender hears, and what the others hear of a pause that begins.
    fn not_sent(&self, from: &str, why: NotSent) -> Refused {
        match why {
            NotSent::Before(_) => no(Code::IdReused),
            NotSent::Paused { name, until, began } => {
                if began {
                    self.0.hub.paused(from, &name, until);
                    self.note("paused", self.now(), json!({"from": from, "to": name, "until": until}));
                }
                Refused { name: Some(name), until: Some(until), ..no(Code::Paused) }
            }
            NotSent::InboxFull { name } => Refused { name: Some(name), ..no(Code::InboxFull) },
            NotSent::NoSuchMessage => no(Code::NoSuchMessage),
            NotSent::Busy => no(Code::Busy),
            NotSent::Fault(fault) => at_fault(fault),
        }
    }

    /// The files of a message, when the name and then the relay have a turn for them. A name has one, so whatever it sends,
    /// the others' files go on.
    async fn files_of(&self, caller: &Caller, id: &str, uploads: &[String], by: Instant) -> Result<Vec<Kept>, Refused> {
        let own = tokio::time::timeout(PLACE_LIMIT, Arc::clone(&caller.files).acquire_owned()).await;
        let Ok(Ok(own)) = own else { return Err(no(Code::Busy)) };
        let turn = Arc::clone(&self.0.file_work).acquire_owned().await.map_err(|_| no(Code::Busy))?;
        let (service, name, id, uploads) = (self.clone(), caller.name.clone(), id.to_string(), uploads.to_vec());
        // Also when the caller goes away, the file at hand is read to its end: what was found is kept, and nobody reads it again.
        self.finish(async move {
            let _turns = (own, turn);
            service.take_files(&name, &id, &uploads, by).await
        })
        .await
    }

    /// Checks the uploads of a message, one after the other. When all are good it takes them, so that a message that is
    /// refused uses up none, and copies them into its record.
    async fn take_files(&self, name: &str, id: &str, uploads: &[String], by: Instant) -> Result<Vec<Kept>, Refused> {
        let mut good = Vec::with_capacity(uploads.len());
        for (k, upload) in (1..).zip(uploads) {
            if Instant::now() >= by {
                return Err(no(Code::FileUnchecked));
            }
            let announced = self.0.store.announced(name, upload, id, self.now()).await.map_err(at_fault)?;
            let Announced { file, found } = announced.ok_or_else(|| no(Code::FileMissing))?;
            let from = record::upload_key(name, upload);
            let Some(there) = self.0.bucket.head(&from).await.map_err(at_fault)? else {
                if lock(&self.0.not_there).take(Instant::now()) {
                    tracing::warn!("messenger: a file that was announced is not in the bucket, or the relay may not read it");
                }
                return Err(no(Code::FileMissing));
            };
            if there.size != file.size || there.sha256.as_ref() != Some(&file.sha256) {
                return Err(no(Code::FileMissing));
            }
            let found = match found {
                Some(found) => found,
                None => {
                    let found = self.look_into(&from, &there.version, &file).await.map_err(at_fault)?.unwrap_or_default();
                    self.0.store.searched(name, upload, &file, found).await.map_err(at_fault)?;
                    found.to_string()
                }
            };
            if !found.is_empty() {
                return Err(secret(&format!("File {k}"), &found));
            }
            good.push((upload, from, there.version, file));
        }
        let mut kept = Vec::with_capacity(good.len());
        for (k, (upload, from, version, file)) in (1..).zip(good) {
            if !self.0.store.take_upload(name, upload, id).await.map_err(at_fault)? {
                return Err(no(Code::FileMissing));
            }
            let key = record::file_key(id, k);
            let (put, version) = self.0.bucket.copy(&from, &version, &key, &file.sha256).await.map_err(at_fault)?;
            if put == Put::Other {
                return Err(no(Code::IdReused));
            }
            self.0.record.wrote();
            kept.push(Kept { name: file.name, size: file.size, sha256: file.sha256, key, version });
        }
        Ok(kept)
    }

    /// The first secret of a text file. Of another file only the beginning is read.
    async fn look_into(&self, key: &str, version: &str, file: &FileToUpload) -> Result<Option<&'static str>, Fault> {
        let mut head = Vec::new();
        let mut first = self.0.bucket.read(key, version, Some(file.size.min(TEXT_HEAD as u64))).await?;
        while let Some(piece) = first.next().await? {
            head.extend_from_slice(&piece);
        }
        // Its connection is free again before the next call.
        drop(first);
        if !secrets::is_text(&head) {
            return Ok(None);
        }
        let mut scan = FileScan::new();
        let mut pieces = self.0.bucket.read(key, version, None).await?;
        while let Some(piece) = pieces.next().await? {
            let looked = self.0.cpu.run(move || (scan.piece(&piece), scan)).await.ok_or(Fault::Malformed)?;
            if looked.0.is_some() {
                return Ok(looked.0);
            }
            scan = looked.1;
        }
        self.0.cpu.run(move || scan.finish()).await.ok_or(Fault::Malformed)
    }

    async fn waiting(&self, caller: &Caller, mut after: u64) -> Result<Held, Refused> {
        let mut messages = Vec::new();
        let more = loop {
            let page = self.page(&caller.name, after, WAITING_PAGE - messages.len()).await.map_err(at_fault)?;
            after = page.entries.last().map_or(after, |last| last.number);
            let head = |e: Entry| Head { number: e.number, from: e.from, kind: e.kind, size: e.size, files: e.files, stored_at: e.at, state: e.state };
            messages.extend(page.entries.into_iter().filter(|entry| !self.blocks(&entry.from)).map(head));
            // What is held back leaves room for the ones behind it.
            if !page.more || messages.len() >= WAITING_PAGE {
                break page.more;
            }
        };
        self.json(caller, &Waiting { messages, more }).await
    }

    /// The caller's entry of this number. What a blocked name sent and nobody took is not there until the release, and what
    /// nobody took in time never.
    async fn entry(&self, caller: &Caller, number: u64) -> Result<Entry, Refused> {
        let entry = self.0.store.entry(&caller.name, number, self.now()).await.map_err(at_fault)?.ok_or_else(|| no(Code::NoSuchMessage))?;
        let held = entry.state == State::Stored && self.blocks(&entry.from);
        let missed = entry.state == State::Expired && !entry.handed;
        if entry.side == Side::In && (held || missed) {
            return Err(no(Code::NoSuchMessage));
        }
        Ok(entry)
    }

    /// The same with its text, which has its place before it comes.
    async fn open_message(&self, caller: &Caller, number: u64) -> Result<(Entry, Body, Place), Refused> {
        let entry = self.entry(caller, number).await?;
        let place = caller.place(message_place(entry.json)).await?;
        let body = self.0.store.body(&entry.id, self.now()).await.map_err(at_fault)?.ok_or_else(|| no(Code::NoSuchMessage))?;
        Ok((entry, body, place))
    }

    async fn message(&self, caller: &Caller, number: u64) -> Result<Held, Refused> {
        let (entry, body, place) = self.open_message(caller, number).await?;
        let made = self.0.cpu.weigh(entry.json, move || (serde_json::to_vec(&delivery(&entry, body)), place)).await;
        let Some((Ok(bytes), mut place)) = made else { return Err(no(Code::StoreFault)) };
        place.shrink(bytes.len());
        Ok(Held { bytes: bytes.into(), place: Some(place) })
    }

    async fn status(&self, caller: &Caller, number: u64) -> Result<Held, Refused> {
        let entry = self.entry(caller, number).await?;
        if entry.side != Side::Out {
            return Err(no(Code::NoSuchMessage));
        }
        let receivers = self.0.store.receivers(&entry, self.now()).await.map_err(at_fault)?;
        let receivers = receivers.into_iter().map(|(name, state, since)| ReceiverState { name, state, since }).collect();
        self.json(caller, &Status { number, stored_at: entry.at, receivers }).await
    }

    async fn report(&self, caller: &Caller, number: u64, body: Held) -> Result<Held, Refused> {
        let (Report { state }, _) = self.read(body).await?;
        if state == State::Unknown {
            return Err(no(Code::BadRequest));
        }
        let (service, name) = (self.clone(), caller.name.clone());
        let state = self.finish(async move { service.enter_report(&name, number, state).await }).await?;
        self.json(caller, &Reported { state }).await
    }

    /// The table decides, then the step goes into the record, then the answer. When the bucket fails, the receiver's program
    /// reports again, which changes nothing in the table and writes the same step.
    async fn enter_report(&self, name: &str, number: u64, state: State) -> Result<State, Refused> {
        let (entry, changed) = self.0.store.report(name, number, state, self.now()).await.map_err(|e| match e {
            NotReported::NoSuchMessage => no(Code::NoSuchMessage),
            NotReported::BadState(now) => Refused { text: format!("It is `{}`, and this state cannot follow that.", record::state_word(now)), ..no(Code::BadState) },
            NotReported::Busy => no(Code::Busy),
            NotReported::Fault(fault) => at_fault(fault),
        })?;
        self.wrote();
        self.0.hub.handed(name, number);
        if changed {
            self.log_step(name, &entry);
        }
        self.0.record.write(record::step(name, &entry)).await.map_err(at_fault)?;
        Ok(entry.state)
    }

    fn log_step(&self, name: &str, entry: &Entry) {
        self.log("step", json!({"id": entry.id, "name": name, "number": entry.number, "state": record::state_word(entry.state), "since": entry.since}));
    }

    async fn download(&self, caller: &Caller, number: u64, k: u32) -> Result<Held, Refused> {
        let (entry, body, _place) = self.open_message(caller, number).await?;
        let place = usize::try_from(k).ok().and_then(|k| k.checked_sub(1));
        let file = place.and_then(|place| body.files.into_iter().nth(place)).ok_or_else(|| no(Code::NoSuchMessage))?;
        let link = self.0.bucket.download_link(&file.key, &file.version, DOWNLOAD_LINK_S).map_err(at_fault)?;
        let now = self.now();
        // Not in the queue: whoever asks for links again and again would push the others' entries out of it.
        self.0.record.write(record::fetched(&caller.name, &entry, k, now)).await.map_err(at_fault)?;
        self.log("fetched", json!({"id": entry.id, "name": caller.name, "number": number, "file": k}));
        let file = FileInfo { index: k, name: file.name, size: file.size, sha256: file.sha256 };
        self.json(caller, &Download { url: link.url, file, expires_at: now + DOWNLOAD_LINK_S }).await
    }

    /// Ends what `name` did not take in time or before it began anew: the table, the record, the log, the listener. How many.
    async fn expire(&self, name: &str) -> Result<u64, Fault> {
        let mut ended = 0;
        loop {
            let page = self.0.store.expire(name, EXPIRE_PAGE, self.now()).await?;
            if !page.is_empty() {
                self.wrote();
            }
            let numbers: Vec<u64> = page.iter().map(|entry| entry.number).collect();
            self.0.hub.expired(name, &numbers);
            for entry in &page {
                self.log_step(name, entry);
                self.0.record.queue(record::step(name, entry)).await;
            }
            ended += page.len() as u64;
            if page.len() < EXPIRE_PAGE {
                return Ok(ended);
            }
        }
    }

    /// Every hour: ends what waited too long, for every name. How many it ended. After a fault the next hour goes on.
    pub async fn sweep(&self) -> Result<u64, Fault> {
        let (mut ended, mut after) = (0, None::<String>);
        loop {
            let names = self.0.store.names(after.as_deref(), NAMES_PAGE).await?;
            let Some(last) = names.last().cloned() else { return Ok(ended) };
            for name in &names {
                ended += match self.expire(name).await {
                    // One entry that nobody can read does not keep the other names waiting.
                    Err(Fault::Malformed) => {
                        tracing::error!("messenger: a name's entries cannot be read");
                        0
                    }
                    other => other?,
                };
            }
            after = Some(last);
        }
    }

    /// Every minute: writes the counts of refused requests to the table and, once an hour, to the record; forgets the names
    /// whose newest token has ended.
    pub async fn flush(&self) {
        let now = self.now();
        let (minute, hour) = {
            let mut refusals = lock(&self.0.refusals);
            (refusals.minute(), refusals.hour(now, false))
        };
        if let Some(entry) = hour {
            self.0.record.later(entry);
        }
        let mut good = true;
        for (name, counts) in minute {
            // After one fault the rest waits for the next minute.
            good = good && self.0.store.refused(&name, &counts, now).await.map_err(at_fault).is_ok();
            if !good {
                lock(&self.0.refusals).back(&name, &counts);
                continue;
            }
            self.wrote();
            for (code, count) in counts {
                self.log("refused", json!({"name": name, "code": code, "count": count}));
            }
        }
        lock(&self.0.names).retain(|_, known| known.exp > now);
    }

    /// Numbers for the status.
    pub fn numbers(&self) -> Numbers {
        Numbers {
            listeners: self.0.hub.len(),
            waiting: self.0.record.waiting(),
            lost: self.0.record.lost(),
            bucket_good: self.0.record.last_good(),
            table_good: self.0.table_good.load(Ordering::Relaxed),
        }
    }

    /// The orderly end: nothing new, a last line for every listener, and what is still in memory into the stores, for a few
    /// seconds at most.
    pub async fn end(&self) {
        self.0.ended.store(true, Ordering::Relaxed);
        self.0.hub.end(|_, _| Some(Code::Off));
        let rest = async {
            self.flush().await;
            let last = lock(&self.0.refusals).hour(self.now(), true);
            if let Some(entry) = last {
                self.0.record.later(entry);
            }
            if lock(&self.0.control).is_some() {
                self.note("stopped", self.now(), json!({}));
            }
            self.0.record.drain(END_LIMIT).await;
        };
        let _ = tokio::time::timeout(END_LIMIT, rest).await;
    }
}

impl Work for Service {
    type Caller = Caller;
    type Lines = Listener;

    fn open(&self) -> Result<(), Refused> {
        self.counted(None, self.is_open())
    }

    async fn admit(&self, token: Verified, _route: Route) -> Result<Caller, Refused> {
        let name = token.claims.sub.clone();
        let known = self.known(token).await;
        self.counted(Some(&name), known)
    }

    fn room<'a>(&self, caller: &'a Caller) -> &'a Room {
        &caller.room
    }

    async fn answer(&self, caller: &Caller, route: Route, body: Held) -> Result<Held, Refused> {
        let answer = match route {
            Route::Present => self.present(caller, body).await,
            Route::Files => self.files(caller, body).await,
            Route::Send => self.send(caller, body).await,
            Route::Waiting { after } => self.waiting(caller, after).await,
            Route::Message(number) => self.message(caller, number).await,
            Route::Status(number) => self.status(caller, number).await,
            Route::Report(number) => self.report(caller, number, body).await,
            Route::Download(number, k) => self.download(caller, number, k).await,
            Route::Listen => Err(no(Code::BadRequest)),
        };
        self.counted(Some(&caller.name), answer)
    }

    async fn listen(&self, caller: &Caller) -> Result<Listener, Refused> {
        let entered = self.0.hub.enter(caller).map(|seat| Listener::new(self.clone(), caller, seat)).map_err(no).and_then(|listener| {
            // A newer token may have come since this one was admitted.
            if self.replaced(&caller.name, caller.iat, &caller.jti) {
                return Err(no(Code::TokenReplaced));
            }
            Ok(listener)
        });
        self.counted(Some(&caller.name), entered)
    }

    fn refused(&self, name: Option<&str>, _ip: IpAddr, code: Code) {
        lock(&self.0.refusals).count(name, code, self.now());
    }
}

#[cfg(test)]
mod tests;
