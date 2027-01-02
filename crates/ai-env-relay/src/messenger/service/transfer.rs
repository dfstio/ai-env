//! Files on their way between an agent and the bucket. Few at once, one of each name, and none of them takes anything from
//! the messages: its connection to S3, its pieces and its place are its own.
//!
//! A text is searched before S3 has the whole of it: the last piece waits for the end of the search, and S3 keeps nothing of
//! an upload without it.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use ai_env_messenger::limits::{transfer_s, FILE_DAY_MIN, FILE_HEADER, TRANSFER_STILL_S, UPLOAD_S};
use ai_env_messenger::secrets::{is_text, SCAN_MEMORY};
use ai_env_messenger::wire::{Code, FileInfo, FileToUpload, Upload, UploadRequest, Uploaded, Uploads};
use bytes::Bytes;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio::time::{sleep, sleep_until, timeout, timeout_at, Instant};
use tokio_util::sync::CancellationToken;

use super::{at_fault, find_secret, no, record, secret, Caller, Fault, FileScan, Held, Refused, Service};
use crate::messenger::aws::stream::{self, Gather};
use crate::messenger::face::{Arriving, Leaving, Moved};
use crate::messenger::places::{Place, TRANSFERS};

/// A transfer of which nothing moves for this long ends.
const STILL: Duration = Duration::from_secs(TRANSFER_STILL_S);
/// How often a file on its way out looks whether its caller may still have it.
const LOOK: Duration = Duration::from_secs(5);
/// What a transfer holds besides its pieces, its connection and its [`Scan`](ai_env_messenger::secrets::Scan).
const OWN: usize = 16_384;
/// What all transfers hold at most, what the kernel holds of their connections to S3 included.
pub const MEMORY_MAX: usize = TRANSFERS * (stream::MEMORY + SCAN_MEMORY + stream::SOCKETS + OWN);

/// How a transfer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// All of it moved.
    Done,
    /// The agent went away.
    Cut,
    /// The agent was too slow.
    Slow,
    /// It held a secret.
    Secret,
    /// S3 or the table did not take or give it.
    Store,
    /// The owner took the agent's token back, or switched the messenger off.
    Owner,
}

/// The line that a transfer leaves in the log, however it ends.
struct Line {
    service: Service,
    what: Value,
    began: Instant,
    bytes: u64,
    end: End,
}

impl Line {
    fn new(service: &Service, what: Value) -> Line {
        Line { service: service.clone(), what, began: Instant::now(), bytes: 0, end: End::Cut }
    }

    /// `why` ended it: the answer for the caller.
    fn ends(&mut self, end: End, why: Refused) -> Refused {
        self.end = end;
        why
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let mut what = self.what.take();
        what["bytes"] = self.bytes.into();
        what["ms"] = u64::try_from(self.began.elapsed().as_millis()).unwrap_or(u64::MAX).into();
        what["end"] = match self.end {
            End::Done => "done",
            End::Cut => "cut",
            End::Slow => "slow",
            End::Secret => "secret",
            End::Store => "store",
            End::Owner => "owner",
        }
        .into();
        self.service.log("transfer", what);
    }
}

/// The pieces of an upload, as they come.
struct Pieces {
    body: Arriving,
    /// What came with the last piece and is not in it.
    over: Bytes,
    gather: Gather,
    left: u64,
}

impl Pieces {
    /// The next piece: a full one, or the last. The agent went away, or sent nothing for too long.
    async fn next(&mut self) -> Result<Bytes, End> {
        loop {
            if self.over.is_empty() {
                self.over = timeout(STILL, self.body.next()).await.map_err(|_| End::Slow)?.ok_or(End::Cut)?;
                self.left = self.left.checked_sub(self.over.len() as u64).ok_or(End::Cut)?;
            }
            if let Some(piece) = self.gather.take(&mut self.over) {
                return Ok(piece);
            }
            if self.is_last() {
                return Ok(self.gather.rest());
            }
        }
    }

    /// Whether nothing comes any more but what is here.
    fn is_last(&self) -> bool {
        self.left == 0 && self.over.is_empty()
    }
}

/// No place is free before `until`.
fn no_place(until: u64) -> Refused {
    Refused { until: Some(until), ..no(Code::Busy) }
}

impl Service {
    /// Announces an upload and keeps a place for it.
    pub(super) async fn files(&self, caller: &Caller, body: Held) -> Result<Held, Refused> {
        let (asked, _body) = self.read::<UploadRequest>(body).await?;
        let file = asked.check().map_err(no)?;
        // A name is a text too: it is shown, recorded and logged.
        let name = file.name.clone();
        let found = self.0.cpu.run(move || find_secret(&name)).await.ok_or_else(|| no(Code::StoreFault))?;
        if let Some(what) = found {
            return Err(secret("A file's name", what));
        }
        // Before the day's sum: who has to come again pays nothing for it.
        let place = self.0.transfers.take_kept(&caller.name).map_err(no_place)?;
        let now = self.now();
        if !self.0.store.day(&caller.name, file.size.max(FILE_DAY_MIN), now).await.map_err(at_fault)? {
            return Err(Refused { until: Some((now / 86_400 + 1) * 86_400), ..no(Code::FilesUsedUp) });
        }
        let upload = uuid::Uuid::now_v7().to_string();
        self.0.store.announce(&caller.name, &upload, file, now).await.map_err(at_fault)?;
        self.wrote();
        place.keep();
        self.json(caller, &Uploads { uploads: vec![Upload { upload, expires_at: now + UPLOAD_S }] }).await
    }

    /// Takes the bytes of an upload.
    pub(super) async fn take_in(&self, caller: &Caller, upload: uuid::Uuid, body: Arriving) -> Result<Held, Refused> {
        let _place = self.0.transfers.take_kept(&caller.name).map_err(no_place)?;
        let upload = upload.to_string();
        let file = self.0.store.expected(&caller.name, &upload, self.now()).await.map_err(at_fault)?;
        let file = file.filter(|file| file.size == body.size).ok_or_else(|| no(Code::FileMissing))?;
        let mut line = Line::new(self, json!({"way": "in", "name": caller.name, "upload": upload}));
        let key = record::upload_key(&caller.name, &upload);
        let by = Instant::now() + Duration::from_secs(transfer_s(file.size));
        match timeout_at(by, self.bring(&key, &file, body, &mut line)).await {
            Ok(brought) => brought?,
            Err(_) => return Err(line.ends(End::Slow, no(Code::StoreFault))),
        }
        self.0.record.wrote();
        self.0.store.arrived(&caller.name, &upload, &file).await.map_err(|fault| line.ends(End::Store, at_fault(fault)))?;
        self.wrote();
        line.end = End::Done;
        self.json(caller, &Uploaded { upload }).await
    }

    /// Brings a file into the bucket, piece by piece, and searches it on the way if it is a text.
    async fn bring(&self, key: &str, file: &FileToUpload, body: Arriving, line: &mut Line) -> Result<(), Refused> {
        let mut to = Some(self.0.bucket.upload(key, file.size, &file.sha256).await.map_err(|fault| line.ends(End::Store, at_fault(fault)))?);
        let mut said = None;
        let mut pieces = Pieces { body, over: Bytes::new(), gather: Gather::default(), left: file.size };
        let mut scan = None;
        loop {
            // Whoever went away hears nothing of it.
            let piece = pieces.next().await.map_err(|end| line.ends(end, no(if end == End::Cut { Code::BadRequest } else { Code::StoreFault })))?;
            if line.bytes == 0 && is_text(&piece) {
                scan = Some(FileScan::new());
            }
            line.bytes += piece.len() as u64;
            let last = pieces.is_last();
            if let Some(mut looking) = scan.take() {
                let part = piece.clone();
                let look = move || match looking.piece(&part) {
                    None if last => (looking.finish(), None),
                    found => (found, Some(looking)),
                };
                let (found, rest) = self.0.cpu.run(look).await.ok_or_else(|| line.ends(End::Store, no(Code::StoreFault)))?;
                if let Some(what) = found {
                    return Err(line.ends(End::Secret, secret("The file", what)));
                }
                scan = rest;
            }
            // Without `to` S3 has given its answer. The caller sends the rest first, and hears it then.
            if let Some(mut way) = to.take() {
                match timeout(STILL, way.piece(piece)).await {
                    Ok(true) if !last => to = Some(way),
                    // What S3 has under this key already was searched when it came.
                    Ok(_) => (said, scan) = (Some(self.word(way, key, file, line).await?), None),
                    Err(_) => return Err(line.ends(End::Store, at_fault(Fault::Unavailable))),
                }
            }
            if last {
                break;
            }
        }
        match said {
            Some(true) => Ok(()),
            _ => Err(line.ends(End::Store, no(Code::FileMissing))),
        }
    }

    /// Whether S3 has the file now.
    async fn word(&self, way: stream::Upload, key: &str, file: &FileToUpload, line: &mut Line) -> Result<bool, Refused> {
        let word = timeout(STILL, self.0.bucket.uploaded(way, key, &file.sha256)).await.unwrap_or(Err(Fault::Unavailable));
        word.map_err(|fault| line.ends(End::Store, at_fault(fault)))
    }

    /// Gives the bytes of a file. S3 has begun to give them before the caller hears that they come. `cut` ends the caller's
    /// connection: when S3 breaks off, when the caller takes too long, and when the owner does not let it have the rest.
    pub(super) async fn give_out(&self, caller: &Caller, number: u64, k: u32, cut: CancellationToken) -> Result<Leaving, Refused> {
        let place = self.0.transfers.take(&caller.name).map_err(no_place)?;
        let (entry, file) = {
            let (entry, body, _held) = self.open_message(caller, number).await?;
            let at = usize::try_from(k).ok().and_then(|k| k.checked_sub(1));
            (entry, at.and_then(|at| body.files.into_iter().nth(at)).ok_or_else(|| no(Code::NoSuchMessage))?)
        };
        let headers = vec![(FILE_HEADER, FileInfo { index: k, name: file.name, size: file.size, sha256: file.sha256 }.to_header())];
        let mut line = Line::new(self, json!({"way": "out", "name": caller.name, "id": entry.id, "number": number, "file": k}));
        let by = Instant::now() + Duration::from_secs(transfer_s(file.size));
        let from = timeout(STILL, self.0.bucket.download(&file.key, &file.version, file.size)).await.unwrap_or(Err(Fault::Unavailable));
        let from = from.map_err(|fault| line.ends(End::Store, at_fault(fault)))?;
        // Not in the queue: whoever asks for files again and again would push the others' entries out of it.
        let step = self.0.record.write(record::fetched(&caller.name, &entry, k, self.now())).await;
        step.map_err(|fault| line.ends(End::Store, at_fault(fault)))?;
        self.log("fetched", json!({"id": entry.id, "name": caller.name, "number": number, "file": k}));
        let ((to, next), (there, gone)) = (mpsc::channel(1), mpsc::channel(1));
        let moved = Arc::new(Moved::new());
        let caller = caller.clone();
        tokio::spawn(Moving { from, left: file.size, to, moved: Arc::clone(&moved), gone, by, cut, line, caller, _place: place }.run());
        Ok(Leaving { size: file.size, headers, next, moved, there })
    }
}

/// A file on its way out. It runs beside the caller's connection, which looks at nothing while its socket takes nothing.
struct Moving {
    from: stream::Download,
    left: u64,
    to: mpsc::Sender<Bytes>,
    moved: Arc<Moved>,
    /// Ends when the caller's connection has nothing of the file any more: all has left, or it has ended.
    gone: mpsc::Receiver<Infallible>,
    by: Instant,
    cut: CancellationToken,
    line: Line,
    caller: Caller,
    _place: Place,
}

impl Moving {
    async fn run(mut self) {
        let size = self.left;
        let end = tokio::select! {
            biased;
            _ = self.gone.recv() => if self.moved.bytes() == size { End::Done } else { End::Cut },
            end = give(&mut self.from, &mut self.left, &self.to, &self.moved) => end,
            () = sleep_until(self.by) => End::Slow,
            () = taken_back(&self.line.service, &self.caller) => End::Owner,
        };
        if matches!(end, End::Store | End::Slow | End::Owner) {
            self.cut.cancel();
            // Its memory is free with the connection, and its place after that.
            self.gone.recv().await;
        }
        (self.line.end, self.line.bytes) = (end, self.moved.bytes());
    }
}

/// Ends when the owner does not let this caller have any more. A large file is hours on its way.
async fn taken_back(service: &Service, caller: &Caller) {
    while service.stands(caller) {
        sleep(LOOK).await;
    }
}

/// Moves pieces until something is wrong: that all has left is seen elsewhere.
async fn give(from: &mut stream::Download, left: &mut u64, to: &mpsc::Sender<Bytes>, moved: &Moved) -> End {
    let mut gather = Gather::default();
    while *left > 0 {
        let Ok(Ok(Some(mut bytes))) = timeout(STILL, from.next()).await else { return End::Store };
        *left = left.saturating_sub(bytes.len() as u64);
        moved.touch();
        while !bytes.is_empty() {
            let mut piece = gather.take(&mut bytes);
            if piece.is_none() && *left == 0 {
                piece = Some(gather.rest());
            }
            let Some(piece) = piece else { break };
            tokio::select! {
                // Without a receiver the connection is at its end, and `gone` says so.
                _ = to.send(piece) => {}
                () = moved.still(STILL) => return End::Slow,
            }
        }
    }
    moved.still(STILL).await;
    End::Slow
}
