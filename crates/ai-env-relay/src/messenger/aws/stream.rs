//! A file on its way into the bucket or out of it. Each has a connection of its own, which is closed at its end and is none
//! of [`CONNS_MAX`](super::CONNS_MAX): a slow file keeps no message waiting. No more of a file is here than a few pieces,
//! and what the kernel holds of it has a limit too. Nothing is repeated here, because the pieces are gone: whoever moves the
//! file begins again.

use std::future::Future;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use ai_env_messenger::limits::PIECE;
use base64::prelude::{Engine, BASE64_STANDARD};
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use tokio::sync::mpsc;

use super::s3::{ask, element, encode, header, passing, path, refusal, ANSWER_MAX};
use super::{data, whole, Ask, Aws, Conn, Fault, Host, Reply, Service, BUFFER, CONN_MEMORY};

/// Pieces between who moves a file and its connection.
const WAITING: usize = 2;
/// What the kernel may hold of a connection in each direction. Linux doubles it, for its own accounts.
const SOCKET: u32 = 131_072;
/// What one transfer holds: its connection to S3, a piece in the hand of who moves it, those that wait, and one that the
/// connection has taken beside its buffer. On the way out that buffer can grow to two pieces, and TLS has nothing to send.
pub const MEMORY: usize = CONN_MEMORY + (WAITING + 2) * PIECE;
/// What the kernel holds of it.
pub const SOCKETS: usize = 2 * 2 * SOCKET as usize;

const _: () = assert!(PIECE == BUFFER);

/// What to write.
pub struct PutAsk<'a> {
    /// The bucket, of the client's region.
    pub bucket: &'a str,
    /// The key.
    pub key: &'a str,
    /// The header with the condition, as `if-none-match: *` for a key that must have nothing yet. None: in any case.
    pub condition: Option<(&'static str, &'a str)>,
    /// Further headers.
    pub headers: Vec<(&'static str, String)>,
    /// The bytes.
    pub size: u64,
    /// Their SHA-256 in hex. S3 takes no others.
    pub sha256: &'a str,
}

/// What to read.
pub struct GetAsk<'a> {
    /// The bucket, of the client's region.
    pub bucket: &'a str,
    /// The key.
    pub key: &'a str,
    /// Which version. None: the newest.
    pub version: Option<&'a str>,
    /// The header with the condition. Where it does not hold, S3 refuses.
    pub condition: Option<(&'static str, &'a str)>,
    /// Further headers.
    pub headers: Vec<(&'static str, String)>,
}

/// What S3 calls the bytes of an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// Its ETag, with the quotes.
    pub etag: Option<String>,
    /// Its version, in a bucket that keeps versions.
    pub version: Option<String>,
}

impl Stored {
    fn of(headers: &HeaderMap) -> Stored {
        let text = |name| header(headers, name).map(str::to_string);
        Stored { etag: text("etag"), version: text("x-amz-version-id") }
    }
}

/// What S3 says of a file that it has got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// It is there now.
    There(Stored),
    /// The condition does not hold: nothing was changed.
    Unmet,
    /// These were other bytes than the announced ones: nothing was changed.
    Other,
}

/// A file on its way into the bucket. Dropped before [`Upload::end`], it leaves nothing there.
pub struct Upload {
    pieces: mpsc::Sender<Bytes>,
    answer: Pin<Box<dyn Future<Output = Result<Response<Incoming>, hyper::Error>> + Send>>,
    /// The answer, if it came before the last piece.
    early: Option<Result<Response<Incoming>, hyper::Error>>,
    _conn: Conn<Feed>,
}

/// A file on its way out of the bucket.
pub struct Download {
    /// How many bytes come.
    pub size: u64,
    /// What they are called.
    pub stored: Stored,
    body: Incoming,
    _conn: Conn,
}

impl Aws {
    /// Begins to write an object.
    pub async fn upload(&self, put: PutAsk<'_>) -> Result<Upload, Fault> {
        let hash = hex::decode(put.sha256).ok().filter(|hash| hash.len() == 32).ok_or_else(|| Fault::Refused("NotAHash".into()))?;
        let mut ask = ask(Method::PUT, path(put.key));
        ask.headers = put.headers;
        ask.headers.extend(put.condition.map(|(name, value)| (name, value.to_string())));
        ask.headers.push(("x-amz-checksum-sha256", BASE64_STANDARD.encode(hash)));
        ask.hash = put.sha256.into();
        let (pieces, rest) = mpsc::channel(WAITING);
        let (conn, answer) = self.begin(put.bucket, &ask, put.size, Feed { pieces: rest, left: put.size }).await?;
        Ok(Upload { pieces, answer, early: None, _conn: conn })
    }

    /// Begins to read an object.
    pub async fn download(&self, get: GetAsk<'_>) -> Result<Download, Fault> {
        let version = get.version.map_or_else(String::new, |version| format!("?versionId={}", encode(version)));
        let mut ask = ask(Method::GET, format!("{}{version}", path(get.key)));
        ask.headers = get.headers;
        ask.headers.extend(get.condition.map(|(name, value)| (name, value.to_string())));
        let (conn, answer) = self.begin(get.bucket, &ask, 0, Full::new(Bytes::new())).await?;
        let answer = answer.await.map_err(|_| Fault::Unavailable)?;
        if !answer.status().is_success() {
            return Err(fault(&reply(answer).await?));
        }
        let size = header(answer.headers(), "content-length").and_then(|n| n.parse().ok()).ok_or(Fault::Malformed)?;
        Ok(Download { size, stored: Stored::of(answer.headers()), body: answer.into_body(), _conn: conn })
    }

    /// Signs `ask` and sends its head on a new connection.
    #[allow(clippy::type_complexity)]
    async fn begin<B>(&self, bucket: &str, ask: &Ask, size: u64, body: B) -> Result<(Conn<B>, Pin<Box<dyn Future<Output = Result<Response<Incoming>, hyper::Error>> + Send>>), Fault>
    where
        B: Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let access = self.inner.access()?;
        let host = Host::of_bucket(bucket, &self.inner.place.region).map_err(|_| Fault::Refused("NotABucket".into()))?;
        let request = self.inner.signed(&host, ask, size, body, &access)?;
        let mut conn = self.inner.fresh(Service::S3, &host, &access, Some(SOCKET)).await?;
        let answer = Box::pin(conn.send.send_request(request));
        Ok((conn, answer))
    }
}

impl Upload {
    /// Gives the next piece and waits while S3 is behind. False: S3 has given its answer already, or has gone, and wants no
    /// more; [`Upload::end`] says what it was.
    pub async fn piece(&mut self, piece: Bytes) -> bool {
        if self.early.is_some() {
            return false;
        }
        tokio::select! {
            biased;
            answer = &mut self.answer => {
                self.early = Some(answer);
                false
            }
            room = self.pieces.reserve() => match room {
                Ok(room) => {
                    room.send(piece);
                    true
                }
                Err(_) => false,
            },
        }
    }

    /// S3's word on the file, after the last piece or after an early answer.
    pub async fn end(self) -> Result<Sent, Fault> {
        let answer = match self.early {
            Some(answer) => answer,
            None => self.answer.await,
        };
        let reply = reply(answer.map_err(|_| Fault::Unavailable)?).await?;
        match reply.status {
            StatusCode::OK => Ok(Sent::There(Stored::of(&reply.headers))),
            StatusCode::PRECONDITION_FAILED => Ok(Sent::Unmet),
            _ if matches!(element(&reply, "Code"), Some("BadDigest" | "XAmzContentSHA256Mismatch")) => Ok(Sent::Other),
            _ => Err(fault(&reply)),
        }
    }
}

impl Download {
    /// The next bytes; None after the last. An object that ends early is a fault.
    pub async fn next(&mut self) -> Result<Option<Bytes>, Fault> {
        data(&mut self.body).await
    }
}

/// A refusal, or a fault of the service that can pass.
fn fault(reply: &Reply) -> Fault {
    if passing(reply).is_some() { Fault::Unavailable } else { refusal(reply) }
}

/// A short answer, whole.
async fn reply(answer: Response<Incoming>) -> Result<Reply, Fault> {
    let (head, body) = answer.into_parts();
    Ok(Reply { status: head.status, headers: head.headers, body: whole(body, ANSWER_MAX).await?, doubtful: false })
}

/// Gathers bytes into pieces of [`PIECE`], each with memory of its own: a few bytes would else hold the large buffer that
/// they came in.
#[derive(Default)]
pub struct Gather {
    piece: BytesMut,
}

impl Gather {
    /// Takes the first of `bytes`, up to a full piece, which it then gives.
    pub fn take(&mut self, bytes: &mut Bytes) -> Option<Bytes> {
        if self.piece.capacity() == 0 {
            self.piece = BytesMut::with_capacity(PIECE);
        }
        let some = bytes.split_to(bytes.len().min(PIECE - self.piece.len()));
        self.piece.extend_from_slice(&some);
        if self.piece.len() < PIECE { None } else { Some(self.rest()) }
    }

    /// What is there of a piece that is not full.
    pub fn rest(&mut self) -> Bytes {
        std::mem::take(&mut self.piece).freeze()
    }
}

/// The body of an upload: the pieces as they come.
struct Feed {
    pieces: mpsc::Receiver<Bytes>,
    left: u64,
}

/// An upload that was given up. Its connection ends without the last byte, and S3 keeps nothing.
#[derive(Debug, thiserror::Error)]
#[error("the upload was given up")]
struct GivenUp;

impl Body for Feed {
    type Data = Bytes;
    type Error = GivenUp;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, GivenUp>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        Poll::Ready(Some(match ready!(self.pieces.poll_recv(cx)) {
            Some(piece) => {
                self.left = self.left.saturating_sub(piece.len() as u64);
                Ok(Frame::data(piece))
            }
            None => Err(GivenUp),
        }))
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

#[cfg(test)]
mod tests {
    use super::super::script::{self, s3_error, say, settle, until, Say, Script, Tls, BUCKET, OTHER_BUCKET, OTHER_HOST, REGION, TABLE};
    use super::super::{sha256, Place};
    use super::*;
    use crate::serve::Clock;
    use std::sync::Arc;
    use tokio::io::AsyncReadExt;

    fn hex_hash(bytes: &[u8]) -> String {
        hex::encode(sha256(bytes))
    }

    fn there() -> Say {
        Say::Answer(200, vec![("x-amz-version-id", "v1".into())], vec![])
    }

    #[tokio::test]
    async fn a_file_has_a_connection_of_its_own_and_only_one() {
        let file: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        let sent = file.clone();
        let script = Script::new(move |_, heard| if heard.method == "PUT" { there() } else { say(200, sent.clone()) }).await;
        let bucket = script.aws.bucket();
        let mut upload = bucket.upload("upload/a b/1", file.len() as u64, &hex_hash(&file)).await.unwrap();
        for piece in file.chunks(PIECE) {
            assert!(upload.piece(Bytes::copy_from_slice(piece)).await);
        }
        assert_eq!(script.aws.inner.turns.available_permits(), 4, "it takes no turn of the messages");
        assert_eq!(bucket.uploaded(upload, "upload/a b/1", &hex_hash(&file)).await, Ok(true));
        until("the end of its connection", || script.open() == 0).await;
        let mut download = bucket.download("record/x/file-1", "v+1", file.len() as u64).await.unwrap();
        let mut bytes = Vec::new();
        while let Some(piece) = download.next().await.unwrap() {
            assert!((1..=2 * PIECE).contains(&piece.len()), "{}", piece.len());
            bytes.extend_from_slice(&piece);
        }
        assert!(bytes == file);
        assert_eq!(script.open(), 1);
        drop(download);
        until("the end of its connection", || script.open() == 0).await;
        assert_eq!(script.conns(), 2);
        let heard = script.heard();
        assert_eq!((heard[0].method.as_str(), heard[0].target.as_str()), ("PUT", "/upload/a%20b/1"));
        assert_eq!((heard[1].method.as_str(), heard[1].target.as_str()), ("GET", "/record/x/file-1?versionId=v%2B1"));
        for (name, value) in [
            ("content-length", "200000".to_string()),
            ("if-none-match", "*".into()),
            ("x-amz-content-sha256", hex_hash(&file)),
            ("x-amz-checksum-sha256", BASE64_STANDARD.encode(sha256(&file))),
            ("content-type", "application/octet-stream".into()),
        ] {
            assert_eq!(heard[0].headers[name], value, "{name}");
        }
        assert!(heard[0].body == file);
    }

    /// Nothing here is the messenger's: whoever moves something names the bucket, the condition and what it is.
    #[tokio::test]
    async fn any_bucket_takes_and_gives_on_any_condition() {
        let named = || vec![("etag", "\"e-2\"".to_string()), ("x-amz-version-id", "v2".into())];
        let script = Script::with(Tls { names: vec![OTHER_HOST], ..Tls::default() }, move |n, _| match n {
            0 => Say::Answer(200, named(), vec![]),
            1 => s3_error(412, "PreconditionFailed"),
            2 => Say::Answer(200, vec![], vec![]),
            3 => Say::Answer(206, named(), b"ell".to_vec()),
            _ => s3_error(412, "PreconditionFailed"),
        })
        .await;
        let put = |bucket, condition, headers| PutAsk { bucket, key: "a/b", condition, headers, size: 5, sha256: "" };
        let hash = hex_hash(b"hello");
        let sent = async |ask: PutAsk<'_>| {
            let mut upload = script.aws.upload(PutAsk { sha256: &hash, ..ask }).await?;
            upload.piece(Bytes::from_static(b"hello")).await;
            upload.end().await
        };
        let stored = Stored { etag: Some("\"e-2\"".into()), version: Some("v2".into()) };
        let kind = || vec![("content-type", "text/plain".to_string())];
        assert_eq!(sent(put(OTHER_BUCKET, Some(("if-match", "\"e-1\"")), kind())).await, Ok(Sent::There(stored.clone())));
        assert_eq!(sent(put(OTHER_BUCKET, Some(("if-none-match", "*")), kind())).await, Ok(Sent::Unmet));
        assert_eq!(sent(put(OTHER_BUCKET, None, vec![])).await, Ok(Sent::There(Stored { etag: None, version: None })));
        let get = |condition| GetAsk { bucket: OTHER_BUCKET, key: "a/b", version: None, condition, headers: vec![("range", "bytes=1-3".to_string())] };
        let mut download = script.aws.download(get(None)).await.unwrap();
        assert_eq!((download.size, &download.stored), (3, &stored));
        assert_eq!(download.next().await, Ok(Some(Bytes::from_static(b"ell"))));
        assert_eq!(download.next().await, Ok(None));
        assert_eq!(script.aws.download(get(Some(("if-match", "\"e-1\"")))).await.err(), Some(Fault::Refused("PreconditionFailed".into())));
        let heard = script.heard();
        assert_eq!(heard.iter().map(|h| h.target.as_str()).collect::<Vec<_>>(), ["/a/b"; 5], "one request each");
        let header = |n: usize, name: &str| heard[n].headers.get(name).cloned();
        assert!((0..5).all(|n| header(n, "host").as_deref() == Some(OTHER_HOST)));
        assert_eq!((header(0, "if-match").as_deref(), header(0, "content-type").as_deref()), (Some("\"e-1\""), Some("text/plain")));
        assert_eq!((header(2, "if-match"), header(2, "if-none-match"), header(2, "content-type")), (None, None, None));
        assert_eq!((header(3, "range").as_deref(), header(4, "if-match").as_deref()), (Some("bytes=1-3"), Some("\"e-1\"")));
        for name in ["", "a.b", "Beta", "beta/x"] {
            assert_eq!(sent(put(name, None, vec![])).await, Err(Fault::Refused("NotABucket".into())), "{name:?}");
        }
        assert_eq!(script.conns(), 5);
    }

    #[tokio::test]
    async fn what_is_no_hash_is_not_sent() {
        let script = Script::new(|_, _| there()).await;
        for hash in ["", "0a", &BASE64_STANDARD.encode(sha256(b"hello")), &hex_hash(b"hello")[2..]] {
            assert_eq!(script.aws.bucket().upload("k", 5, hash).await.err(), Some(Fault::Refused("NotAHash".into())));
        }
        assert_eq!(script.conns(), 0);
    }

    /// An S3 that takes nothing: what is here of the file stays small, and giving up leaves half a request there.
    #[tokio::test]
    async fn a_file_waits_while_s3_is_behind() {
        let deaf = tokio::net::TcpSocket::new_v4().unwrap();
        deaf.set_recv_buffer_size(16_384).unwrap();
        deaf.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let deaf = deaf.listen(1).unwrap();
        let script = Script::new(|_, _| there()).await;
        let place = Place { region: REGION.into(), table: TABLE.into(), bucket: BUCKET.into(), file: script.dir.path().join("aws.json") };
        let aws = Aws::trusting(place, Arc::clone(&script.clock) as Arc<dyn Clock>, script::roots(), deaf.local_addr().unwrap().port()).unwrap();
        aws.refresh().unwrap();
        let begin = tokio::spawn(async move { aws.bucket().upload("k", 1_000 * PIECE as u64, &hex_hash(b"")).await });
        let mut s3 = script::acceptor(&Tls::default()).accept(deaf.accept().await.unwrap().0).await.unwrap();
        let mut upload = begin.await.unwrap().unwrap();
        let mut taken = 0;
        loop {
            let given = tokio::time::timeout(std::time::Duration::from_millis(500), upload.piece(vec![b'x'; PIECE].into())).await;
            if given.is_err() {
                break;
            }
            taken += 1;
            assert!(taken <= 24, "it holds more than its pieces and the kernel's buffers");
        }
        assert!(taken > WAITING);
        drop(upload);
        settle().await;
        let mut got = Vec::new();
        let _ = s3.read_to_end(&mut got).await;
        assert!(got.starts_with(b"PUT /k HTTP/1.1\r\n") && got.len() <= (taken + 1) * PIECE, "{} bytes of {taken} pieces", got.len());
    }

    #[test]
    fn pieces_are_full_but_the_last_and_have_their_own_memory() {
        let mut gather = Gather::default();
        let mut large: Bytes = vec![1; PIECE + 10].into();
        assert_eq!(gather.take(&mut Bytes::from_static(b"ab")), None);
        let piece = gather.take(&mut large).unwrap();
        assert_eq!((piece.len(), &piece[..3], large.len()), (PIECE, &b"ab\x01"[..], 12));
        assert_eq!(gather.take(&mut large), None);
        assert_eq!((gather.rest().len(), gather.rest().len(), large.len()), (12, 0, 0));
        assert_eq!(gather.take(&mut vec![2; PIECE].into()).unwrap().len(), PIECE);
        assert_eq!(gather.rest().len(), 0);
    }

    /// The terms of the contract: a connection, and four pieces.
    #[test]
    fn what_a_transfer_holds() {
        assert_eq!((MEMORY, SOCKETS), (196_608 + 4 * 65_536, 524_288));
    }
}
