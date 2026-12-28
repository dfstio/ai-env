//! The bucket: puts that never replace, reads in pieces, copies inside it, and the links that agents move files with.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use aws_sigv4::http_request::SignableBody;
use base64::prelude::{Engine, BASE64_STANDARD};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use tokio::time::timeout;

use super::{aside, data, refused, sha256, Ask, Fault, Inner, Passing, Reply, Rest, Service, SMALL};

/// One try of a copy, which S3 makes before it answers.
const COPY: Duration = Duration::from_secs(60);
/// The longest answer that is not an object: S3's XML.
const ANSWER_MAX: usize = 65_536;
/// The largest piece of an object.
const PIECE: usize = 65_536;
/// What an agent's file is, whatever it says itself.
const NO_TYPE: &str = "application/octet-stream";

/// The bucket.
#[derive(Clone)]
pub struct Bucket {
    inner: Arc<Inner>,
}

/// What became of a write under a key that nobody may write twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    /// It is there now.
    Written,
    /// It was there already with the same bytes, as after an answer that was lost.
    Same,
    /// Something else is there. Nothing was changed.
    Other,
}

/// What an object is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Bytes.
    pub size: u64,
    /// SHA-256 in lower-case hex, as S3 checked it at the upload.
    pub sha256: Option<String>,
    /// Its version, which names these bytes for ever.
    pub version: String,
}

/// An object's bytes, piece by piece. Until the last one, or until it is dropped, it holds one of the few connections.
pub struct Pieces {
    inner: Arc<Inner>,
    /// None after the last byte, and after a fault.
    rest: Option<Rest>,
    /// Bytes that are still to come.
    left: u64,
    /// Bytes that came and were not given out.
    held: Bytes,
}

impl Pieces {
    /// The next piece, at most 64 KiB; None after the last one. An object that ends early is a fault. After a fault, and
    /// after a call of this that was dropped, there is nothing but faults.
    pub async fn next(&mut self) -> Result<Option<Bytes>, Fault> {
        if self.held.is_empty() {
            if self.left == 0 {
                return Ok(None);
            }
            let mut rest = self.rest.take().ok_or(Fault::Unavailable)?;
            let came = timeout(SMALL, data(&mut rest.body)).await.map_err(|_| Fault::Unavailable)??.ok_or(Fault::Unavailable)?;
            self.left = self.left.checked_sub(came.len() as u64).ok_or(Fault::Malformed)?;
            self.held = came;
            self.keep(rest);
        }
        Ok(Some(self.held.split_to(self.held.len().min(PIECE))))
    }

    /// Keeps the body for the next piece, or after the last byte the connection for the next call.
    fn keep(&mut self, rest: Rest) {
        if self.left > 0 {
            self.rest = Some(rest);
        } else {
            self.inner.keep(Service::S3, rest.conn);
        }
    }
}

/// A link: a key for one object, for a few minutes. It belongs in no log and no error text.
#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    /// Where to.
    pub url: String,
    /// The headers that the signature holds.
    pub headers: BTreeMap<String, String>,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Link")
    }
}

impl Bucket {
    pub(super) fn new(inner: Arc<Inner>) -> Bucket {
        Bucket { inner }
    }

    /// Writes `bytes` under a key that has nothing yet, with their SHA-256.
    pub async fn put(&self, key: &str, bytes: Bytes, content_type: &'static str) -> Result<Put, Fault> {
        let body = bytes.clone();
        let hash = aside(bytes.len(), move || sha256(&body)).await?;
        let mut ask = ask(Method::PUT, path(key));
        ask.headers = vec![("content-type", content_type.into()), ("if-none-match", "*".into()), ("x-amz-checksum-sha256", BASE64_STANDARD.encode(hash))];
        ask.hash = hex::encode(hash);
        ask.body = bytes;
        let reply = self.inner.call(&ask).await?;
        match reply.status {
            StatusCode::OK => version(&reply).map(|_| Put::Written),
            StatusCode::PRECONDITION_FAILED => Ok(self.present(key, &ask.hash).await?.0),
            _ => Err(refusal(&reply)),
        }
    }

    /// What is under `key`, its newest version. None when there is nothing, which S3 tells this role as "forbidden".
    pub async fn head(&self, key: &str) -> Result<Option<Head>, Fault> {
        let mut ask = ask(Method::HEAD, path(key));
        ask.headers = vec![("x-amz-checksum-mode", "ENABLED".into())];
        let reply = self.inner.call(&ask).await?;
        match reply.status {
            StatusCode::OK => {
                let size = header(&reply.headers, "content-length").and_then(|n| n.parse().ok()).ok_or(Fault::Malformed)?;
                let sha256 = header(&reply.headers, "x-amz-checksum-sha256").and_then(hex_of);
                Ok(Some(Head { size, sha256, version: version(&reply)? }))
            }
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => Ok(None),
            _ => Err(refusal(&reply)),
        }
    }

    /// The bytes of one version: all, or the first `most`. Before the first piece the call repeats as any other, after it
    /// it does not.
    pub async fn read(&self, key: &str, version: &str, most: Option<u64>) -> Result<Pieces, Fault> {
        let mut pieces = Pieces { inner: Arc::clone(&self.inner), rest: None, left: 0, held: Bytes::new() };
        let mut ask = ask(Method::GET, format!("{}?versionId={}", path(key), encode(version)));
        ask.pieces = true;
        match most {
            Some(0) => return Ok(pieces),
            Some(most) => ask.headers = vec![("range", format!("bytes=0-{}", most - 1))],
            None => {}
        }
        let mut reply = self.inner.call(&ask).await?;
        if let Some(rest) = reply.rest.take() {
            pieces.left = header(&reply.headers, "content-length").and_then(|n| n.parse().ok()).ok_or(Fault::Malformed)?;
            if most.is_some_and(|most| pieces.left > most) {
                return Err(Fault::Malformed);
            }
            pieces.keep(rest);
            return Ok(pieces);
        }
        match reply.status {
            // The first bytes of an object that has none.
            StatusCode::RANGE_NOT_SATISFIABLE if most.is_some() => Ok(pieces),
            _ => Err(refusal(&reply)),
        }
    }

    /// Copies one version of `from` to `to`, inside S3. `sha256` is what it has; the answer holds the copy's version.
    pub async fn copy(&self, from: &str, version: &str, to: &str, sha256: &str) -> Result<(Put, String), Fault> {
        let mut ask = ask(Method::PUT, path(to));
        ask.headers = vec![
            ("content-type", NO_TYPE.into()),
            ("if-none-match", "*".into()),
            ("x-amz-checksum-algorithm", "SHA256".into()),
            ("x-amz-copy-source", format!("{}{}?versionId={}", self.inner.place.bucket, path(from), encode(version))),
            // The copy takes nothing over from the upload but its bytes, so the role needs no right to tags or annotations.
            ("x-amz-metadata-directive", "REPLACE".into()),
            ("x-amz-tagging-directive", "REPLACE".into()),
            ("x-amz-object-annotation-directive", "EXCLUDE".into()),
        ];
        ask.within = COPY;
        let reply = self.inner.call(&ask).await?;
        match reply.status {
            StatusCode::OK => {
                let found = element(&reply, "ChecksumSHA256").and_then(hex_of).ok_or(Fault::Malformed)?;
                let put = if found == sha256 { Put::Written } else { Put::Other };
                Ok((put, self::version(&reply)?))
            }
            StatusCode::PRECONDITION_FAILED => self.present(to, sha256).await,
            _ => Err(refusal(&reply)),
        }
    }

    /// A link that takes exactly these bytes, once, for `seconds`.
    pub fn upload_link(&self, key: &str, size: u64, sha256: &str, seconds: u64) -> Result<Link, Fault> {
        let hash = hex::decode(sha256).ok().filter(|hash| hash.len() == 32).ok_or_else(|| refused("NotAHash"))?;
        let headers = [("content-length", size.to_string()), ("if-none-match", "*".into()), ("x-amz-checksum-sha256", BASE64_STANDARD.encode(hash))];
        self.link("PUT", key, &[], headers.map(|(name, value)| (name.to_string(), value)).into(), seconds)
    }

    /// A link that gives this version as a download without a type, for `seconds`.
    pub fn download_link(&self, key: &str, version: &str, seconds: u64) -> Result<Link, Fault> {
        let query = [("versionId", version), ("response-content-disposition", "attachment"), ("response-content-type", NO_TYPE)];
        self.link("GET", key, &query, BTreeMap::new(), seconds)
    }

    fn link(&self, method: &str, key: &str, query: &[(&str, &str)], headers: BTreeMap<String, String>, seconds: u64) -> Result<Link, Fault> {
        let access = self.inner.access()?;
        let mut url = format!("https://{}{}", self.inner.s3.name, path(key));
        let mut next = '?';
        let mut add = |url: &mut String, name: &str, value: &str| {
            url.push(next);
            url.push_str(&format!("{}={}", encode(name), encode(value)));
            next = '&';
        };
        for (name, value) in query {
            add(&mut url, name, value);
        }
        let signed: Vec<(&str, &str)> = headers.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
        let life = Some(Duration::from_secs(seconds));
        let signature = self.inner.sign(Service::S3, method, &url, &signed, SignableBody::UnsignedPayload, &access, life)?;
        for (name, value) in signature.params() {
            add(&mut url, name, value);
        }
        Ok(Link { url, headers })
    }

    /// What is under a key that was not free: the same bytes or others, and its version.
    async fn present(&self, key: &str, sha256: &str) -> Result<(Put, String), Fault> {
        let head = self.head(key).await?.ok_or(Fault::Unavailable)?;
        let same = head.sha256.as_deref() == Some(sha256);
        Ok((if same { Put::Same } else { Put::Other }, head.version))
    }
}

/// A request without headers and body, with the limits of most.
fn ask(method: Method, target: String) -> Ask {
    let hash = hex::encode(sha256(&[]));
    Ask { service: Service::S3, method, target, headers: Vec::new(), body: Bytes::new(), hash, within: SMALL, most: ANSWER_MAX, pieces: false, passing }
}

/// Whether an answer tells of something that can pass.
fn passing(reply: &Reply) -> Option<Passing> {
    if reply.status.is_server_error() {
        return Some(Passing::Doubtful);
    }
    let code = element(reply, "Code");
    if reply.status == StatusCode::OK {
        // S3 begins the answer to a copy before the copy is made, so a fault of the copy comes with a good status.
        return code.map(|_| Passing::Doubtful);
    }
    matches!(code, Some("ConditionalRequestConflict" | "SlowDown" | "RequestTimeout")).then_some(Passing::Undone)
}

/// The refusal in an answer. One to HEAD has no body, so there its status gives the name.
fn refusal(reply: &Reply) -> Fault {
    match element(reply, "Code") {
        Some(code) => refused(code),
        None => refused(&reply.status.canonical_reason().unwrap_or_default().replace(' ', "")),
    }
}

/// The text of the first element of this name in an answer's XML.
fn element<'a>(reply: &'a Reply, name: &str) -> Option<&'a str> {
    let xml = std::str::from_utf8(&reply.body).ok()?;
    let (_, after) = xml.split_once(&format!("<{name}>"))?;
    Some(after.split_once("</")?.0)
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// The version in an answer. A bucket that keeps versions always names one.
fn version(reply: &Reply) -> Result<String, Fault> {
    header(&reply.headers, "x-amz-version-id").map(str::to_string).ok_or(Fault::Malformed)
}

/// A SHA-256 as S3 writes it, in hex. None for what is none, as the sum over an upload's parts.
fn hex_of(base64: &str) -> Option<String> {
    BASE64_STANDARD.decode(base64).ok().filter(|hash| hash.len() == 32).map(hex::encode)
}

/// A key as a path.
fn path(key: &str) -> String {
    key.split('/').map(|part| format!("/{}", encode(part))).collect()
}

/// `text` with all but S3's unreserved characters as `%XX`.
fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::script::{check_link, lent, pass, s3_error, say, settle, until, Say, Script, BUCKET, NOW, S3_HOST};
    use super::*;
    use std::sync::atomic::Ordering;

    fn hex_hash(bytes: &[u8]) -> String {
        hex::encode(sha256(bytes))
    }

    fn base64_hash(bytes: &[u8]) -> String {
        BASE64_STANDARD.encode(sha256(bytes))
    }

    /// The head of an object with these bytes.
    fn head_of(bytes: &[u8]) -> Say {
        Say::Answer(200, vec![("content-length", bytes.len().to_string()), ("x-amz-checksum-sha256", base64_hash(bytes)), ("x-amz-version-id", "v.2_a".into())], vec![])
    }

    fn copied(hash: &str) -> Say {
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\n<CopyObjectResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LastModified>2026-12-28T05:00:00.000Z</LastModified><ETag>&quot;0&quot;</ETag><ChecksumSHA256>{hash}</ChecksumSHA256><ChecksumType>FULL_OBJECT</ChecksumType></CopyObjectResult>"
        );
        Say::Answer(200, vec![("x-amz-version-id", "v3".into()), ("x-amz-copy-source-version-id", "v1".into())], xml.into())
    }

    async fn all(pieces: &mut Pieces) -> Result<Vec<u8>, Fault> {
        let mut bytes = Vec::new();
        while let Some(piece) = pieces.next().await? {
            assert!((1..=65_536).contains(&piece.len()));
            bytes.extend_from_slice(&piece);
        }
        Ok(bytes)
    }

    #[tokio::test]
    async fn a_put_never_replaces_and_carries_its_hash() {
        let script = Script::new(|_, _| Say::Answer(200, vec![("x-amz-version-id", "v1".into())], vec![])).await;
        let bucket = script.aws.bucket();
        assert_eq!(bucket.put("record/a b/ü+=.json", Bytes::from_static(b"{}"), "application/json").await, Ok(Put::Written));
        assert_eq!(bucket.put("empty", Bytes::new(), "text/plain").await, Ok(Put::Written));
        let heard = script.heard();
        assert_eq!((heard[0].method.as_str(), heard[0].target.as_str()), ("PUT", "/record/a%20b/%C3%BC%2B%3D.json"));
        let header = |n: usize, name: &str| heard[n].headers[name].clone();
        assert_eq!((header(0, "host"), header(0, "if-none-match"), header(0, "content-type")), (S3_HOST.into(), "*".into(), "application/json".into()));
        assert_eq!((header(0, "x-amz-checksum-sha256"), header(0, "content-length"), &heard[0].body[..]), (base64_hash(b"{}"), "2".into(), &b"{}"[..]));
        assert_eq!((header(1, "x-amz-checksum-sha256"), header(1, "content-length"), header(1, "if-none-match")), (base64_hash(b""), "0".into(), "*".into()));
    }

    #[tokio::test]
    async fn a_put_where_something_is_looks_what_it_is() {
        for (there, expected) in [
            (head_of(b"mine"), Ok(Put::Same)),
            (head_of(b"other"), Ok(Put::Other)),
            (Say::Answer(200, vec![("content-length", "4".into()), ("x-amz-version-id", "v".into())], vec![]), Ok(Put::Other)),
            (say(403, ""), Err(Fault::Unavailable)),
        ] {
            let there = std::sync::Mutex::new(Some(there));
            let script = Script::new(move |n, _| match n {
                // A write that runs at the same moment, then its end.
                0 => s3_error(409, "ConditionalRequestConflict"),
                1 => s3_error(412, "PreconditionFailed"),
                _ => there.lock().unwrap().take().unwrap(),
            })
            .await;
            assert_eq!(script.aws.bucket().put("k", Bytes::from_static(b"mine"), "text/plain").await, expected);
            assert_eq!(script.heard().iter().map(|h| h.method.clone()).collect::<Vec<_>>(), ["PUT", "PUT", "HEAD"]);
        }
        let script = Script::new(|_, _| s3_error(409, "ConditionalRequestConflict")).await;
        assert_eq!(script.aws.bucket().put("k", Bytes::new(), "text/plain").await, Err(Fault::Unavailable));
        assert_eq!(script.heard().len(), 3);
        let script = Script::new(|n, _| if n == 0 { s3_error(403, "AccessDenied") } else { say(200, "") }).await;
        assert_eq!(script.aws.bucket().put("k", Bytes::new(), "text/plain").await, Err(Fault::Refused("AccessDenied".into())));
        assert_eq!(script.aws.bucket().put("k", Bytes::new(), "text/plain").await, Err(Fault::Malformed), "S3 names a version");
    }

    #[tokio::test]
    async fn a_head_tells_size_hash_and_version() {
        let script = Script::new(|n, _| match n {
            0 => head_of(b"hello"),
            // The sum over the parts of an upload is no hash of the object.
            1 => Say::Answer(200, vec![("content-length", "7".into()), ("x-amz-version-id", "v".into()), ("x-amz-checksum-sha256", format!("{}-2", base64_hash(b"")))], vec![]),
            2 => say(403, ""),
            3 => say(404, ""),
            4 => say(400, ""),
            _ => Say::Answer(200, vec![("content-length", "7".into())], vec![]),
        })
        .await;
        let bucket = script.aws.bucket();
        assert_eq!(bucket.head("k").await, Ok(Some(Head { size: 5, sha256: Some(hex_hash(b"hello")), version: "v.2_a".into() })));
        assert_eq!(bucket.head("k").await, Ok(Some(Head { size: 7, sha256: None, version: "v".into() })));
        assert_eq!(bucket.head("k").await, Ok(None));
        assert_eq!(bucket.head("k").await, Ok(None));
        assert_eq!(bucket.head("k").await, Err(Fault::Refused("BadRequest".into())));
        assert_eq!(bucket.head("k").await, Err(Fault::Malformed), "a bucket that keeps no versions");
        assert_eq!(script.heard()[0].headers["x-amz-checksum-mode"], "ENABLED");
        assert_eq!(script.conns(), 1, "no body was waited for");
    }

    #[tokio::test]
    async fn an_object_comes_in_small_pieces_and_only_its_first_bytes_if_that_is_asked() {
        let object: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
        let sent = object.clone();
        let script = Script::new(move |_, heard| match heard.headers.get("range").map(String::as_str) {
            None => say(200, sent.clone()),
            Some("bytes=0-99") => say(206, &sent[..100]),
            Some("bytes=0-0") => s3_error(416, "InvalidRange"),
            other => panic!("{other:?}"),
        })
        .await;
        let bucket = script.aws.bucket();
        let mut pieces = bucket.read("upload/a/1", "v+1", None).await.unwrap();
        assert_eq!(script.aws.inner.turns.available_permits(), 3, "it holds a turn");
        assert!(all(&mut pieces).await.unwrap() == object);
        assert_eq!(pieces.next().await, Ok(None));
        assert_eq!(script.aws.inner.turns.available_permits(), 4);
        assert_eq!(all(&mut bucket.read("upload/a/1", "v+1", Some(100)).await.unwrap()).await.unwrap(), &object[..100]);
        assert_eq!(all(&mut bucket.read("upload/a/1", "v+1", Some(1)).await.unwrap()).await, Ok(vec![]), "an empty object has no first byte");
        assert_eq!(all(&mut bucket.read("upload/a/1", "v+1", Some(0)).await.unwrap()).await, Ok(vec![]));
        let heard = script.heard();
        assert_eq!((heard.len(), heard[0].method.as_str(), heard[0].target.as_str()), (3, "GET", "/upload/a/1?versionId=v%2B1"));
        assert_eq!(script.conns(), 1, "after its last piece the connection serves the next call");
    }

    #[tokio::test]
    async fn an_object_that_ends_early_or_is_not_there_is_a_fault() {
        for (what, answer, expected) in [
            ("it ends early", Say::Raw(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n12345678".to_vec()), Fault::Unavailable),
            ("no length", Say::Raw(b"HTTP/1.1 200 OK\r\n\r\n12345678".to_vec()), Fault::Malformed),
            ("no such version", s3_error(404, "NoSuchVersion"), Fault::Refused("NoSuchVersion".into())),
            ("more than asked for", say(200, vec![0; 11]), Fault::Malformed),
        ] {
            let answer = std::sync::Mutex::new(Some(answer));
            let script = Script::new(move |_, _| answer.lock().unwrap().take().unwrap()).await;
            let read = script.aws.bucket().read("k", "v", Some(10)).await;
            let got = match read {
                Ok(mut pieces) => {
                    let got = all(&mut pieces).await;
                    assert_eq!(pieces.next().await, Err(Fault::Unavailable), "a fault is no end");
                    got
                }
                Err(fault) => Err(fault),
            };
            assert_eq!(got, Err(expected), "{what}");
            assert_eq!((script.heard().len(), script.aws.inner.turns.available_permits()), (1, 4), "{what}");
        }
    }

    #[tokio::test]
    async fn a_piece_has_10_seconds_and_dropping_the_pieces_closes_the_connection() {
        let script = Script::new(|_, _| Say::Stuck(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n123".to_vec())).await;
        let bucket = script.aws.bucket();
        let mut pieces = bucket.read("k", "v", None).await.unwrap();
        assert_eq!(pieces.next().await.unwrap().unwrap(), &b"123"[..]);
        let next = tokio::spawn(async move { (pieces.next().await, pieces.next().await) });
        settle().await;
        pass(Duration::from_secs(9)).await;
        assert!(!next.is_finished());
        pass(Duration::from_secs(1)).await;
        until("the end of the wait", || next.is_finished()).await;
        assert_eq!(next.await.unwrap(), (Err(Fault::Unavailable), Err(Fault::Unavailable)));
        let pieces = bucket.read("k", "v", None).await.unwrap();
        until("the first one's end", || script.open() == 1).await;
        drop(pieces);
        until("the end of the connection", || script.open() == 0).await;
        assert_eq!(script.aws.inner.turns.available_permits(), 4);
    }

    #[tokio::test]
    async fn a_copy_names_the_version_and_takes_nothing_over_but_the_bytes() {
        let script = Script::new(|_, _| copied(&base64_hash(b"file"))).await;
        let copy = script.aws.bucket().copy("upload/a/1", "v=1", "record/b/file-1", &hex_hash(b"file")).await;
        assert_eq!(copy, Ok((Put::Written, "v3".into())));
        let heard = &script.heard()[0];
        assert_eq!((heard.method.as_str(), heard.target.as_str(), heard.body.len()), ("PUT", "/record/b/file-1", 0));
        for (name, value) in [
            ("x-amz-copy-source", format!("{BUCKET}/upload/a/1?versionId=v%3D1")),
            ("if-none-match", "*".into()),
            ("x-amz-checksum-algorithm", "SHA256".into()),
            ("x-amz-metadata-directive", "REPLACE".into()),
            ("x-amz-tagging-directive", "REPLACE".into()),
            ("x-amz-object-annotation-directive", "EXCLUDE".into()),
            ("content-type", "application/octet-stream".into()),
            ("content-length", "0".into()),
        ] {
            assert_eq!(heard.headers[name], value, "{name}");
        }
    }

    #[tokio::test]
    async fn a_copy_that_fails_late_repeats_and_one_that_was_made_before_is_the_same() {
        let late = || say(200, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>InternalError</Code><Message>Some text.</Message></Error>");
        let copy = |script: &Script| {
            let bucket = script.aws.bucket();
            async move { bucket.copy("a", "v", "b", &hex_hash(b"file")).await }
        };
        // The first one ends with an error after a good status; it was made all the same.
        let script = Script::new(move |n, _| [late(), s3_error(412, "PreconditionFailed"), head_of(b"file")].into_iter().nth(n).unwrap()).await;
        assert_eq!(copy(&script).await, Ok((Put::Same, "v.2_a".into())));
        let script = Script::new(move |n, _| if n == 0 { s3_error(412, "PreconditionFailed") } else { head_of(b"other") }).await;
        assert_eq!(copy(&script).await, Ok((Put::Other, "v.2_a".into())));
        let script = Script::new(move |_, _| late()).await;
        assert_eq!((copy(&script).await, script.heard().len()), (Err(Fault::Unavailable), 3));
        let script = Script::new(|_, _| copied(&base64_hash(b"other"))).await;
        assert_eq!(copy(&script).await, Ok((Put::Other, "v3".into())), "the source was not what the caller thought");
        let script = Script::new(|_, _| copied("")).await;
        assert_eq!(copy(&script).await, Err(Fault::Malformed));
        let script = Script::new(|_, _| s3_error(403, "AccessDenied")).await;
        assert_eq!(copy(&script).await, Err(Fault::Refused("AccessDenied".into())));
    }

    #[tokio::test]
    async fn an_error_that_is_too_long_is_a_fault() {
        for (length, expected) in [(65_536, Fault::Refused("AccessDenied".into())), (65_537, Fault::Malformed)] {
            let script = Script::new(move |_, _| {
                let mut xml = b"<Error><Code>AccessDenied</Code></Error>".to_vec();
                xml.resize(length, b' ');
                say(403, xml)
            })
            .await;
            assert_eq!(script.aws.bucket().put("k", Bytes::new(), "text/plain").await, Err(expected));
        }
    }

    #[tokio::test]
    async fn an_upload_link_takes_these_bytes_only_and_only_once() {
        let script = Script::new(|_, _| panic!("a link needs no call")).await;
        let link = script.aws.bucket().upload_link("upload/a/1", 5, &hex_hash(b"hello"), 600).unwrap();
        assert_eq!(check_link(&link, "PUT", &lent(1), NOW + 599), Ok(("/upload/a/1".into(), vec![])));
        let headers = [("content-length", "5".to_string()), ("if-none-match", "*".into()), ("x-amz-checksum-sha256", base64_hash(b"hello"))];
        assert_eq!(link.headers, headers.map(|(name, value)| (name.to_string(), value)).into());
        assert!(check_link(&link, "PUT", &lent(1), NOW + 600).is_err(), "too late");
        assert!(check_link(&link, "GET", &lent(1), NOW).is_err(), "another method");
        for name in ["content-length", "if-none-match", "x-amz-checksum-sha256"] {
            let mut other = link.clone();
            other.headers.insert(name.into(), "6".into());
            assert!(check_link(&other, "PUT", &lent(1), NOW).is_err(), "another {name}");
            other.headers.remove(name);
            assert!(check_link(&other, "PUT", &lent(1), NOW).is_err(), "no {name}");
        }
        for hash in ["", "0a", &base64_hash(b"hello"), &hex_hash(b"hello")[2..]] {
            assert_eq!(script.aws.bucket().upload_link("k", 5, hash, 600), Err(Fault::Refused("NotAHash".into())));
        }
        assert_eq!(format!("{link:?}"), "Link");
    }

    #[tokio::test]
    async fn a_download_link_names_the_version_and_tells_a_browser_to_save_it() {
        let script = Script::new(|_, _| panic!("a link needs no call")).await;
        let link = script.aws.bucket().download_link("record/b/file-1", "v+/=1", 300).unwrap();
        assert!(link.headers.is_empty());
        let query = [("versionId", "v+/=1"), ("response-content-disposition", "attachment"), ("response-content-type", "application/octet-stream")];
        let expected = ("/record/b/file-1".to_string(), query.map(|(name, value)| (name.to_string(), value.to_string())).to_vec());
        assert_eq!(check_link(&link, "GET", &lent(1), NOW + 299), Ok(expected));
        for (from, to) in [("versionId=v", "versionId=w"), ("attachment", "inline"), ("file-1", "file-2")] {
            let other = Link { url: link.url.replace(from, to), headers: BTreeMap::new() };
            assert_ne!(other.url, link.url);
            assert_eq!(check_link(&other, "GET", &lent(1), NOW), Err("the signature".into()), "{to}");
        }
        script.clock.0.store(NOW + 3_540, Ordering::SeqCst);
        assert_eq!(script.aws.bucket().download_link("k", "v", 300), Err(Fault::NoKeys));
    }
}
