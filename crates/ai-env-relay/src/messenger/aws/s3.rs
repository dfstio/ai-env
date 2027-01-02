//! The messenger's bucket: puts that never replace, and copies inside it. Files come and go in [`super::stream`].

use std::sync::Arc;
use std::time::Duration;

use base64::prelude::{Engine, BASE64_STANDARD};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};

use super::stream::{Download, GetAsk, PutAsk, Sent, Upload};
use super::{aside, refused, sha256, Ask, Aws, Fault, Inner, Passing, Reply, Service, SMALL};

/// One try of a copy, which S3 makes before it answers.
const COPY: Duration = Duration::from_secs(60);
/// The longest answer that is not an object: S3's XML.
pub(super) const ANSWER_MAX: usize = 65_536;
/// What an agent's file is, whatever it says itself.
pub(super) const NO_TYPE: &str = "application/octet-stream";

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

    /// Begins to write a file of `size` bytes with this SHA-256 (hex) under a key that has nothing yet.
    pub async fn upload(&self, key: &str, size: u64, sha256: &str) -> Result<Upload, Fault> {
        let headers = vec![("content-type", NO_TYPE.into())];
        let put = PutAsk { bucket: &self.inner.place.bucket, key, condition: Some(("if-none-match", "*")), headers, size, sha256 };
        Aws { inner: Arc::clone(&self.inner) }.upload(put).await
    }

    /// Whether `key` has the file now, after the last piece or after an early answer. It can have it from an earlier try, whose
    /// answer was lost.
    pub async fn uploaded(&self, upload: Upload, key: &str, sha256: &str) -> Result<bool, Fault> {
        match upload.end().await? {
            Sent::There(stored) => stored.version.map(|_| true).ok_or(Fault::Malformed),
            Sent::Unmet => Ok(self.present(key, sha256).await?.0 != Put::Other),
            Sent::Other => Ok(false),
        }
    }

    /// Begins to read one version of a file, which must have `size` bytes.
    pub async fn download(&self, key: &str, version: &str, size: u64) -> Result<Download, Fault> {
        let get = GetAsk { bucket: &self.inner.place.bucket, key, version: Some(version), condition: None, headers: Vec::new() };
        let download = Aws { inner: Arc::clone(&self.inner) }.download(get).await?;
        if download.size == size { Ok(download) } else { Err(Fault::Malformed) }
    }

    /// What is under a key that was not free: the same bytes or others, and its version.
    async fn present(&self, key: &str, sha256: &str) -> Result<(Put, String), Fault> {
        let head = self.head(key).await?.ok_or(Fault::Unavailable)?;
        let same = head.sha256.as_deref() == Some(sha256);
        Ok((if same { Put::Same } else { Put::Other }, head.version))
    }
}

/// A request without headers and body, with the limits of most.
pub(super) fn ask(method: Method, target: String) -> Ask {
    let hash = hex::encode(sha256(&[]));
    Ask { service: Service::S3, method, target, headers: Vec::new(), body: Bytes::new(), hash, within: SMALL, most: ANSWER_MAX, passing }
}

/// Whether an answer tells of something that can pass.
pub(super) fn passing(reply: &Reply) -> Option<Passing> {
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
pub(super) fn refusal(reply: &Reply) -> Fault {
    match element(reply, "Code") {
        Some(code) => refused(code),
        None => refused(&reply.status.canonical_reason().unwrap_or_default().replace(' ', "")),
    }
}

/// The text of the first element of this name in an answer's XML.
pub(super) fn element<'a>(reply: &'a Reply, name: &str) -> Option<&'a str> {
    let xml = std::str::from_utf8(&reply.body).ok()?;
    let (_, after) = xml.split_once(&format!("<{name}>"))?;
    Some(after.split_once("</")?.0)
}

pub(super) fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// The version in an answer. A bucket that keeps versions always names one.
pub(super) fn version(reply: &Reply) -> Result<String, Fault> {
    header(&reply.headers, "x-amz-version-id").map(str::to_string).ok_or(Fault::Malformed)
}

/// A SHA-256 as S3 writes it, in hex. None for what is none, as the sum over an upload's parts.
fn hex_of(base64: &str) -> Option<String> {
    BASE64_STANDARD.decode(base64).ok().filter(|hash| hash.len() == 32).map(hex::encode)
}

/// A key as a path.
pub(super) fn path(key: &str) -> String {
    key.split('/').map(|part| format!("/{}", encode(part))).collect()
}

/// `text` with all but S3's unreserved characters as `%XX`.
pub(super) fn encode(text: &str) -> String {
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
    use super::super::script::{s3_error, say, Say, Script, BUCKET, S3_HOST};
    use super::*;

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
}
