//! S3: one bucket with versions, the calls that the messenger's role may make on it, and its policy's rules.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::HeaderMap;

use super::sign::{self, Asked, Wrong};
use super::{random, Answer, Refusal, BUCKET};

/// What the role may do with an object (`MESSENGER_OBJECT_ACTIONS` in infra/policies.ts).
pub const ACTIONS: [&str; 3] = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"];
/// And with which: the keys under these prefixes. A put under the first one needs `If-None-Match` (the bucket's policy).
pub const PREFIXES: [&str; 2] = ["upload/", "record/"];
/// The headers of S3 that this stand-in knows. Another one is refused, so that nothing is ignored in silence.
const HEADERS: [&str; 12] = [
    "x-amz-date",
    "x-amz-content-sha256",
    "x-amz-security-token",
    "x-amz-checksum-sha256",
    "x-amz-checksum-mode",
    "x-amz-checksum-algorithm",
    "x-amz-sdk-checksum-algorithm",
    "x-amz-copy-source",
    "x-amz-metadata-directive",
    "x-amz-object-annotation-directive",
    "x-amz-tagging-directive",
    "x-amz-server-side-encryption",
];

/// The type of an object that came without one.
const NO_TYPE: &str = "binary/octet-stream";

struct Version {
    id: String,
    bytes: Bytes,
    /// Not 0: the object is so many zero bytes, which nobody keeps in memory, and `bytes` is empty.
    made: u64,
    /// Base64, as S3 writes it. Only an object that came with it, or was copied with it, has one.
    sha256: Option<String>,
    content_type: String,
}

#[derive(Default)]
pub struct Bucket {
    /// Each key's versions, the oldest first.
    objects: BTreeMap<String, Vec<Version>>,
}

fn refuse(status: u16, code: &str, message: impl Into<String>) -> Refusal {
    Refusal::new(status, code, message)
}

/// What S3 says to a request whose signature is wrong.
pub fn unsigned(wrong: Wrong) -> Refusal {
    match wrong {
        Wrong::Unsigned => refuse(403, "AccessDenied", "Access Denied"),
        Wrong::Twice => refuse(400, "InvalidArgument", "Only one auth mechanism allowed"),
        Wrong::Header(what) if what.contains("x-amz-content-sha256") => refuse(400, "InvalidRequest", "Missing required header for this request: x-amz-content-sha256"),
        Wrong::Header(what) => refuse(400, "AuthorizationHeaderMalformed", format!("The authorization header is malformed; {what}")),
        Wrong::Link(what) => refuse(400, "AuthorizationQueryParametersError", what),
        Wrong::UnknownKey => refuse(403, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records."),
        Wrong::OtherToken => refuse(400, "InvalidToken", "The provided token is malformed or otherwise invalid."),
        Wrong::Ended => refuse(400, "ExpiredToken", "The provided token has expired."),
        Wrong::Skewed => refuse(403, "RequestTimeTooSkewed", "The difference between the request time and the current time is too large."),
        Wrong::LinkOver(what) => refuse(403, "AccessDenied", what),
        Wrong::LeftOut(names) => refuse(403, "AccessDenied", format!("There were headers present in the request which were not signed: {names}")),
        Wrong::Signature(canonical) => refuse(403, "SignatureDoesNotMatch", format!("The request signature we calculated does not match the signature you provided. The canonical request:\n{canonical}")),
        Wrong::Payload => refuse(400, "XAmzContentSHA256Mismatch", "The provided 'x-amz-content-sha256' header does not match what was computed."),
    }
}

/// The error as S3 writes it.
pub fn error_body(refusal: &Refusal) -> String {
    let text = refusal.message.replace('&', "&amp;").replace('<', "&lt;");
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{text}</Message><RequestId>STANDIN</RequestId><HostId>standin</HostId></Error>", refusal.code)
}

fn may(action: &str, key: &str) -> Result<(), Refusal> {
    if ACTIONS.contains(&action) && PREFIXES.iter().any(|p| key.starts_with(p)) {
        return Ok(());
    }
    Err(refuse(403, "AccessDenied", format!("User is not authorized to perform: {action}")))
}

/// The key that a request names: the path after the bucket, which stands in the host's name or first in the path.
pub fn key_of(host: &str, path: &str) -> Option<String> {
    let path = sign::decode(path, false)?;
    let path = path.strip_prefix('/')?;
    match host.starts_with(&format!("{BUCKET}.")) {
        true => Some(path.to_owned()),
        false => path.strip_prefix(BUCKET)?.strip_prefix('/').map(str::to_owned),
    }
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// The first and the last byte of a `Range`, if it is one range in the usual form; S3 gives the whole object otherwise.
fn range(headers: &HeaderMap, size: usize) -> Result<Option<(usize, usize)>, Refusal> {
    let Some((from, to)) = text(headers, "range").and_then(|r| r.strip_prefix("bytes=")).and_then(|r| r.split_once('-')) else { return Ok(None) };
    let span = match (from.parse::<usize>(), to.parse::<usize>()) {
        (Ok(from), Ok(to)) if from <= to => (from, to.min(size.saturating_sub(1))),
        (Ok(from), Err(_)) if to.is_empty() => (from, size.saturating_sub(1)),
        (Err(_), Ok(last)) if from.is_empty() && last > 0 => (size.saturating_sub(last), size.saturating_sub(1)),
        _ => return Ok(None),
    };
    // An empty object satisfies no range at all.
    if span.0 >= size {
        return Err(refuse(416, "InvalidRange", "The requested range is not satisfiable"));
    }
    Ok(Some(span))
}

impl Bucket {
    /// One request that is signed well.
    pub fn call(&mut self, asked: &Asked, key: Option<String>) -> Result<Answer, Refusal> {
        let key = key.ok_or_else(|| refuse(403, "AccessDenied", "Access Denied: another bucket"))?;
        let query = sign::pairs(asked.query).unwrap_or_default();
        if let Some(name) = asked.headers.keys().map(|n| n.as_str()).find(|n| n.starts_with("x-amz-") && !HEADERS.contains(n)) {
            return Err(refuse(501, "NotImplemented", format!("this stand-in does not know the header {name}")));
        }
        let known = |n: &str| n == "versionId" || n == "x-id" || n.starts_with("response-") || n.starts_with("X-Amz-");
        if let Some((name, _)) = query.iter().find(|(n, _)| !known(n)) {
            return Err(refuse(403, "AccessDenied", format!("Access Denied: no right for ?{name}")));
        }
        match asked.method {
            _ if key.is_empty() => Err(refuse(403, "AccessDenied", "User is not authorized to perform: s3:ListBucket")),
            "GET" | "HEAD" => self.read(asked, &key, &query),
            "PUT" if asked.headers.contains_key("x-amz-copy-source") => self.copy(asked, key),
            "PUT" => self.put(asked, key),
            "DELETE" => Err(refuse(403, "AccessDenied", "User is not authorized to perform: s3:DeleteObject")),
            _ => Err(refuse(405, "MethodNotAllowed", "The specified method is not allowed against this resource.")),
        }
    }

    /// The newest version of `key`, or the one that is asked for. Who may not list hears of a missing key only "forbidden".
    fn version(&self, key: &str, version: Option<&str>) -> Result<&Version, Refusal> {
        may(if version.is_some() { "s3:GetObjectVersion" } else { "s3:GetObject" }, key)?;
        let versions = self.objects.get(key).ok_or_else(|| refuse(403, "AccessDenied", "Access Denied"))?;
        match version {
            None => versions.last(),
            Some(id) => versions.iter().find(|v| v.id == id),
        }
        .ok_or_else(|| refuse(404, "NoSuchVersion", "The specified version does not exist."))
    }

    fn read(&self, asked: &Asked, key: &str, query: &[(String, String)]) -> Result<Answer, Refusal> {
        let one = |name: &str| query.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
        let object = self.version(key, one("versionId"))?;
        if object.made > 0 && asked.headers.contains_key("range") {
            return Err(refuse(501, "NotImplemented", "this stand-in gives a made object whole"));
        }
        let span = range(asked.headers, object.bytes.len())?;
        let bytes = span.map_or_else(|| object.bytes.clone(), |(from, to)| object.bytes.slice(from..=to));
        let mut headers = object.headers();
        headers.extend([
            ("accept-ranges", "bytes".to_owned()),
            ("content-length", object.made.max(bytes.len() as u64).to_string()),
            ("content-type", one("response-content-type").unwrap_or(&object.content_type).to_owned()),
        ]);
        if let Some(value) = one("response-content-disposition") {
            headers.push(("content-disposition", value.to_owned()));
        }
        match (span, &object.sha256) {
            (Some((from, to)), _) => headers.push(("content-range", format!("bytes {from}-{to}/{}", object.bytes.len()))),
            (None, Some(sum)) if text(asked.headers, "x-amz-checksum-mode").is_some_and(|m| m.eq_ignore_ascii_case("ENABLED")) => {
                headers.extend([("x-amz-checksum-sha256", sum.clone()), ("x-amz-checksum-type", "FULL_OBJECT".to_owned())]);
            }
            _ => {}
        }
        let (body, made) = if asked.method == "HEAD" { (Bytes::new(), 0) } else { (bytes, object.made) };
        Ok(Answer { status: if span.is_some() { 206 } else { 200 }, headers, body, made })
    }

    /// What must hold before something is written under `key`: the right, the policy, and `If-None-Match`.
    fn writable(&self, headers: &HeaderMap, key: &str) -> Result<(), Refusal> {
        may("s3:PutObject", key)?;
        match text(headers, "if-none-match") {
            None if key.starts_with(PREFIXES[0]) => Err(refuse(403, "AccessDenied", "Access Denied: with an explicit deny in a resource-based policy (no If-None-Match)")),
            Some("*") if self.objects.contains_key(key) => Err(refuse(412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold")),
            None | Some("*") => Ok(()),
            Some(_) => Err(refuse(501, "NotImplemented", "A header you provided implies functionality that is not implemented")),
        }
    }

    fn put(&mut self, asked: &Asked, key: String) -> Result<Answer, Refusal> {
        self.writable(asked.headers, &key)?;
        if !asked.headers.contains_key("content-length") {
            return Err(refuse(411, "MissingContentLength", "You must provide the Content-Length HTTP header."));
        }
        let sum = text(asked.headers, "x-amz-checksum-sha256").map(str::to_owned);
        if let Some(sum) = &sum {
            match STANDARD.decode(sum) {
                Ok(told) if told == asked.sum => {}
                Ok(told) if told.len() == 32 => return Err(refuse(400, "BadDigest", "The SHA256 you specified did not match the calculated checksum.")),
                _ => return Err(refuse(400, "InvalidRequest", "Value for x-amz-checksum-sha256 header is invalid.")),
            }
        }
        let mut object = Version::new(Bytes::copy_from_slice(asked.body), sum, text(asked.headers, "content-type").unwrap_or(NO_TYPE));
        // What was too large to be kept is taken for the zero bytes that such a test sends.
        object.made = if asked.body.is_empty() { asked.size } else { 0 };
        let mut headers = object.headers();
        headers.extend(object.sha256.iter().flat_map(|sum| [("x-amz-checksum-sha256", sum.clone()), ("x-amz-checksum-type", "FULL_OBJECT".to_owned())]));
        self.objects.entry(key).or_default().push(object);
        Ok(Answer { status: 200, headers, body: Bytes::new(), made: 0 })
    }

    fn copy(&mut self, asked: &Asked, key: String) -> Result<Answer, Refusal> {
        if key.starts_with(PREFIXES[0]) && asked.headers.contains_key("if-none-match") {
            return Err(refuse(501, "NotImplemented", "A bucket policy that forces conditional writes takes no copies"));
        }
        self.writable(asked.headers, &key)?;
        // "When set to COPY, you must have s3:GetObjectAnnotation permission", and COPY is what S3 takes without the header.
        if text(asked.headers, "x-amz-object-annotation-directive") != Some("EXCLUDE") {
            return Err(refuse(403, "AccessDenied", "User is not authorized to perform: s3:GetObjectAnnotation (without x-amz-object-annotation-directive: EXCLUDE)"));
        }
        // The source is `bucket/key?versionId=…`, encoded; a slash may stand before it.
        let source = text(asked.headers, "x-amz-copy-source").unwrap_or_default();
        let (path, version) = source.split_once("?versionId=").map_or((source, None), |(p, v)| (p, Some(v)));
        let (path, version) = (sign::decode(path, false).unwrap_or_default(), version.map(|v| sign::decode(v, false).unwrap_or_default()));
        let from = path.strip_prefix('/').unwrap_or(&path).split_once('/').filter(|(bucket, _)| *bucket == BUCKET);
        let (_, from) = from.ok_or_else(|| refuse(403, "AccessDenied", "Access Denied: the source is in another bucket"))?;
        let source = self.version(from, version.as_deref())?;
        // A sum goes with the copy, and `x-amz-checksum-algorithm` has S3 make one.
        let sum = match text(asked.headers, "x-amz-checksum-algorithm") {
            Some("SHA256") if source.made > 0 => source.sha256.clone(),
            Some("SHA256") => Some(STANDARD.encode(sign::sha256(&source.bytes))),
            Some(_) => return Err(refuse(400, "InvalidRequest", "this stand-in makes SHA256 sums only")),
            None => source.sha256.clone(),
        };
        let content_type = match text(asked.headers, "x-amz-metadata-directive") {
            None | Some("COPY") => source.content_type.as_str(),
            Some("REPLACE") => text(asked.headers, "content-type").unwrap_or(NO_TYPE),
            Some(_) => return Err(refuse(400, "InvalidArgument", "Unknown metadata directive.")),
        };
        let object = Version { made: source.made, ..Version::new(source.bytes.clone(), sum, content_type) };
        let mut headers = object.headers();
        headers.extend([("x-amz-copy-source-version-id", source.id.clone()), ("content-type", "application/xml".to_owned())]);
        let sum = object.sha256.iter().map(|sum| format!("<ChecksumSHA256>{sum}</ChecksumSHA256><ChecksumType>FULL_OBJECT</ChecksumType>")).collect::<String>();
        let body = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CopyObjectResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ETag>&quot;{}&quot;</ETag>{sum}</CopyObjectResult>", object.etag());
        self.objects.entry(key).or_default().push(object);
        Ok(Answer { status: 200, headers, body: body.into(), made: 0 })
    }

    /// The newest bytes under `key`.
    pub fn newest(&self, key: &str) -> Option<Bytes> {
        self.objects.get(key).and_then(|v| v.last()).map(|v| v.bytes.clone())
    }

    pub fn keys(&self, prefix: &str) -> Vec<String> {
        self.objects.keys().filter(|k| k.starts_with(prefix)).cloned().collect()
    }

    /// One more version of `key`.
    pub fn lay(&mut self, key: &str, bytes: &[u8]) {
        let sum = STANDARD.encode(sign::sha256(bytes));
        self.objects.entry(key.to_owned()).or_default().push(Version::new(Bytes::copy_from_slice(bytes), Some(sum), NO_TYPE));
    }

    /// One more version of `key` with `size` zero bytes, and its id.
    pub fn make(&mut self, key: &str, size: u64) -> String {
        let object = Version { made: size, ..Version::new(Bytes::new(), None, NO_TYPE) };
        let id = object.id.clone();
        self.objects.entry(key.to_owned()).or_default().push(object);
        id
    }

    /// Turns the first byte of the newest version of `key` over, or gives an empty object one; its sum stays as it was.
    pub fn damage(&mut self, key: &str) {
        let object = self.objects.get_mut(key).and_then(|v| v.last_mut()).expect("an object to damage");
        let mut bytes = object.bytes.to_vec();
        match bytes.first_mut() {
            Some(b) => *b ^= 1,
            None => bytes.push(1),
        }
        object.bytes = bytes.into();
    }
}

impl Version {
    fn new(bytes: Bytes, sha256: Option<String>, content_type: &str) -> Version {
        // As the real ones: 32 characters, a dot or an underscore among them.
        let id = STANDARD.encode(random::<24>()).replace('+', ".").replace('/', "_");
        Version { id, bytes, made: 0, sha256, content_type: content_type.to_owned() }
    }

    /// S3 has an MD5 here; whoever reads it as more than an opaque word is wrong anyway.
    fn etag(&self) -> String {
        hex::encode(&sign::sha256(&self.bytes)[..16])
    }

    fn headers(&self) -> Vec<(&'static str, String)> {
        vec![("etag", format!("\"{}\"", self.etag())), ("x-amz-version-id", self.id.clone()), ("x-amz-server-side-encryption", "AES256".to_owned())]
    }
}
