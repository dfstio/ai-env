//! A service with a script, for the tests of this folder: TLS as AWS has it, requests read byte by byte, and answers that
//! the test writes. It takes no request whose signature it cannot make itself, from AWS's description of version 4 and
//! with nothing of the crate that the client signs with.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::{json, Value as Json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::s3::Link;
use super::{Aws, Place};
use crate::serve::Clock;
use crate::test_certs::Ca;
use crate::test_keys::key_seed;

pub const REGION: &str = "eu-test-1";
pub const BUCKET: &str = "alpha-bucket";
pub const TABLE: &str = "alpha-table";
pub const S3_HOST: &str = "alpha-bucket.s3.eu-test-1.amazonaws.com";
pub const TABLE_HOST: &str = "dynamodb.eu-test-1.amazonaws.com";
/// 2026-12-28 05:00:00 UTC.
pub const NOW: u64 = 1_798_434_000;

/// A clock that stands where the test puts it.
pub struct At(pub AtomicU64);

impl Clock for At {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

/// Keys as AWS lends them, made in this process: number 1 is what a [`Script`] accepts.
#[derive(Clone)]
pub struct Lent {
    pub id: String,
    pub secret: String,
    pub token: String,
}

pub fn lent(n: u8) -> Lent {
    let text = |part: u8| sha256_hex(&key_seed(100 + 3 * n + part));
    // With the characters that a query has to write as %XX.
    Lent { id: text(0)[..20].to_uppercase(), secret: format!("{}/+", text(1)), token: format!("{}+/=", text(2)) }
}

/// `aws.json` with these keys, for `s3` and `dynamodb` at the same addresses.
pub fn access(keys: &Lent, until: u64, addresses: &[&str]) -> Json {
    json!({
        "v": 1, "access_key_id": keys.id, "secret_access_key": keys.secret, "session_token": keys.token,
        "expires_at": until, "s3": addresses, "dynamodb": addresses,
    })
}

/// A request as it came.
#[derive(Clone)]
pub struct Heard {
    /// Which connection, from 0.
    pub conn: usize,
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Heard {
    pub fn json(&self) -> Json {
        serde_json::from_slice(&self.body).unwrap()
    }

    /// The DynamoDB operation.
    pub fn operation(&self) -> &str {
        self.headers["x-amz-target"].strip_prefix("DynamoDB_20120810.").unwrap()
    }
}

/// What the service does with a request.
pub enum Say {
    /// Status, headers and body, with the body's length unless a header gives another.
    Answer(u16, Vec<(&'static str, String)>, Vec<u8>),
    /// These bytes, then the end of the connection.
    Raw(Vec<u8>),
    /// These bytes, and nothing more until the client goes.
    Stuck(Vec<u8>),
}

/// An answer with a body and no headers.
pub fn say(status: u16, body: impl Into<Vec<u8>>) -> Say {
    Say::Answer(status, vec![], body.into())
}

/// An error as S3 writes it.
pub fn s3_error(status: u16, code: &str) -> Say {
    say(status, format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code><Message>Some text.</Message><RequestId>R</RequestId></Error>"))
}

/// An error as DynamoDB writes it.
pub fn table_error(status: u16, name: &str) -> Say {
    say(status, json!({ "__type": format!("com.amazonaws.dynamodb.v20120810#{name}"), "message": "Some text." }).to_string())
}

/// The service and a client that talks to it.
pub struct Script {
    pub aws: Aws,
    pub clock: Arc<At>,
    pub dir: tempfile::TempDir,
    heard: Arc<Mutex<Vec<Heard>>>,
    /// Connections: all, and those of them that have ended.
    conns: Arc<(AtomicUsize, AtomicUsize)>,
}

/// The service's certificate and TLS versions.
pub struct Tls {
    pub names: Vec<&'static str>,
    /// The number of the CA's key; the client trusts number 90.
    pub ca: u8,
    pub versions: Vec<&'static rustls::SupportedProtocolVersion>,
}

impl Default for Tls {
    fn default() -> Tls {
        Tls { names: vec![S3_HOST, TABLE_HOST], ca: 90, versions: vec![&rustls::version::TLS13] }
    }
}

impl Script {
    /// A service that answers request number N, from 0, with `answer(N, request)`.
    pub async fn new(answer: impl Fn(usize, &Heard) -> Say + Send + Sync + 'static) -> Script {
        Script::with(Tls::default(), answer).await
    }

    pub async fn with(tls: Tls, answer: impl Fn(usize, &Heard) -> Say + Send + Sync + 'static) -> Script {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(At(AtomicU64::new(NOW)));
        let place = Place { region: REGION.into(), table: TABLE.into(), bucket: BUCKET.into(), file: dir.path().join("aws.json") };
        let aws = Aws::trusting(place, Arc::clone(&clock) as Arc<dyn Clock>, roots(), port).unwrap();
        let script = Script { aws, clock, dir, heard: Arc::default(), conns: Arc::default() };
        script.keys(&access(&lent(1), NOW + 3_600, &["127.0.0.1"]));
        script.aws.refresh().unwrap();
        tokio::spawn(accept(listener, tls, Arc::new(answer), Arc::clone(&script.heard), Arc::clone(&script.conns)));
        script
    }

    /// Writes `aws.json`.
    pub fn keys(&self, file: &Json) {
        std::fs::write(self.dir.path().join("aws.json"), file.to_string()).unwrap();
    }

    pub fn heard(&self) -> Vec<Heard> {
        self.heard.lock().unwrap().clone()
    }

    /// All connections so far.
    pub fn conns(&self) -> usize {
        self.conns.0.load(Ordering::SeqCst)
    }

    /// Those that are open now.
    pub fn open(&self) -> usize {
        self.conns() - self.conns.1.load(Ordering::SeqCst)
    }
}

/// Waits until `is` says so, at most 5 s of real time. It keeps the runtime busy, so a paused clock stands still.
pub async fn until(what: &str, is: impl Fn() -> bool) {
    let began = std::time::Instant::now();
    while !is() {
        assert!(began.elapsed() < Duration::from_secs(5), "it never came: {what}");
        tokio::task::yield_now().await;
    }
}

/// Moves the clock by `by`, and lets all that this wakes run.
pub async fn pass(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
    settle().await;
}

/// Lets everything run that can, for a moment.
pub async fn settle() {
    let began = std::time::Instant::now();
    while began.elapsed() < Duration::from_millis(30) {
        tokio::task::yield_now().await;
    }
}

/// What the client trusts.
pub fn roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(Ca::new("test root", key_seed(90)).cert_der.into()).unwrap();
    roots
}

/// The service's side of TLS.
pub fn acceptor(tls: &Tls) -> tokio_rustls::TlsAcceptor {
    let leaf = Ca::new("test root", key_seed(tls.ca)).leaf(7, &tls.names, &[], key_seed(91));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&tls.versions).unwrap().with_no_client_auth();
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(leaf.key_pkcs8.into());
    let mut config = config.with_single_cert(vec![leaf.cert_der.into()], key).unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config).into()
}

type Answer = Arc<dyn Fn(usize, &Heard) -> Say + Send + Sync>;

async fn accept(listener: TcpListener, tls: Tls, answer: Answer, heard: Arc<Mutex<Vec<Heard>>>, conns: Arc<(AtomicUsize, AtomicUsize)>) {
    let acceptor = acceptor(&tls);
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        let (acceptor, answer, heard, conns) = (acceptor.clone(), Arc::clone(&answer), Arc::clone(&heard), Arc::clone(&conns));
        tokio::spawn(async move {
            let Ok(mut stream) = acceptor.accept(tcp).await else { return };
            let tls = stream.get_ref().1;
            assert_eq!(tls.alpn_protocol(), Some(&b"http/1.1"[..]));
            // A client that spoke 1.2 gets its answer like any other, so that the test for it sees it.
            if tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
                assert_eq!(tls.negotiated_key_exchange_group().map(|group| group.name()), Some(rustls::NamedGroup::X25519MLKEM768));
                assert_ne!(tls.handshake_kind(), Some(rustls::HandshakeKind::FullWithHelloRetryRequest));
            }
            let conn = conns.0.fetch_add(1, Ordering::SeqCst);
            while let Some(request) = request(&mut stream, conn).await {
                let said = match check(&request, &lent(1)) {
                    Ok(()) => {
                        let number = {
                            let mut heard = heard.lock().unwrap();
                            heard.push(request.clone());
                            heard.len() - 1
                        };
                        answer(number, &request)
                    }
                    Err(why) => panic!("a request that AWS would refuse: {why}"),
                };
                let sent = match said {
                    Say::Answer(status, headers, body) => {
                        let mut head = format!("HTTP/1.1 {status} Some Reason\r\n");
                        for (name, value) in &headers {
                            head.push_str(&format!("{name}: {value}\r\n"));
                        }
                        if !headers.iter().any(|(name, _)| *name == "content-length") {
                            head.push_str(&format!("content-length: {}\r\n", body.len()));
                        }
                        let body = if request.method == "HEAD" { vec![] } else { body };
                        stream.write_all(&[head.as_bytes(), b"\r\n", &body].concat()).await.is_ok() && stream.flush().await.is_ok()
                    }
                    Say::Raw(bytes) => {
                        let _ = stream.write_all(&bytes).await;
                        let _ = stream.shutdown().await;
                        false
                    }
                    Say::Stuck(bytes) => {
                        let _ = stream.write_all(&bytes).await;
                        let _ = stream.flush().await;
                        let _ = stream.read(&mut [0u8; 64]).await;
                        false
                    }
                };
                if !sent {
                    break;
                }
            }
            conns.1.fetch_add(1, Ordering::SeqCst);
        });
    }
}

/// The next request; None when the client has gone.
async fn request(stream: &mut (impl AsyncReadExt + Unpin), conn: usize) -> Option<Heard> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    let head = String::from_utf8(head).unwrap();
    let mut lines = head.trim_end().split("\r\n");
    let first: Vec<&str> = lines.next().unwrap().split(' ').collect();
    assert_eq!((first.len(), first[2]), (3, "HTTP/1.1"));
    let mut headers = BTreeMap::new();
    for line in lines {
        let (name, value) = line.split_once(": ").unwrap();
        assert!(headers.insert(name.to_lowercase(), value.to_string()).is_none(), "the header {name} twice");
    }
    if first[0] == "PUT" || first[0] == "POST" {
        assert!(headers.contains_key("content-length"), "S3 answers 411 to a PUT without a length");
    }
    let mut body = vec![0; headers.get("content-length").map_or(0, |n| n.parse().unwrap())];
    stream.read_exact(&mut body).await.ok()?;
    Some(Heard { conn, method: first[0].into(), target: first[1].into(), headers, body })
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes))
}

fn hmac(key: &[u8], text: &str) -> Vec<u8> {
    aws_lc_rs::hmac::sign(&aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key), text.as_bytes()).as_ref().to_vec()
}

/// The scope of a signature: its day, region and service.
fn scope(time: &str, service: &str) -> String {
    format!("{}/{REGION}/{service}/aws4_request", &time[..8])
}

/// Steps 2 to 4 of AWS's description: the text to sign, the key of the day, region and service, the signature.
fn signature(secret: &str, time: &str, service: &str, canonical: &str) -> String {
    let to_sign = format!("AWS4-HMAC-SHA256\n{time}\n{}\n{}", scope(time, service), sha256_hex(canonical.as_bytes()));
    let mut key = format!("AWS4{secret}").into_bytes();
    for part in [&time[..8], REGION, service, "aws4_request"] {
        key = hmac(&key, part);
    }
    hex::encode(hmac(&key, &to_sign))
}

/// Step 1: the canonical request. S3 takes the path as it was sent; so does DynamoDB, whose path is `/`.
fn canonical(method: &str, path: &str, mut query: Vec<(String, String)>, headers: &BTreeMap<String, String>, signed: &str, payload: &str) -> Result<String, String> {
    let encoded = |text: &str| -> String {
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.~".contains(&b);
        text.bytes().map(|b| if plain(b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
    };
    query.sort();
    let query: Vec<String> = query.iter().map(|(name, value)| format!("{}={}", encoded(name), encoded(value))).collect();
    let mut lines = String::new();
    for name in signed.split(';') {
        lines.push_str(&format!("{name}:{}\n", headers.get(name).ok_or(format!("{name} is signed and missing"))?.trim()));
    }
    Ok(format!("{method}\n{path}\n{}\n{lines}\n{signed}\n{payload}", query.join("&")))
}

/// A target's path, and its query with the %XX read. A `+` is a `+`.
fn parts(target: &str) -> (String, Vec<(String, String)>) {
    let read = |text: &str| -> String {
        let mut out = Vec::new();
        let mut bytes = text.bytes();
        while let Some(b) = bytes.next() {
            let digits = |a: Option<u8>, b: Option<u8>| u8::from_str_radix(&format!("{}{}", char::from(a.unwrap()), char::from(b.unwrap())), 16).unwrap();
            out.push(if b == b'%' { digits(bytes.next(), bytes.next()) } else { b });
        }
        String::from_utf8(out).unwrap()
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query = query.split('&').filter(|pair| !pair.is_empty()).map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (read(name), read(value))
    });
    (path.to_string(), query.collect())
}

/// What AWS checks of a request before anything else: the host, the keys, the hash of the body, the signature.
fn check(request: &Heard, keys: &Lent) -> Result<(), String> {
    let service = match request.headers.get("host").map(String::as_str) {
        Some(S3_HOST) => "s3",
        Some(TABLE_HOST) => "dynamodb",
        other => return Err(format!("the host {other:?}")),
    };
    let time = request.headers.get("x-amz-date").ok_or("no time")?;
    if request.headers.get("x-amz-security-token") != Some(&keys.token) {
        return Err("another session token".into());
    }
    let payload = sha256_hex(&request.body);
    if service == "s3" && request.headers.get("x-amz-content-sha256") != Some(&payload) {
        return Err("the hash of the body".into());
    }
    let given = request.headers.get("authorization").ok_or("no signature")?;
    let begin = format!("AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders=", keys.id, scope(time, service));
    let (signed, given) = given.strip_prefix(&begin).and_then(|rest| rest.split_once(", Signature=")).ok_or("the form of the signature")?;
    let must = |name: &str| name == "host" || name == "content-type" || name.starts_with("x-amz-") || name == "if-none-match" || name == "range";
    if let Some(name) = request.headers.keys().find(|name| must(name) && !signed.split(';').any(|s| s == name.as_str())) {
        return Err(format!("{name} is not signed"));
    }
    let (path, query) = parts(&request.target);
    let own = signature(&keys.secret, time, service, &canonical(&request.method, &path, query, &request.headers, signed, &payload)?);
    if own == given { Ok(()) } else { Err("the signature".into()) }
}

/// What S3 checks of a link that was used at `now` with the link's own headers. The answer is the path and the query without
/// what belongs to the signature.
pub fn check_link(link: &Link, method: &str, keys: &Lent, now: u64) -> Result<(String, Vec<(String, String)>), String> {
    let target = link.url.strip_prefix(&format!("https://{S3_HOST}")).ok_or("another host")?;
    let (path, query) = parts(target);
    let one = |name: &str| -> Result<String, String> {
        let found: Vec<&String> = query.iter().filter(|(n, _)| n == name).map(|(_, value)| value).collect();
        if let [value] = found[..] { Ok(value.clone()) } else { Err(format!("{name}: {} times", found.len())) }
    };
    let time = one("X-Amz-Date")?;
    if time != "20261228T050000Z" || now < NOW || now >= NOW + one("X-Amz-Expires")?.parse::<u64>().unwrap() {
        return Err("its time is over".into());
    }
    if one("X-Amz-Algorithm")? != "AWS4-HMAC-SHA256" || one("X-Amz-Security-Token")? != keys.token {
        return Err("another algorithm or session token".into());
    }
    if one("X-Amz-Credential")? != format!("{}/{}", keys.id, scope(&time, "s3")) {
        return Err("other keys".into());
    }
    let signed = one("X-Amz-SignedHeaders")?;
    let mut headers = link.headers.clone();
    headers.insert("host".into(), S3_HOST.into());
    if signed.split(';').ne(headers.keys().map(String::as_str)) {
        return Err(format!("it signs {signed}"));
    }
    let given = one("X-Amz-Signature")?;
    let rest: Vec<(String, String)> = query.into_iter().filter(|(name, _)| name != "X-Amz-Signature").collect();
    let own = signature(&keys.secret, &time, "s3", &canonical(method, &path, rest.clone(), &headers, &signed, "UNSIGNED-PAYLOAD")?);
    if own != given {
        return Err("the signature".into());
    }
    Ok((path, rest.into_iter().filter(|(name, _)| !name.starts_with("X-Amz-")).collect()))
}
