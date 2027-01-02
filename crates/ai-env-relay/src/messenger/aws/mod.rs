//! S3 and DynamoDB for the messenger: the only services this process calls, with the only rights it has in AWS. The keys
//! are of a role that can read and write one table and one bucket and delete nothing, last an hour, and come from a file
//! that a root unit writes. The server's firewall lets this process reach these two services and nothing else.
//!
//! TLS 1.3 only, Amazon's four roots only, the addresses of the file only. No answer is trusted for its size.
//!
//! A call has its turn at one of [`CONNS_MAX`] connections, of which one is the table's alone, a time limit for each
//! try, and at most [`REPEATS`] repeats after what can pass: a fault of the service, too many requests, a broken
//! connection. Whoever drops a call ends it: its connection is closed and nothing is repeated. A file has a connection of
//! its own beside those ([`stream`]).

use std::io::Read;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings, UriPathNormalizationMode,
};
use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Incoming};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::RootCertStore;
use rustls_pki_types::{ServerName, TrustAnchor};
use serde::Deserialize;
use tokio::net::TcpSocket;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsConnector;

pub mod dynamo;
pub mod s3;
#[cfg(test)]
mod script;
#[cfg(test)]
mod standin;
pub mod stream;

use crate::serve::Clock;

/// Connections to both services together, in use and idle.
pub const CONNS_MAX: usize = 4;
/// Of these the bucket has at most so many in use. The table always has one: the owner's switch is read there, and when S3
/// hangs, the messenger must not close for that.
const BUCKET_CONNS_MAX: usize = CONNS_MAX - 1;
/// The repeats of one call.
pub const REPEATS: u32 = 2;
/// An idle connection is used again within this time, and closed after it.
const IDLE: Duration = Duration::from_secs(15);
/// TCP and TLS to one address.
const CONNECT: Duration = Duration::from_secs(3);
/// One try of a call, its answer included.
const SMALL: Duration = Duration::from_secs(10);
/// A call waits this long for its turn.
const TURN: Duration = Duration::from_secs(10);
/// The longest pause before the first repeat; before the second it is four times as long.
const PAUSE_MS: u64 = 200;
/// Keys that end within this time count as ended.
const KEYS_END_S: u64 = 60;
/// The largest `aws.json`.
const FILE_MAX: u64 = 65_536;
/// hyper's buffer for one connection.
const BUFFER: usize = 65_536;
/// What one connection holds besides the requests and the answers: that buffer, and those of TLS for both directions.
pub const CONN_MEMORY: usize = 3 * BUFFER;
/// Hashes and JSON of more than this run outside the threads that also serve the calls to data sources.
const ASIDE: usize = 16_384;

/// Amazon's four roots, each by the SHA-256 of its public key as https://www.amazontrust.com/repository/ publishes it
/// ("SHA-256 hash of subject public key information"): Amazon Root CA 1 to 4. ai-env-cli's `bridge/tls.rs` holds the same.
const AMAZON_ROOT_KEYS: [(&str, &str); 4] = [
    ("Amazon Root CA 1", "fbe3018031f9586bcbf41727e417b7d1c45c2f47f93be372a17b96b50757d5a2"),
    ("Amazon Root CA 2", "7f4296fc5b6a4e3b35d3c369623e364ab1af381d8fa7121533c9d6c633ea2461"),
    ("Amazon Root CA 3", "36abc32656acfc645c61b71613c4bf21c787f5cabbee48348d58597803d7abc9"),
    ("Amazon Root CA 4", "f7ecded5c66047d28ed6466b543c40e0743abe81d109254dcf845d4c2c7853c5"),
];

/// Which table and which bucket, and where the keys come from.
#[derive(Debug, Clone)]
pub struct Place {
    /// The region.
    pub region: String,
    /// The table.
    pub table: String,
    /// The bucket.
    pub bucket: String,
    /// `aws.json`.
    pub file: PathBuf,
}

/// Why a call did not do its work. Its text names no key, no address and nothing of a message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// There are no keys, or they have ended.
    #[error("no keys for AWS")]
    NoKeys,
    /// The service was not reached, was too slow or had a fault of its own, also at the repeats. A change that was asked for
    /// may have happened.
    #[error("the service did not answer")]
    Unavailable,
    /// The service refused, with this error name (letters only).
    #[error("refused: {0}")]
    Refused(String),
    /// The answer is not of its form, or too large.
    #[error("an answer that is not of its form")]
    Malformed,
}

/// The client of both services.
#[derive(Clone)]
pub struct Aws {
    inner: Arc<Inner>,
}

impl Aws {
    /// A client that trusts Amazon's roots. It has no keys until [`Aws::refresh`].
    pub fn new(place: Place, clock: Arc<dyn Clock>) -> Result<Aws, String> {
        Aws::trusting(place, clock, amazon_roots()?, 443)
    }

    /// For the tests: other roots and another port. The names, the signatures and all the rest stay as they are.
    #[doc(hidden)]
    pub fn trusting(place: Place, clock: Arc<dyn Clock>, roots: RootCertStore, port: u16) -> Result<Aws, String> {
        let s3 = Host::of_bucket(&place.bucket, &place.region)?;
        let table = Host::new(format!("dynamodb.{}.amazonaws.com", label(&place.region)?))?;
        let inner = Inner {
            tls: connector(roots)?,
            place,
            clock,
            port,
            s3,
            table,
            access: RwLock::new(None),
            turns: Arc::new(Semaphore::new(CONNS_MAX)),
            bucket_turns: Arc::new(Semaphore::new(BUCKET_CONNS_MAX)),
            idle: Mutex::new(Vec::new()),
            address: AtomicUsize::new(0),
        };
        Ok(Aws { inner: Arc::new(inner) })
    }

    /// Reads the file again. A file that is missing or not of its form, or whose keys have ended, takes the keys away; the
    /// text says what is wrong and holds no value of it. Called every 5 s, never by a request.
    pub fn refresh(&self) -> Result<(), String> {
        lock(&self.inner.idle).retain(Idle::usable);
        let read = Access::read(&self.inner.place.file, unix(self.inner.clock.now())).map(Arc::new);
        *self.inner.access.write().unwrap_or_else(PoisonError::into_inner) = read.as_ref().ok().cloned();
        read.map(|_| ())
    }

    /// Until when the present keys are good, unix seconds: a minute before AWS ends them. None when there are none.
    pub fn keys_until(&self) -> Option<u64> {
        self.inner.access().ok().map(|access| access.until)
    }

    /// The table.
    pub fn table(&self) -> dynamo::Table {
        dynamo::Table::new(Arc::clone(&self.inner))
    }

    /// The bucket.
    pub fn bucket(&self) -> s3::Bucket {
        s3::Bucket::new(Arc::clone(&self.inner))
    }
}

/// A part of a host name: a region, or a bucket without dots.
fn label(text: &str) -> Result<&str, String> {
    let good = (3..=63).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    good.then_some(text).ok_or_else(|| "the messenger's region or bucket is not of its form".into())
}

fn unix(now: SystemTime) -> u64 {
    now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The SHA-256 of an anchor's public key. An anchor holds the content of its SubjectPublicKeyInfo without the SEQUENCE
/// around it.
fn key_sha256(anchor: &TrustAnchor<'_>) -> String {
    let content = anchor.subject_public_key_info.as_ref();
    let mut der = match (content.len(), content.len().to_be_bytes()) {
        (0..=0x7f, [.., n]) => vec![0x30, n],
        (0x80..=0xff, [.., n]) => vec![0x30, 0x81, n],
        (_, [.., high, low]) => vec![0x30, 0x82, high, low],
    };
    der.extend_from_slice(content);
    hex::encode(sha256(&der))
}

fn sha256(bytes: &[u8]) -> aws_lc_rs::digest::Digest {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
}

/// Amazon's four roots of Mozilla's list, and nothing else of it.
fn amazon_roots() -> Result<RootCertStore, String> {
    let found = |key: &str| webpki_roots::TLS_SERVER_ROOTS.iter().find(|anchor| key_sha256(anchor) == key).cloned();
    let roots: Option<Vec<TrustAnchor<'static>>> = AMAZON_ROOT_KEYS.iter().map(|(_, key)| found(key)).collect();
    Ok(RootCertStore { roots: roots.ok_or("webpki-roots holds not all of Amazon's roots")? })
}

/// TLS 1.3 on aws-lc-rs, HTTP/1.1, no certificate of its own. The hybrid key exchange comes first; its X25519 part serves
/// a service that has only that, without a second round.
fn connector(roots: RootCertStore) -> Result<TlsConnector, String> {
    let kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP384R1, kx_group::SECP256R1];
    let provider = CryptoProvider { kx_groups, ..default_provider() };
    let versions = rustls::ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(&[&rustls::version::TLS13]);
    let mut config = versions.map_err(|_| "no TLS 1.3")?.with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}

/// One of the two services.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Service {
    S3,
    Table,
}

/// A service's name: for the certificate, the `host` header and the signature.
struct Host {
    name: String,
    server: ServerName<'static>,
}

impl Host {
    fn new(name: String) -> Result<Host, String> {
        let server = ServerName::try_from(name.clone()).map_err(|_| "the messenger's region or bucket makes no host name")?;
        Ok(Host { name, server })
    }

    fn of_bucket(bucket: &str, region: &str) -> Result<Host, String> {
        Host::new(format!("{}.s3.{}.amazonaws.com", label(bucket)?, label(region)?))
    }
}

/// `aws.json`, as the root unit writes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessFile {
    v: u32,
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expires_at: u64,
    s3: Vec<Ipv4Addr>,
    dynamodb: Vec<Ipv4Addr>,
}

/// The keys and the addresses. No `Debug`, on purpose.
struct Access {
    keys: Credentials,
    until: u64,
    s3: Vec<Ipv4Addr>,
    table: Vec<Ipv4Addr>,
}

impl Access {
    /// The file at `path`. No fault repeats a value of it, so serde's own texts stay here: they quote what they found.
    fn read(path: &Path, now: u64) -> Result<Access, String> {
        let mut bytes = Vec::new();
        let read = std::fs::File::open(path).and_then(|file| file.take(FILE_MAX + 1).read_to_end(&mut bytes));
        read.map_err(|e| format!("aws.json cannot be read: {}", e.kind()))?;
        if bytes.len() as u64 > FILE_MAX {
            return Err(format!("aws.json is larger than {FILE_MAX} bytes"));
        }
        let file: AccessFile = serde_json::from_slice(&bytes).map_err(|e| format!("aws.json is not of its form (line {}, column {})", e.line(), e.column()))?;
        if file.v != 1 {
            return Err("aws.json is of another version".into());
        }
        let printable = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic());
        if ![&file.access_key_id, &file.secret_access_key, &file.session_token].into_iter().all(|text| printable(text)) {
            return Err("aws.json holds an empty or unprintable key".into());
        }
        if file.s3.is_empty() || file.dynamodb.is_empty() {
            return Err("aws.json names no address of a service".into());
        }
        let until = file.expires_at.saturating_sub(KEYS_END_S);
        if until <= now {
            return Err("the keys in aws.json have ended".into());
        }
        let keys = Credentials::new(file.access_key_id, file.secret_access_key, Some(file.session_token), None, "ai-env-relay");
        Ok(Access { keys, until, s3: file.s3, table: file.dynamodb })
    }

    fn addresses(&self, service: Service) -> &[Ipv4Addr] {
        match service {
            Service::S3 => &self.s3,
            Service::Table => &self.table,
        }
    }
}

/// A connection and the task that moves its bytes, which ends with it.
struct Conn<B = Full<Bytes>> {
    send: SendRequest<B>,
    task: JoinHandle<()>,
}

impl<B> Drop for Conn<B> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A connection between two calls.
struct Idle {
    service: Service,
    conn: Conn,
    since: Instant,
}

impl Idle {
    fn usable(&self) -> bool {
        self.since.elapsed() < IDLE && !self.conn.send.is_closed()
    }
}

/// A request, before the signature that each try gets of its own.
struct Ask {
    service: Service,
    method: Method,
    /// The path and the query, encoded.
    target: String,
    /// All but `host`, `content-length` and what the signature adds.
    headers: Vec<(&'static str, String)>,
    body: Bytes,
    /// The SHA-256 of `body`, hex.
    hash: String,
    /// The time for one try.
    within: Duration,
    /// The longest answer; a longer one is a fault.
    most: usize,
    /// Whether an answer tells of something that can pass.
    passing: fn(&Reply) -> Option<Passing>,
}

/// A refusal that the same request can get past a moment later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Passing {
    /// The service did nothing.
    Undone,
    /// The service may have done what was asked.
    Doubtful,
}

/// An answer.
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
    /// An earlier try of this call may have done what was asked, although it brought no answer.
    doubtful: bool,
}

/// Whoever holds one may have one connection.
struct Turn {
    _any: OwnedSemaphorePermit,
    /// For a call to the bucket.
    _bucket: Option<OwnedSemaphorePermit>,
}

struct Inner {
    place: Place,
    clock: Arc<dyn Clock>,
    tls: TlsConnector,
    port: u16,
    s3: Host,
    table: Host,
    access: RwLock<Option<Arc<Access>>>,
    /// A permit for each [`Turn`]. The idle connections take the places of the free permits.
    turns: Arc<Semaphore>,
    /// The bucket's share of them, which it takes first.
    bucket_turns: Arc<Semaphore>,
    idle: Mutex<Vec<Idle>>,
    /// The place in the list of addresses for the next connection. It moves on when an address failed.
    address: AtomicUsize,
}

impl Inner {
    /// The keys, while they are good.
    fn access(&self) -> Result<Arc<Access>, Fault> {
        let access = self.access.read().unwrap_or_else(PoisonError::into_inner).clone();
        access.filter(|access| unix(self.clock.now()) < access.until).ok_or(Fault::NoKeys)
    }

    fn host(&self, service: Service) -> &Host {
        match service {
            Service::S3 => &self.s3,
            Service::Table => &self.table,
        }
    }

    /// A turn, in the order of asking.
    async fn turn(&self, service: Service) -> Result<Turn, Fault> {
        let turn = async {
            let bucket = match service {
                Service::S3 => Some(Arc::clone(&self.bucket_turns).acquire_owned().await?),
                Service::Table => None,
            };
            Ok(Turn { _any: Arc::clone(&self.turns).acquire_owned().await?, _bucket: bucket })
        };
        timeout(TURN, turn).await.map_err(|_| Fault::Unavailable)?.map_err(|_: AcquireError| Fault::Unavailable)
    }

    /// Asks, and repeats what can pass. The answer may be a refusal.
    async fn call(&self, ask: &Ask) -> Result<Reply, Fault> {
        let access = self.access()?;
        let _turn = self.turn(ask.service).await?;
        let mut doubtful = false;
        for repeat in 0..=REPEATS {
            if repeat > 0 {
                tokio::time::sleep(pause(repeat)).await;
            }
            let mut sent = false;
            match timeout(ask.within, self.once(ask, &access, &mut sent)).await {
                Ok(Ok(mut reply)) => match (ask.passing)(&reply) {
                    None => {
                        reply.doubtful = doubtful;
                        return Ok(reply);
                    }
                    Some(passing) => doubtful |= passing == Passing::Doubtful,
                },
                Ok(Err(Fault::Unavailable)) | Err(_) => {
                    self.address.fetch_add(1, Ordering::Relaxed);
                    doubtful |= sent;
                }
                Ok(Err(fault)) => return Err(fault),
            }
        }
        Err(Fault::Unavailable)
    }

    /// One try. `sent` tells whether the service may have the request.
    async fn once(&self, ask: &Ask, access: &Access, sent: &mut bool) -> Result<Reply, Fault> {
        let mut conn = self.connection(ask.service, access).await?;
        let request = self.signed(self.host(ask.service), ask, ask.body.len() as u64, Full::new(ask.body.clone()), access)?;
        *sent = true;
        let answer = conn.send.try_send_request(request).await.map_err(|e| {
            // hyper gives a request back that never left, as when the service had closed an idle connection.
            *sent = e.message().is_none();
            Fault::Unavailable
        })?;
        let (head, body) = answer.into_parts();
        let body = whole(body, ask.most).await?;
        self.keep(ask.service, conn);
        Ok(Reply { status: head.status, headers: head.headers, body, doubtful: false })
    }

    /// An idle connection to the service, or a new one. The caller has its turn.
    async fn connection(&self, service: Service, access: &Access) -> Result<Conn, Fault> {
        while let Some(mut conn) = self.idle(service) {
            if conn.send.ready().await.is_ok() {
                return Ok(conn);
            }
        }
        self.fresh(service, self.host(service), access, None).await
    }

    /// A new connection, to the first of the service's addresses that answers. `host`: which of the service's names.
    async fn fresh<B>(&self, service: Service, host: &Host, access: &Access, buffers: Option<u32>) -> Result<Conn<B>, Fault>
    where
        B: Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let addresses = access.addresses(service);
        for _ in addresses {
            let ip = addresses[self.address.load(Ordering::Relaxed) % addresses.len()];
            if let Ok(Some(conn)) = timeout(CONNECT, self.dial(host, ip, buffers)).await {
                return Ok(conn);
            }
            self.address.fetch_add(1, Ordering::Relaxed);
        }
        Err(Fault::Unavailable)
    }

    /// The idle connection to the service that was used last. If there is none, it makes room for a new one.
    fn idle(&self, service: Service) -> Option<Conn> {
        let mut idle = lock(&self.idle);
        idle.retain(Idle::usable);
        if let Some(at) = idle.iter().rposition(|i| i.service == service) {
            return Some(idle.remove(at).conn);
        }
        let over = idle.len().saturating_sub(self.turns.available_permits());
        idle.drain(..over);
        None
    }

    /// Keeps a connection whose last answer was read to its end.
    fn keep(&self, service: Service, conn: Conn) {
        lock(&self.idle).push(Idle { service, conn, since: Instant::now() });
    }

    /// A connection to one address. The service must show a certificate for `host`, whatever the address. `buffers`: what
    /// the kernel may hold of it in each direction, where by itself it would take megabytes.
    async fn dial<B>(&self, host: &Host, ip: Ipv4Addr, buffers: Option<u32>) -> Option<Conn<B>>
    where
        B: Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let socket = TcpSocket::new_v4().ok()?;
        if let Some(bytes) = buffers {
            socket.set_send_buffer_size(bytes).ok()?;
            socket.set_recv_buffer_size(bytes).ok()?;
        }
        let tcp = socket.connect((ip, self.port).into()).await.ok()?;
        tcp.set_nodelay(true).ok()?;
        let tls = self.tls.connect(host.server.clone(), tcp).await.ok()?;
        let (send, conn) = http1::Builder::new().max_buf_size(BUFFER).handshake(TokioIo::new(tls)).await.ok()?;
        let task = tokio::spawn(async move {
            let _ = conn.await;
        });
        Some(Conn { send, task })
    }

    /// `ask` with its signature, version 4, in the headers. `body` has `length` bytes, whose hash `ask` has.
    fn signed<B>(&self, host: &Host, ask: &Ask, length: u64, body: B, access: &Access) -> Result<Request<B>, Fault> {
        let host = &host.name;
        let length = length.to_string();
        let mut headers = vec![("host", host.as_str())];
        // hyper leaves the length of an empty body out, and S3 wants it for a PUT.
        if ask.method == Method::PUT || ask.method == Method::POST {
            headers.push(("content-length", &length));
        }
        headers.extend(ask.headers.iter().map(|(name, value)| (*name, value.as_str())));
        let mut settings = SigningSettings::default();
        if ask.service == Service::S3 {
            settings.percent_encoding_mode = PercentEncodingMode::Single;
            settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
            settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        }
        let name = match ask.service {
            Service::S3 => "s3",
            Service::Table => "dynamodb",
        };
        let keys = access.keys.clone().into();
        let params = aws_sigv4::sign::v4::SigningParams::builder().identity(&keys).region(&self.place.region).name(name).time(self.clock.now()).settings(settings);
        let params = params.build().map_err(unsigned)?.into();
        let url = format!("https://{host}{}", ask.target);
        let signable = SignableRequest::new(ask.method.as_str(), &url, headers.iter().copied(), SignableBody::Precomputed(ask.hash.clone())).map_err(unsigned)?;
        let signature = aws_sigv4::http_request::sign(signable, &params).map_err(unsigned)?.into_parts().0;
        let mut request = Request::builder().method(&ask.method).uri(&ask.target);
        for (name, value) in headers.into_iter().chain(signature.headers()) {
            request = request.header(name, value);
        }
        request.body(body).map_err(unsigned)
    }
}

/// A request that cannot be written or signed. What the libraries say of it can quote it, so it stays here.
fn unsigned<E>(_: E) -> Fault {
    Fault::Refused("NotSigned".into())
}

/// The service's name for a refusal. Nothing else of an answer gets into a text of ours.
fn refused(code: &str) -> Fault {
    match code {
        "ExpiredToken" | "ExpiredTokenException" => Fault::NoKeys,
        _ if (1..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphabetic()) => Fault::Refused(code.into()),
        _ => Fault::Refused("Unnamed".into()),
    }
}

/// The pause before a repeat: a random part of at most 200 ms, then of at most 800, and at least a quarter of that.
fn pause(repeat: u32) -> Duration {
    let most = PAUSE_MS * 4u64.pow(repeat.saturating_sub(1));
    let mut random = [0u8; 2];
    // Without random bytes it is the shortest one.
    let _ = aws_lc_rs::rand::fill(&mut random);
    Duration::from_millis(most / 4 + most * 3 / 4 * u64::from(u16::from_be_bytes(random)) / u64::from(u16::MAX))
}

/// The next bytes of a body; None at its end.
async fn data(body: &mut Incoming) -> Result<Option<Bytes>, Fault> {
    while let Some(frame) = body.frame().await {
        if let Ok(bytes) = frame.map_err(|_| Fault::Unavailable)?.into_data() {
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

/// All of a body, if it is not longer than `most`.
async fn whole(mut body: Incoming, most: usize) -> Result<Vec<u8>, Fault> {
    let told = usize::try_from(body.size_hint().lower()).unwrap_or(usize::MAX);
    if told > most {
        return Err(Fault::Malformed);
    }
    let mut bytes = Vec::with_capacity(told);
    while let Some(piece) = data(&mut body).await? {
        if bytes.len() + piece.len() > most {
            return Err(Fault::Malformed);
        }
        bytes.extend_from_slice(&piece);
    }
    Ok(bytes)
}

/// Runs work on this many bytes, and much of it on a thread of its own.
async fn aside<T: Send + 'static>(bytes: usize, work: impl FnOnce() -> T + Send + 'static) -> Result<T, Fault> {
    if bytes <= ASIDE {
        return Ok(work());
    }
    tokio::task::spawn_blocking(work).await.map_err(|_| Fault::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::script::{access, lent, pass, s3_error, say, settle, table_error, until, Heard, Say, Script, Tls, NOW, S3_HOST, TABLE_HOST};
    use super::*;
    use serde_json::{json, Value as Json};
    use std::sync::atomic::AtomicBool;
    use tokio::io::AsyncReadExt;

    /// Short of a limit by this much: the tests take some real time too, and the clock runs in it.
    const MOMENT: Duration = Duration::from_secs(1);

    fn head_ok() -> Say {
        Say::Answer(200, vec![("content-length", "5".into()), ("x-amz-version-id", "v1".into())], vec![])
    }

    /// An empty item or an empty head, whatever is asked.
    fn nothing(_: usize, heard: &Heard) -> Say {
        if heard.method == "HEAD" { head_ok() } else { say(200, "{}") }
    }

    fn key() -> dynamo::Key {
        dynamo::Key { pk: "A".into(), sk: "B".into() }
    }

    /// When this fails at an update of webpki-roots, Mozilla dropped or changed one of them: read Amazon's page before the
    /// update is taken.
    #[test]
    fn it_trusts_the_four_roots_that_amazon_publishes_and_no_other() {
        let roots = amazon_roots().unwrap().roots;
        assert_eq!(roots.len(), 4);
        for (root, (name, key)) in roots.iter().zip(AMAZON_ROOT_KEYS) {
            assert_eq!(key_sha256(root), key);
            assert!(root.subject.ends_with(name.as_bytes()), "the subject's last attribute is its name");
        }
    }

    #[tokio::test]
    async fn it_speaks_tls_1_3_only_and_only_with_the_services_own_names() {
        async fn faults(tls: Tls) -> (Option<Fault>, Option<Fault>) {
            let script = Script::with(tls, nothing).await;
            (script.aws.bucket().head("k").await.err(), script.aws.table().get(&key()).await.err())
        }
        let refused = Some(Fault::Unavailable);
        assert_eq!(faults(Tls::default()).await, (None, None));
        assert_eq!(faults(Tls { names: vec![S3_HOST], ..Tls::default() }).await, (None, refused.clone()), "a certificate for the other service");
        assert_eq!(faults(Tls { names: vec![TABLE_HOST, "s3.eu-test-1.amazonaws.com"], ..Tls::default() }).await, (refused.clone(), None), "S3, but not this bucket");
        assert_eq!(faults(Tls { ca: 92, ..Tls::default() }).await, (refused.clone(), refused.clone()), "another authority");
        assert_eq!(faults(Tls { versions: vec![&rustls::version::TLS12], ..Tls::default() }).await, (refused.clone(), refused), "TLS 1.2");
    }

    #[test]
    fn a_region_or_bucket_that_makes_no_host_name_is_refused() {
        let with = |region: &str, bucket: &str| {
            let place = Place { region: region.into(), table: "t".into(), bucket: bucket.into(), file: PathBuf::new() };
            Aws::new(place, Arc::new(crate::serve::SystemClock)).map(|_| ())
        };
        assert_eq!(with("eu-test-1", "alpha-bucket"), Ok(()));
        for (region, bucket) in [("", "alpha"), ("eu.example.com/", "alpha"), ("eu-test-1", "a.b"), ("eu-test-1", "Alpha"), ("eu-test-1", "alpha/x"), ("eu-test-1", "")] {
            assert!(with(region, bucket).is_err(), "{region:?} {bucket:?}");
        }
    }

    /// Every fault takes the keys away, and no text repeats a value of the file.
    #[tokio::test]
    async fn a_file_that_is_missing_or_not_of_its_form_takes_the_keys_away() {
        let script = Script::new(nothing).await;
        let path = script.dir.path().join("aws.json");
        let good = access(&lent(1), NOW + 3_600, &["127.0.0.1"]);
        let with = |name: &str, value: Json| {
            let mut file = good.clone();
            file[name] = value;
            file.to_string().into_bytes()
        };
        let mut long = good.to_string().into_bytes();
        long.resize(65_537, b' ');
        let secret = lent(1).secret;
        let bad = [
            ("empty", vec![]),
            ("an unknown field", with("more", json!(1))),
            ("another version", with("v", json!(2))),
            ("a key that is a number", with("access_key_id", json!(7))),
            ("a key in the place of the time", with("expires_at", json!(secret))),
            ("an empty key", with("session_token", json!(""))),
            ("a key with a line end", with("session_token", json!(format!("{secret}\n")))),
            ("no address", with("s3", json!([]))),
            ("no address of the table", with("dynamodb", json!([]))),
            ("IPv6", with("s3", json!(["::1"]))),
            ("a name", with("dynamodb", json!([TABLE_HOST]))),
            ("too long", long.clone()),
            ("half of it", good.to_string().into_bytes()[..200].to_vec()),
            ("ended", with("expires_at", json!(NOW - 1))),
            ("ends within a minute", with("expires_at", json!(NOW + 60))),
        ];
        for (what, file) in bad {
            std::fs::write(&path, good.to_string()).unwrap();
            assert_eq!(script.aws.refresh(), Ok(()));
            assert_eq!(script.aws.keys_until(), Some(NOW + 3_540));
            std::fs::write(&path, file).unwrap();
            let text = script.aws.refresh().expect_err(what);
            for value in [&lent(1).id, &secret, &lent(1).token, "127.0.0.1", TABLE_HOST, "more"] {
                assert!(!text.contains(value), "{what}: {text}");
            }
            assert_eq!(script.aws.keys_until(), None, "{what}");
            assert_eq!(script.aws.table().get(&key()).await, Err(Fault::NoKeys), "{what}");
            assert_eq!(script.aws.bucket().download("k", "v", 1).await.err(), Some(Fault::NoKeys), "{what}");
        }
        long.truncate(65_536);
        std::fs::write(&path, long).unwrap();
        assert_eq!(script.aws.refresh(), Ok(()), "the longest one");
        std::fs::remove_file(&path).unwrap();
        assert!(script.aws.refresh().unwrap_err().starts_with("aws.json cannot be read"));
        assert_eq!(script.aws.keys_until(), None);
        assert!(script.heard().is_empty());
    }

    /// Between two looks at the file the clock alone ends them, a minute early.
    #[tokio::test]
    async fn keys_end_a_minute_before_their_time() {
        let script = Script::new(nothing).await;
        script.clock.0.store(NOW + 3_539, Ordering::SeqCst);
        assert_eq!(script.aws.table().get(&key()).await, Ok(None));
        script.clock.0.store(NOW + 3_540, Ordering::SeqCst);
        assert_eq!(script.aws.table().get(&key()).await, Err(Fault::NoKeys));
        assert_eq!(script.aws.keys_until(), None);
    }

    /// The next call signs with the new keys.
    #[tokio::test]
    async fn new_keys_count_from_the_next_look_on() {
        let script = Script::new(nothing).await;
        script.keys(&access(&lent(2), NOW + 7_200, &["127.0.0.1"]));
        assert_eq!(script.aws.keys_until(), Some(NOW + 3_540));
        script.aws.refresh().unwrap();
        assert_eq!(script.aws.keys_until(), Some(NOW + 7_140));
        let ask = s3::ask(Method::GET, "/k".into());
        let request = script.aws.inner.signed(script.aws.inner.host(ask.service), &ask, 0, (), &script.aws.inner.access().unwrap()).unwrap();
        let header = |name: &str| request.headers()[name].to_str().unwrap().to_string();
        assert_eq!(header("x-amz-security-token"), lent(2).token);
        assert!(header("authorization").contains(&format!("Credential={}/", lent(2).id)));
    }

    /// No system connects to 224.0.0.1, an address for groups, and it says so at once.
    #[tokio::test]
    async fn it_goes_to_the_next_address_when_one_does_not_connect_and_stays_there() {
        let script = Script::new(|n, heard| if n == 1 { Say::Raw(vec![]) } else { nothing(n, heard) }).await;
        script.keys(&access(&lent(1), NOW + 3_600, &["224.0.0.1", "127.0.0.1"]));
        script.aws.refresh().unwrap();
        assert_eq!(script.aws.table().get(&key()).await, Ok(None));
        assert_eq!(script.aws.inner.address.load(Ordering::Relaxed), 1, "the first one failed");
        assert_eq!(script.aws.bucket().head("k").await.unwrap().unwrap().size, 5);
        assert_eq!(script.aws.inner.address.load(Ordering::Relaxed), 3, "this one hung up, and the first failed again");
        script.keys(&access(&lent(1), NOW + 3_600, &["224.0.0.1"]));
        script.aws.refresh().unwrap();
        lock(&script.aws.inner.idle).clear();
        assert_eq!(script.aws.table().get(&key()).await, Err(Fault::Unavailable), "no address answers");
    }

    #[tokio::test]
    async fn a_connection_is_used_again_for_15_seconds_and_by_its_own_service_only() {
        let script = Script::new(nothing).await;
        let (table, bucket) = (script.aws.table(), script.aws.bucket());
        table.get(&key()).await.unwrap();
        table.get(&key()).await.unwrap();
        bucket.head("k").await.unwrap();
        table.get(&key()).await.unwrap();
        assert_eq!(script.heard().iter().map(|h| h.conn).collect::<Vec<_>>(), [0, 0, 1, 0]);
        pass(Duration::from_secs(14)).await;
        table.get(&key()).await.unwrap();
        assert_eq!(script.conns(), 2, "14 s later");
        pass(Duration::from_secs(15)).await;
        assert_eq!(script.open(), 2);
        script.aws.refresh().unwrap();
        until("the look at the file closes what was idle too long", || script.open() == 0).await;
        table.get(&key()).await.unwrap();
        assert_eq!(script.conns(), 3);
        pass(Duration::from_secs(15)).await;
        table.get(&key()).await.unwrap();
        assert_eq!(script.conns(), 4, "and a call does not take it either");
    }

    /// The service closes an idle connection, as S3 does: the next call takes a new one, and this is no repeat.
    #[tokio::test]
    async fn a_connection_that_the_service_closed_is_not_used_again() {
        let script = Script::new(|n, heard| {
            if n == 0 { Say::Raw(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}".to_vec()) } else { nothing(n, heard) }
        })
        .await;
        script.aws.table().get(&key()).await.unwrap();
        until("the end of the connection", || script.open() == 0).await;
        script.aws.table().get(&key()).await.unwrap();
        assert_eq!((script.heard().len(), script.conns()), (2, 2));
    }

    #[tokio::test]
    async fn there_are_never_more_than_four_connections_and_a_call_waits_in_order() {
        let gate = Arc::new(AtomicBool::new(false));
        let script = Script::new(|n, heard| if n < 4 { Say::Stuck(vec![]) } else { nothing(n, heard) }).await;
        let mut calls = Vec::new();
        for n in 0..7 {
            let table = script.aws.table();
            let gate = Arc::clone(&gate);
            calls.push(tokio::spawn(async move {
                let got = table.get(&dynamo::Key { pk: n.to_string(), sk: "B".into() }).await;
                assert!(gate.load(Ordering::SeqCst), "call {n} ended before a turn was free");
                got
            }));
            settle().await;
        }
        assert_eq!((script.conns(), script.heard().len()), (4, 4), "the other three wait");
        gate.store(true, Ordering::SeqCst);
        calls[0].abort();
        for call in calls.drain(4..) {
            assert_eq!(call.await.unwrap(), Ok(None));
        }
        let order: Vec<String> = script.heard()[4..].iter().map(|h| h.json()["Key"]["pk"]["S"].as_str().unwrap().to_string()).collect();
        assert_eq!(order, ["4", "5", "6"]);
        assert_eq!(script.open(), 4);
        // An idle connection makes room for one to the other service.
        script.aws.bucket().head("k").await.unwrap();
        until("the fifth takes the place of the idle one", || script.open() == 4 && script.conns() == 6).await;
    }

    /// S3 hangs: its calls take three connections and wait for no fourth one, and the table goes on.
    #[tokio::test]
    async fn a_call_that_gets_no_turn_in_10_seconds_gives_up_and_the_table_always_has_one() {
        let script = Script::new(|_, heard| if heard.target == "/b" { Say::Stuck(vec![]) } else { say(200, "{}") }).await;
        let copies: Vec<_> = (0..4).map(|_| {
            let bucket = script.aws.bucket();
            tokio::spawn(async move { bucket.copy("a", "v", "b", "c").await })
        }).collect();
        until("three copies", || script.heard().len() == 3).await;
        settle().await;
        assert_eq!(script.aws.table().get(&key()).await, Ok(None));
        pass(Duration::from_secs(10) - MOMENT).await;
        assert!(copies.iter().all(|copy| !copy.is_finished()));
        pass(MOMENT).await;
        until("the end of the wait", || copies.iter().any(JoinHandle::is_finished)).await;
        assert_eq!(script.aws.table().get(&key()).await, Ok(None));
        assert_eq!((script.heard().len(), script.open()), (5, 4), "three copies and two looks at the table");
        for copy in copies {
            if copy.is_finished() {
                assert_eq!(copy.await.unwrap(), Err(Fault::Unavailable));
            } else {
                copy.abort();
            }
        }
        until("the turns of the bucket", || script.aws.inner.bucket_turns.available_permits() == BUCKET_CONNS_MAX).await;
    }

    /// Moves the clock by a try and the pause after it, twice, and expects three tries of `within`.
    async fn three_tries_of<T: Send + 'static>(script: &Script, within: Duration, call: impl std::future::Future<Output = T> + Send + 'static) -> T {
        let call = tokio::spawn(call);
        for tries in 1..=3 {
            until("the request", || script.heard().len() == tries).await;
            settle().await;
            pass(within - MOMENT).await;
            assert_eq!((script.open(), script.heard().len(), call.is_finished()), (1, tries, false), "try {tries} has a moment left");
            pass(MOMENT).await;
            until("the connection's end", || script.open() == 0).await;
            pass(Duration::from_millis(800)).await;
        }
        assert_eq!(script.heard().len(), 3, "two repeats and no more");
        call.await.unwrap()
    }

    #[tokio::test]
    async fn a_try_has_10_seconds_and_a_copy_60_and_there_are_two_repeats() {
        let script = Script::new(|_, _| Say::Stuck(vec![])).await;
        let table = script.aws.table();
        assert_eq!(three_tries_of(&script, Duration::from_secs(10), async move { table.get(&key()).await }).await, Err(Fault::Unavailable));
        // An answer that stops in the middle is none.
        let script = Script::new(|_, _| Say::Stuck(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{".to_vec())).await;
        let table = script.aws.table();
        assert_eq!(three_tries_of(&script, Duration::from_secs(10), async move { table.get(&key()).await }).await, Err(Fault::Unavailable));
        let script = Script::new(|_, _| Say::Stuck(vec![])).await;
        let bucket = script.aws.bucket();
        assert_eq!(three_tries_of(&script, Duration::from_secs(60), async move { bucket.copy("a", "v", "b", "c").await }).await, Err(Fault::Unavailable));
    }

    /// A listener that never accepts TLS: the connection is there, the handshake is not.
    #[tokio::test]
    async fn an_address_has_3_seconds_to_connect() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let script = Script::new(nothing).await;
        let place = script.aws.inner.place.clone();
        let aws = Aws::trusting(place, Arc::clone(&script.clock) as Arc<dyn Clock>, RootCertStore::empty(), silent.local_addr().unwrap().port()).unwrap();
        aws.refresh().unwrap();
        let table = aws.table();
        let call = tokio::spawn(async move { table.get(&key()).await });
        for tries in 0..3 {
            let (mut tcp, _) = silent.accept().await.unwrap();
            settle().await;
            pass(Duration::from_secs(3) - MOMENT).await;
            assert_eq!(aws.inner.address.load(Ordering::Relaxed), 2 * tries, "it still waits");
            pass(MOMENT).await;
            assert_eq!(aws.inner.address.load(Ordering::Relaxed), 2 * tries + 2);
            let mut hello = Vec::new();
            tcp.read_to_end(&mut hello).await.unwrap();
            assert!(!hello.is_empty());
            pass(Duration::from_millis(800)).await;
        }
        assert_eq!(call.await.unwrap(), Err(Fault::Unavailable));
    }

    #[tokio::test]
    async fn what_can_pass_is_asked_again_twice_and_a_refusal_never() {
        type Fails = (&'static str, fn() -> Say);
        let faults: [Fails; 6] = [
            ("500", || table_error(500, "InternalServerError")),
            ("503 without a form", || say(503, "<html>")),
            ("throttled", || table_error(400, "ThrottlingException")),
            ("too much", || table_error(400, "ProvisionedThroughputExceededException")),
            ("no answer", || Say::Raw(vec![])),
            ("half an answer", || Say::Raw(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{".to_vec())),
        ];
        let mut all = tokio::task::JoinSet::new();
        for (what, fault) in faults {
            all.spawn(async move {
                let script = Script::new(move |n, heard| if n < 2 { fault() } else { nothing(n, heard) }).await;
                assert_eq!(script.aws.table().get(&key()).await, Ok(None), "{what}");
                assert_eq!(script.heard().len(), 3, "{what}");
                let script = Script::new(move |_, _| fault()).await;
                assert_eq!(script.aws.table().get(&key()).await, Err(Fault::Unavailable), "{what}");
                assert_eq!(script.heard().len(), 3, "{what}");
            });
        }
        all.join_all().await;
        for (name, fault) in [("ValidationException", Fault::Refused("ValidationException".into())), ("ExpiredTokenException", Fault::NoKeys), ("Bad name/1", Fault::Refused("Unnamed".into()))] {
            let script = Script::new(move |_, _| table_error(400, name)).await;
            assert_eq!(script.aws.table().get(&key()).await, Err(fault));
            assert_eq!(script.heard().len(), 1, "{name}");
        }
    }

    #[test]
    fn the_pauses_are_short_random_and_growing() {
        let (first, second): (Vec<_>, Vec<_>) = (0..200).map(|_| (pause(1).as_millis(), pause(2).as_millis())).unzip();
        assert!(first.iter().all(|ms| (50..=200).contains(ms)) && second.iter().all(|ms| (200..=800).contains(ms)));
        assert!(first.iter().collect::<std::collections::BTreeSet<_>>().len() > 20, "each time another");
    }

    /// A caller that has gone: the connection closes at once, and there is no repeat.
    #[tokio::test]
    async fn dropping_a_call_ends_it() {
        let script = Script::new(|n, _| if n == 0 { Say::Stuck(vec![]) } else { s3_error(503, "SlowDown") }).await;
        let table = script.aws.table();
        let call = tokio::spawn(async move { table.get(&key()).await });
        until("the request", || script.heard().len() == 1).await;
        call.abort();
        until("the end of the connection", || script.open() == 0).await;
        let table = script.aws.table();
        let call = tokio::spawn(async move { table.get(&key()).await });
        until("the request", || script.heard().len() == 2).await;
        call.abort();
        settle().await;
        pass(Duration::from_secs(1)).await;
        assert_eq!(script.heard().len(), 2, "dropped in its pause");
        assert_eq!(script.aws.inner.turns.available_permits(), 4);
    }

    /// hyper alone would wait until the service has taken what is still to be written.
    #[tokio::test]
    async fn dropping_a_call_ends_it_also_when_the_service_stops_reading() {
        let deaf = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let script = Script::new(nothing).await;
        let place = script.aws.inner.place.clone();
        let aws = Aws::trusting(place, Arc::clone(&script.clock) as Arc<dyn Clock>, script::roots(), deaf.local_addr().unwrap().port()).unwrap();
        aws.refresh().unwrap();
        let tasks = || tokio::runtime::Handle::current().metrics().num_alive_tasks();
        let before = tasks();
        let call = tokio::spawn(async move { aws.bucket().put("k", vec![0; 16 * 1_024 * 1_024].into(), "text/plain").await });
        let _open = script::acceptor(&Tls::default()).accept(deaf.accept().await.unwrap().0).await.unwrap();
        until("the call and its connection", || tasks() == before + 2).await;
        settle().await;
        assert!(!call.is_finished());
        call.abort();
        until("the end of both", || tasks() == before).await;
    }

    #[test]
    fn no_text_of_a_fault_says_more_than_its_kind() {
        for (fault, text) in [
            (refused("AccessDenied"), "refused: AccessDenied"),
            (refused("https://x.test"), "refused: Unnamed"),
            (refused(&"A".repeat(65)), "refused: Unnamed"),
            (refused(""), "refused: Unnamed"),
            (refused("ExpiredToken"), "no keys for AWS"),
            (unsigned("a text that quotes the request"), "refused: NotSigned"),
        ] {
            assert_eq!(fault.to_string(), text);
        }
    }

    /// Small work stays where it is; more goes to a thread of its own.
    #[tokio::test]
    async fn much_work_runs_aside() {
        let here = std::thread::current().id();
        assert_eq!(aside(16_384, || std::thread::current().id()).await, Ok(here));
        assert_ne!(aside(16_385, || std::thread::current().id()).await, Ok(here));
    }
}
