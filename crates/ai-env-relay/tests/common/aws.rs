//! Stand-ins for S3 and DynamoDB in this process, for the unit tests and the integration tests. They speak the services'
//! own protocols over TLS and check what the real ones check: the signature of every request and link, the keys and their
//! end, the role's rights, the bucket's rules, checksums, conditions, sizes. They can also fail, be late, answer twice and
//! hang up.
//!
//! Written from AWS's documentation, and stricter than AWS in one way: a header, a member or a form of an expression that is
//! not known here is refused by name, never ignored. [`Cloud::refused`] says why each request was refused.
//!
//! With a paused tokio clock: tokio would move it on to the next time limit whenever everything waits for the loopback, and
//! each call would run into its limit. So while a [`Cloud`] lives, a paused clock moves only by `tokio::time::advance`.
//! [`until`] waits for something in real time before that. [`Trouble::Late`] waits on tokio's clock, paused or not.
//!
//! Compiled into the crate's unit tests too (`src/lib.rs`, `#[path]`): nothing here may name the crate.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::{request, Request, Response};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_stream::StreamExt;

// The modules' paths are written out, because this file is a module under two names and in two places.
#[path = "aws/bucket.rs"]
pub mod bucket;
#[allow(clippy::duplicate_mod)]
#[path = "certs.rs"]
mod certs;
#[path = "aws/sign.rs"]
mod sign;
#[path = "aws/table.rs"]
pub mod table;

/// The region of the stand-ins, which is nowhere.
pub const REGION: &str = "xx-test-1";
/// The one table.
pub const TABLE: &str = "standin-table";
/// The one bucket.
pub const BUCKET: &str = "standin-bucket";

/// One of the two services.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// S3.
    S3,
    /// DynamoDB.
    Table,
}

/// What goes wrong with a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trouble {
    /// This status and error name, and nothing is done. `Status(200, …)` is the answer of a copy that failed on its way.
    Status(u16, &'static str),
    /// The work is done at once, the answer comes so much later.
    Late(Duration),
    /// The connection ends, and nothing is done.
    HangUp,
    /// The work is done, then the connection ends without an answer.
    Lost,
    /// A 200 with a text that is no answer. Nothing is done.
    Garbage,
    /// A 200 with 64 MiB, which end as an empty JSON object. Nothing is done.
    Huge,
    /// Too many requests, as each service says it. Nothing is done.
    Throttle,
    /// The work is done, and the connection ends in the middle of the answer's body.
    Cut,
    /// The same, and the connection stays: nothing more comes of the answer.
    Stall,
    /// This status and error name as soon as the request's head is there: its body stays unread. It meets S3 only.
    Early(u16, &'static str),
    /// Nothing of the body is read and no answer comes. It meets S3 only.
    Deaf,
    /// Another transaction is at the item. Nothing is done. It meets writes of the table only.
    Conflict,
    /// The page ends after so many items, though there are more. It meets queries only.
    ShortPage(usize),
    /// A transaction as a read outside of it can meet it: the names' numbers are seen at once, its other items only when the
    /// answer leaves, so much later. It meets transactions only.
    Halves(Duration),
}

/// A request that is not done.
pub struct Refusal {
    status: u16,
    code: String,
    message: String,
    /// Of a cancelled transaction: one reason for each action.
    reasons: Option<Vec<Value>>,
}

impl Refusal {
    fn new(status: u16, code: &str, message: impl Into<String>) -> Refusal {
        Refusal { status, code: code.to_owned(), message: message.into(), reasons: None }
    }
}

/// An answer before it is on its way.
pub struct Answer {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Bytes,
    /// Not 0: so many zero bytes instead of `body`.
    made: u64,
}

type Body = UnsyncBoxBody<Bytes, io::Error>;

/// A body with more bytes than this is hashed and not kept.
const KEPT_MAX: u64 = 100_000_000;

/// A body that came.
struct Came {
    /// Empty if it was too large.
    bytes: Bytes,
    size: u64,
    sum: [u8; 32],
}

impl Came {
    async fn whole(mut body: Incoming) -> io::Result<Came> {
        let keeps = hyper::body::Body::size_hint(&body).exact().is_none_or(|size| size <= KEPT_MAX);
        let (mut kept, mut size, mut hash) = (Vec::new(), 0, digest::Context::new(&digest::SHA256));
        while let Some(frame) = body.frame().await {
            let Ok(data) = frame.map_err(io::Error::other)?.into_data() else { continue };
            size += data.len() as u64;
            hash.update(&data);
            if keeps {
                kept.extend_from_slice(&data);
            }
        }
        let mut sum = [0; 32];
        sum.copy_from_slice(hash.finish().as_ref());
        Ok(Came { bytes: kept.into(), size, sum })
    }
}

#[derive(Default)]
struct State {
    now: Option<u64>,
    keys: Vec<sign::Keys>,
    table: table::Table,
    bucket: bucket::Bucket,
    troubles: Vec<(Service, String, Trouble, u32)>,
    calls: Vec<String>,
    refused: Vec<String>,
    open: usize,
    most: usize,
}

/// Both services behind one port of the loopback. They end with the last clone.
#[derive(Clone)]
pub struct Cloud {
    state: Arc<Mutex<State>>,
    port: u16,
    authority: CertificateDer<'static>,
    roots: rustls::RootCertStore,
    _listener: Arc<Listener>,
}

struct Listener {
    task: tokio::task::AbortHandle,
    /// Ends the blocking task that holds a paused clock: tokio moves none while such a task runs.
    _clock: std::sync::mpsc::Sender<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A moment of real time.
async fn pause() {
    let _ = tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(2))).await;
}

/// Waits in real time until this is so, also under a paused clock; a panic after 10 s.
pub async fn until(so: impl Fn() -> bool) {
    for _ in 0..5000 {
        if so() {
            return;
        }
        pause().await;
    }
    panic!("it did not become so in 10 seconds");
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    SystemRandom::new().fill(&mut out).expect("random bytes");
    out
}

/// A random text in base64 that has a plus and a slash, as real secrets have now and then: who forgets to encode them must
/// not get by with luck.
fn awkward<const N: usize>() -> String {
    loop {
        let text = STANDARD.encode(random::<N>());
        if text.contains('+') && text.contains('/') {
            return text;
        }
    }
}

fn table_host() -> String {
    format!("dynamodb.{REGION}.amazonaws.com")
}

/// The service that has this name. The bucket stands before S3's name, or in the path.
fn service_of(host: &str) -> Option<Service> {
    let s3 = format!("s3.{REGION}.amazonaws.com");
    if host == table_host() {
        return Some(Service::Table);
    }
    (host == s3 || host == format!("{BUCKET}.{s3}")).then_some(Service::S3)
}

/// Each service's certificate, by the name that the client asks for. Without one of these names there is no connection.
#[derive(Debug)]
struct Certificates {
    s3: Arc<CertifiedKey>,
    table: Arc<CertifiedKey>,
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(match service_of(hello.server_name()?)? {
            Service::S3 => self.s3.clone(),
            Service::Table => self.table.clone(),
        })
    }
}

fn certificate(ca: &certs::Ca, serial: u64, names: &[&str]) -> Arc<CertifiedKey> {
    let leaf = ca.leaf(serial, names, &[], random());
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&PrivatePkcs8KeyDer::from(leaf.key_pkcs8).into()).expect("a key");
    Arc::new(CertifiedKey::new(vec![leaf.cert_der.into()], key))
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Cloud {
    /// Starts both, empty and with a CA of their own.
    pub async fn start() -> Cloud {
        let ca = certs::Ca::new("The stand-ins' root", random());
        let s3 = format!("s3.{REGION}.amazonaws.com");
        let resolver = Certificates { s3: certificate(&ca, 2, &[&s3, &format!("*.{s3}")]), table: certificate(&ca, 3, &[&table_host()]) };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).expect("TLS 1.3");
        let mut config = builder.with_no_client_auth().with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        let authority = CertificateDer::from(ca.cert_der);
        roots.add(authority.clone()).expect("the CA");

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("a free port");
        let port = listener.local_addr().expect("its address").port();
        let state = Arc::new(Mutex::new(State::default()));
        let task = tokio::spawn(accept(listener, TlsAcceptor::from(Arc::new(config)), state.clone()));
        let (clock, held) = std::sync::mpsc::channel();
        tokio::task::spawn_blocking(move || held.recv());
        Cloud { state, port, authority, roots, _listener: Arc::new(Listener { task: task.abort_handle(), _clock: clock }) }
    }

    /// Where both listen, on 127.0.0.1.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The CA that both certificates come from.
    pub fn authority(&self) -> CertificateDer<'static> {
        self.authority.clone()
    }

    /// The same as all that a client trusts.
    pub fn roots(&self) -> rustls::RootCertStore {
        self.roots.clone()
    }

    /// New keys, and the file `aws.json` with them. They end so many seconds after the stand-ins' present time. Keys that were
    /// given out before stay good until their own end.
    pub fn keys_file(&self, seconds: u64) -> String {
        let mut state = lock(&self.state);
        let id: String = random::<16>().iter().map(|b| char::from(b'A' + b % 26)).collect();
        let keys = sign::Keys { id: format!("ASIA{id}"), secret: awkward::<30>(), token: awkward::<600>(), ends: state.now() + seconds };
        let file = json!({
            "v": 1, "access_key_id": keys.id, "secret_access_key": keys.secret, "session_token": keys.token, "expires_at": keys.ends,
            "s3": ["127.0.0.1"], "dynamodb": ["127.0.0.1"],
        });
        state.keys.push(keys);
        file.to_string()
    }

    /// Sets the stand-ins' clock, which then stands still. Before that it is the system's.
    pub fn set_now(&self, unix: u64) {
        lock(&self.state).now = Some(unix);
    }

    /// The next `times` calls of this service that have `what` in their name (see [`Cloud::calls`]) meet this trouble. Of
    /// several that fit, the one that was asked for first comes first.
    pub fn trouble(&self, service: Service, what: &str, trouble: Trouble, times: u32) {
        lock(&self.state).troubles.push((service, what.to_owned(), trouble, times));
    }

    /// Forgets every trouble that has not come yet.
    pub fn trouble_ends(&self) {
        lock(&self.state).troubles.clear();
    }

    /// The items of a partition by their `sk`, as plain JSON without `pk` and `sk`.
    pub fn items(&self, pk: &str) -> Vec<(String, Value)> {
        lock(&self.state).table.plain(pk)
    }

    /// Puts an item as ops does, from plain JSON: its attributes without `pk` and `sk`. It is no call and needs no key.
    pub fn put(&self, pk: &str, sk: &str, attributes: Value) {
        lock(&self.state).table.place(pk, sk, &attributes);
    }

    /// A write of the owner's in DynamoDB's own words, with the rights of ops: under `CONTROL` and nowhere else
    /// (infra/policies.ts). It needs no signature here. The error's name, if it is refused.
    pub fn as_ops(&self, operation: &str, request: &Value) -> Result<(), String> {
        let pk = request.pointer("/Item/pk/S").or(request.pointer("/Key/pk/S"));
        if !["PutItem", "UpdateItem"].contains(&operation) || pk != Some(&json!("CONTROL")) {
            return Err("AccessDeniedException".into());
        }
        let mut state = lock(&self.state);
        let now = state.now();
        state.table.call(operation, request.to_string().as_bytes(), now, None).map(|_| ()).map_err(|refusal| refusal.code)
    }

    /// The newest bytes under a key.
    pub fn object(&self, key: &str) -> Option<Vec<u8>> {
        lock(&self.state).bucket.newest(key).map(|b| b.to_vec())
    }

    /// The keys that begin so, in order.
    pub fn objects(&self, prefix: &str) -> Vec<String> {
        lock(&self.state).bucket.keys(prefix)
    }

    /// Lays an object there, with its checksum. It is no call and needs no key.
    pub fn lay(&self, key: &str, bytes: &[u8]) {
        lock(&self.state).bucket.lay(key, bytes);
    }

    /// Lays an object of so many zero bytes there, which take no memory, and gives its version. It is no call and needs no key.
    pub fn make(&self, key: &str, size: u64) -> String {
        lock(&self.state).bucket.make(key, size)
    }

    /// Changes a bit of the newest version of an object behind S3's back: its checksum stays as it was.
    pub fn damage(&self, key: &str) {
        lock(&self.state).bucket.damage(key);
    }

    /// Every request that came, in order, refused ones too: `Table TransactWriteItems`, `Table PutItem PK/SK`,
    /// `Table GetItem PK/SK`, `Table Query`, `S3 PUT key`, `S3 COPY key`, `S3 GET key`, `S3 HEAD key`. A read of the table that
    /// did not ask for `ConsistentRead` ends with ` eventual`.
    pub fn calls(&self) -> Vec<String> {
        lock(&self.state).calls.clone()
    }

    /// Why requests were refused: the call, the status, the error's name and its text.
    pub fn refused(&self) -> Vec<String> {
        lock(&self.state).refused.clone()
    }

    /// Connections with a finished handshake: how many are open now, and the most at one time.
    pub fn connections(&self) -> (usize, usize) {
        let state = lock(&self.state);
        (state.open, state.most)
    }

    /// Sends one request to a link as an agent does, with these headers and no others but `host`, `connection` and, if it is
    /// missing for a PUT or a body, `content-length`. Status 0: the connection ended without an answer.
    pub async fn follow(&self, method: &str, url: &str, headers: &BTreeMap<String, String>, body: &[u8]) -> (u16, BTreeMap<String, String>, Vec<u8>) {
        let rest = url.strip_prefix("https://").expect("an https link");
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let mut head = format!("{method} {} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n", if path.is_empty() { "/" } else { path });
        for (name, value) in headers.iter().filter(|(n, _)| !n.eq_ignore_ascii_case("host")) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if (!body.is_empty() || method == "PUT") && !headers.keys().any(|n| n.eq_ignore_ascii_case("content-length") || n.eq_ignore_ascii_case("transfer-encoding")) {
            head.push_str(&format!("content-length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        let promised = headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
        let answer = self.exchange(host.split(':').next().unwrap_or(host), head.as_bytes(), body, promised).await.unwrap_or_default();

        let Some(end) = answer.windows(4).position(|w| w == b"\r\n\r\n") else { return (0, BTreeMap::new(), Vec::new()) };
        let head = String::from_utf8_lossy(&answer[..end]).into_owned();
        let mut lines = head.split("\r\n");
        let status = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
        let headers = lines.filter_map(|l| l.split_once(':')).map(|(n, v)| (n.to_ascii_lowercase(), v.trim().to_owned())).collect();
        (status, headers, answer[end + 4..].to_vec())
    }

    async fn exchange(&self, name: &str, head: &[u8], body: &[u8], promised: usize) -> io::Result<Vec<u8>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).map_err(io::Error::other)?;
        let config = builder.with_root_certificates(self.roots.clone()).with_no_client_auth();
        let tcp = TcpStream::connect(("127.0.0.1", self.port)).await?;
        let mut tls = TlsConnector::from(Arc::new(config)).connect(ServerName::try_from(name.to_owned()).map_err(io::Error::other)?, tcp).await?;
        tls.write_all(head).await?;
        tls.write_all(body).await?;
        tls.flush().await?;
        if body.len() < promised {
            // Nobody waits for the rest: the connection ends here.
            tls.shutdown().await?;
        }
        let mut answer = Vec::new();
        // An end without a goodbye is an end too: what came until then counts.
        let _ = tls.read_to_end(&mut answer).await;
        Ok(answer)
    }
}

async fn accept(listener: TcpListener, acceptor: TlsAcceptor, state: Arc<Mutex<State>>) {
    // The connections end with this task.
    let mut connections = JoinSet::new();
    loop {
        let Ok((tcp, _)) = listener.accept().await else { continue };
        // Else Linux holds the second piece of an answer back for 40 ms, and a stopped clock takes that for quiet.
        let _ = tcp.set_nodelay(true);
        while connections.try_join_next().is_some() {}
        let (acceptor, state) = (acceptor.clone(), state.clone());
        connections.spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else { return };
            let Some(service) = tls.get_ref().1.server_name().and_then(service_of) else { return };
            let _open = Open::new(state.clone());
            let handler = service_fn(move |request| handle(state.clone(), service, request));
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), handler).await;
        });
    }
}

/// An open connection, counted.
struct Open(Arc<Mutex<State>>);

impl Open {
    fn new(state: Arc<Mutex<State>>) -> Open {
        {
            let mut s = lock(&state);
            s.open += 1;
            s.most = s.most.max(s.open);
        }
        Open(state)
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        lock(&self.0).open -= 1;
    }
}

/// An error of the handler ends the connection without a word.
fn hang_up() -> io::Error {
    io::Error::other("hung up")
}

fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).map_err(|never| match never {}).boxed_unsync()
}

/// 64 MiB of spaces, then an empty JSON object: a client without a limit takes it for an answer.
fn huge() -> Body {
    static SPACES: [u8; 65_536] = [b' '; 65_536];
    let end = std::iter::once(Ok(Frame::data(Bytes::from_static(b"{}"))));
    StreamBody::new(tokio_stream::iter((0..1024).map(|_| Ok(Frame::data(Bytes::from_static(&SPACES)))).chain(end))).boxed_unsync()
}

/// So many zero bytes, made on their way.
fn zeros(size: u64) -> Body {
    static ZEROS: [u8; 65_536] = [0; 65_536];
    let pieces = (0..size).step_by(ZEROS.len()).map(move |at| Ok(Frame::data(Bytes::from_static(&ZEROS[..(size - at).min(65_536) as usize]))));
    StreamBody::new(tokio_stream::iter(pieces)).boxed_unsync()
}

/// The first half of `bytes`, then the end of the connection, or nothing more.
fn cut(bytes: Bytes, stalls: bool) -> Body {
    let half = bytes.slice(..bytes.len() / 2);
    let parts = tokio_stream::iter([Some(half), None]).then(move |part| async move {
        match part {
            Some(half) => Ok(Frame::data(half)),
            None if stalls => std::future::pending().await,
            None => {
                // So that the first half has left before the end.
                pause().await;
                Err(hang_up())
            }
        }
    });
    StreamBody::new(parts).boxed_unsync()
}

async fn handle(state: Arc<Mutex<State>>, service: Service, request: Request<Incoming>) -> Result<Response<Body>, io::Error> {
    let (head, body) = request.into_parts();
    // S3 can say no, or stop, before a file is there. What a call to the table is stands in its body.
    let met = (service == Service::S3).then(|| lock(&state).arrives(service, &head, b""));
    match met {
        Some((_, Some(Trouble::Deaf))) => {
            let _unread = body;
            return std::future::pending().await;
        }
        Some((name, Some(Trouble::Early(status, code)))) => {
            let refusal = Refusal::new(status, code, "asked for by the test");
            lock(&state).refused.push(format!("{name}: {status} {code}"));
            return Response::builder().status(status).body(full(bucket::error_body(&refusal))).map_err(io::Error::other);
        }
        _ => {}
    }
    // A body that does not come whole does nothing, as at the real ones.
    let came = Came::whole(body).await?;
    let (name, trouble) = met.unwrap_or_else(|| lock(&state).arrives(service, &head, &came.bytes));
    let done = match &trouble {
        Some(Trouble::HangUp) => return Err(hang_up()),
        Some(Trouble::Garbage) => return Ok(Response::new(full("this is not what was asked for"))),
        Some(Trouble::Huge) => return Ok(Response::new(huge())),
        Some(Trouble::Status(status, code)) => Err(Refusal::new(*status, code, "asked for by the test")),
        Some(Trouble::Throttle) if service == Service::S3 => Err(Refusal::new(503, "SlowDown", "Please reduce your request rate.")),
        Some(Trouble::Throttle) => Err(Refusal::new(400, "ThrottlingException", "Throughput exceeds the current capacity of your table or index.")),
        Some(Trouble::Conflict) => Err(conflict(&name, &came.bytes)),
        other => {
            let short = if let Some(Trouble::ShortPage(items)) = other { Some(*items) } else { None };
            let mut state = lock(&state);
            state.table.halves = matches!(other, Some(Trouble::Halves(_)));
            state.serve(service, &head, &came, short)
        }
    };
    let answer = done.unwrap_or_else(|refusal| {
        lock(&state).refused.push(format!("{name}: {} {}: {}", refusal.status, refusal.code, refusal.message));
        let (kind, body) = match service {
            Service::S3 => ("application/xml", bucket::error_body(&refusal)),
            Service::Table => ("application/x-amz-json-1.0", table::error_body(&refusal)),
        };
        // A HEAD has no body, so nobody learns more than the status.
        Answer { status: refusal.status, headers: vec![("content-type", kind.to_owned())], body: if head.method == "HEAD" { Bytes::new() } else { body.into() }, made: 0 }
    });
    let mut response = Response::builder().status(answer.status);
    for (name, value) in &answer.headers {
        response = response.header(*name, value);
    }
    let body = match trouble {
        Some(Trouble::Lost) => return Err(hang_up()),
        Some(Trouble::Cut | Trouble::Stall) => {
            if !answer.headers.iter().any(|(n, _)| *n == "content-length") {
                response = response.header("content-length", answer.body.len());
            }
            cut(answer.body, trouble == Some(Trouble::Stall))
        }
        Some(Trouble::Late(by)) => {
            tokio::time::sleep(by).await;
            full(answer.body)
        }
        Some(Trouble::Halves(by)) => {
            // Also if the caller goes away.
            let whole = tokio::spawn(async move {
                tokio::time::sleep(by).await;
                lock(&state).table.join();
            });
            whole.await.map_err(io::Error::other)?;
            full(answer.body)
        }
        _ if answer.made > 0 => zeros(answer.made),
        _ => full(answer.body),
    };
    response.body(body).map_err(io::Error::other)
}

/// The refusal for an item that another transaction is at: of a whole transaction, or of one write.
fn conflict(name: &str, body: &[u8]) -> Refusal {
    let text = "Transaction is ongoing for the item";
    if !name.contains("TransactWriteItems") {
        return Refusal::new(400, "TransactionConflictException", text);
    }
    let request: Value = serde_json::from_slice(body).unwrap_or_default();
    let mut reasons = vec![("None", ""); request["TransactItems"].as_array().map_or(1, |a| a.len().max(1))];
    reasons[0] = ("TransactionConflict", text);
    table::cancelled(&reasons)
}

fn operation(head: &request::Parts) -> Option<&str> {
    head.headers.get("x-amz-target").and_then(|v| v.to_str().ok()).and_then(|t| t.strip_prefix("DynamoDB_20120810."))
}

/// The name in `Host`, without a port.
fn host(head: &request::Parts) -> &str {
    head.headers.get("host").and_then(|v| v.to_str().ok()).and_then(|h| h.split(':').next()).unwrap_or_default()
}

impl State {
    fn now(&self) -> u64 {
        self.now.unwrap_or_else(|| SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs())
    }

    /// Writes a call down and finds the trouble that waits for it.
    fn arrives(&mut self, service: Service, head: &request::Parts, body: &[u8]) -> (String, Option<Trouble>) {
        let name = match service {
            Service::S3 => {
                let method = if head.headers.contains_key("x-amz-copy-source") { "COPY" } else { head.method.as_str() };
                format!("S3 {method} {}", bucket::key_of(host(head), head.uri.path()).unwrap_or_default())
            }
            Service::Table => {
                let operation = operation(head).unwrap_or("?");
                let request: Value = serde_json::from_slice(body).unwrap_or_default();
                let key = if operation == "PutItem" { &request["Item"] } else { &request["Key"] };
                let key = key["pk"]["S"].as_str().zip(key["sk"]["S"].as_str()).map(|(pk, sk)| format!(" {pk}/{sk}")).unwrap_or_default();
                let eventual = matches!(operation, "GetItem" | "Query") && request["ConsistentRead"] != true;
                format!("Table {operation}{key}{}", if eventual { " eventual" } else { "" })
            }
        };
        self.calls.push(name.clone());
        let place = self.troubles.iter().position(|(s, what, trouble, times)| {
            let can = match trouble {
                Trouble::Conflict => name.starts_with("Table") && !name.starts_with("Table GetItem") && !name.starts_with("Table Query"),
                Trouble::ShortPage(_) => name.starts_with("Table Query"),
                Trouble::Halves(_) => name.contains("TransactWriteItems"),
                Trouble::Early(..) | Trouble::Deaf => name.starts_with("S3"),
                _ => true,
            };
            *s == service && *times > 0 && can && name.contains(what.as_str())
        });
        let trouble = place.map(|i| {
            self.troubles[i].3 -= 1;
            self.troubles[i].2.clone()
        });
        (name, trouble)
    }

    fn serve(&mut self, service: Service, head: &request::Parts, came: &Came, short: Option<usize>) -> Result<Answer, Refusal> {
        let now = self.now();
        let asked = sign::Asked { method: head.method.as_str(), path: head.uri.path(), query: head.uri.query().unwrap_or_default(), headers: &head.headers, body: &came.bytes, size: came.size, sum: came.sum };
        // One connection, one service: a request for the other one under its name does not belong here.
        if service_of(host(head)) != Some(service) {
            return Err(Refusal::new(400, "InvalidRequest", "the Host is not the name of the connection"));
        }
        match service {
            Service::S3 => {
                sign::check(&asked, "s3", REGION, true, &self.keys, now).map_err(bucket::unsigned)?;
                self.bucket.call(&asked, bucket::key_of(host(head), asked.path))
            }
            Service::Table => {
                sign::check(&asked, "dynamodb", REGION, false, &self.keys, now).map_err(table::unsigned)?;
                let json = head.headers.get("content-type").is_some_and(|t| t == "application/x-amz-json-1.0");
                let operation = operation(head).filter(|_| json && head.method == "POST" && asked.path == "/");
                let operation = operation.ok_or_else(|| Refusal::new(400, "UnknownOperationException", ""))?;
                let answer = self.table.call(operation, &came.bytes, now, short)?;
                Ok(Answer { status: 200, headers: vec![("content-type", "application/x-amz-json-1.0".to_owned())], body: answer.to_string().into(), made: 0 })
            }
        }
    }
}
