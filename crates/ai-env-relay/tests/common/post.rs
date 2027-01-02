//! A relay with a messenger as production runs it (`RelayApp::run`), its stand-ins for S3 and DynamoDB, and agents that
//! speak to it over real TLS, all of them from the bastion's side: `::1` is the bastion here and `127.0.0.1` a MicroVM. What
//! the relay's process loses at its end goes with [`World::stop`] or [`World::crash`]; what a server keeps, or AWS, stays in
//! the [`World`] for the next [`World::start`].
//!
//! Every token is made here, with the rig's agent key.
//!
//! In a paused test the clocks of the relay, of the stand-ins and of tokio are one, and it goes on by itself while nothing
//! else happens: slowly, so that work on another thread is not late, and fast in [`World::pass`].

use std::future::Future;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ai_env_messenger::limits::{FILE_HEADER, TOKEN_TTL_S, VERSION, VERSION_HEADER};
use ai_env_messenger::token::{assemble, audience, signing_input, Claims};
use ai_env_messenger::wire::{Code, Delivery, ErrorBody, ErrorInfo, Event, FileInfo, Kind, NewMessage, Presented, Reported, State, Status, Stored, Upload, Uploaded, Uploads, Waiting};
use ai_env_relay::config::Limits;
use ai_env_relay::messenger::settings::{Settings, Wanted};
use ai_env_relay::net::Callers;
use ai_env_relay::reqlog::StatusLine;
use ai_env_relay::RelayError;
use ai_env_worker::mldsa::MlDsa65Key;
use bytes::Bytes;
use http::{HeaderMap, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::{handshake, SendRequest};
use hyper_util::rt::TokioIo;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls_pki_types::ServerName;
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use super::aws::{Cloud, BUCKET, REGION, TABLE};
use super::certs;
use super::clock::ManualClock;
use super::keys::{key_seed, test_mldsa_key};
use super::rig::{limits, Rig, AGENT_KEY_N, RELAY_ID, T0};

/// How far a paused clock goes for each quiet millisecond: by itself, and in [`World::pass`].
const SLOW_MS: u64 = 20;
const FAST_MS: u64 = 1_000;

/// All that is outside the relay's process.
pub struct World {
    pub cloud: Cloud,
    /// `aws.json`, the state folder and the log.
    pub dir: tempfile::TempDir,
    pub addr: SocketAddr,
    pub rig: Option<Rig>,
    /// The relay runs here instead of in the test's own runtime.
    pub apart: Option<tokio::runtime::Handle>,
    run: Option<JoinHandle<Result<(), RelayError>>>,
    time: Arc<Time>,
}

/// The one clock, and what root's units do every few seconds.
struct Time {
    now_ms: AtomicU64,
    step_ms: AtomicU64,
    /// Whether `aws.json` and the live files are renewed.
    keys: AtomicBool,
    lists: AtomicBool,
    cloud: Cloud,
    aws_file: PathBuf,
    relay: Mutex<Option<(Arc<ManualClock>, PathBuf)>>,
}

impl Time {
    fn unix(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst) / 1_000
    }

    fn go(&self, ms: u64) {
        let before = self.now_ms.fetch_add(ms, Ordering::SeqCst);
        self.cloud.set_now(self.unix());
        if let Some((clock, _)) = &*self.relay.lock().unwrap() {
            clock.advance(Duration::from_millis(ms));
        }
        if (before + ms) / 30_000 != before / 30_000 {
            self.renew();
        }
    }

    /// Keys for an hour, and the lists confirmed.
    fn renew(&self) {
        if self.keys.load(Ordering::SeqCst) {
            write(&self.aws_file, self.cloud.keys_file(3_600).as_bytes());
        }
        if let (true, Some((_, live))) = (self.lists.load(Ordering::SeqCst), &*self.relay.lock().unwrap()) {
            write(&live.join(ai_env_relay::files::FETCHED_FILE), format!("{}\n", self.unix()).as_bytes());
        }
    }
}

/// Whole and at once, as root's units write.
fn write(file: &std::path::Path, bytes: &[u8]) {
    let new = file.with_extension("new");
    std::fs::write(&new, bytes).expect("a file");
    std::fs::rename(&new, file).expect("its name");
}

/// Lets a paused clock go on while the runtime has nothing to do.
fn run_time(time: Arc<Time>) {
    let (tick, mut ticks) = tokio::sync::mpsc::unbounded_channel();
    tokio::task::spawn_blocking(move || {
        while tick.send(()).is_ok() {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    tokio::spawn(async move {
        let metrics = tokio::runtime::Handle::current().metrics();
        let (mut busy, mut quiet) = (Duration::ZERO, 0);
        while ticks.recv().await.is_some() {
            while ticks.try_recv().is_ok() {}
            let now = metrics.worker_total_busy_duration(0);
            quiet = if now - busy < Duration::from_micros(200) { quiet + 1 } else { 0 };
            busy = now;
            if quiet > 5 {
                let ms = time.step_ms.load(Ordering::SeqCst);
                time.go(ms);
                tokio::time::advance(Duration::from_millis(ms)).await;
            }
        }
    });
}

/// A port that nobody has, below those that systems give out by themselves.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let port = 20_000 + ((std::process::id() as u16).wrapping_mul(37).wrapping_add(NEXT.fetch_add(1, Ordering::SeqCst))) % 12_000;
        if ["127.0.0.1", "::1"].iter().all(|host| std::net::TcpListener::bind((*host, port)).is_ok()) {
            return port;
        }
    }
}

impl World {
    /// Switched on, with a relay whose port is open.
    pub async fn new() -> World {
        let mut world = World::closed().await;
        world.switch(true);
        world.start().await;
        world.open().await;
        world
    }

    /// Without a switch and without a relay, in a paused test.
    pub async fn closed() -> World {
        World::closed_at(T0).await
    }

    /// The same whose clock begins at `now`.
    pub async fn closed_at(now: u64) -> World {
        let world = World::at(now).await;
        run_time(Arc::clone(&world.time));
        world
    }

    /// The same as [`World::closed`] whose one clock only [`World::follow_real_time`] moves.
    pub async fn on_real_time() -> World {
        World::on_real_time_at(T0).await
    }

    /// The same whose clock begins at `now`.
    pub async fn on_real_time_at(now: u64) -> World {
        World::at(now).await
    }

    async fn at(now: u64) -> World {
        let cloud = Cloud::start().await;
        cloud.set_now(now);
        let dir = tempfile::tempdir().expect("a folder");
        std::fs::create_dir(dir.path().join("state")).expect("a folder");
        let time = Arc::new(Time {
            now_ms: AtomicU64::new(now * 1_000),
            step_ms: AtomicU64::new(SLOW_MS),
            keys: AtomicBool::new(true),
            lists: AtomicBool::new(true),
            cloud: cloud.clone(),
            aws_file: dir.path().join("aws.json"),
            relay: Mutex::default(),
        });
        time.renew();
        let addr = SocketAddr::from((Ipv6Addr::LOCALHOST, free_port()));
        World { cloud, dir, addr, rig: None, apart: None, run: None, time }
    }

    /// For a test on real time: the clocks of the relay and of the stand-ins follow it.
    pub fn follow_real_time(&self) {
        let time = Arc::clone(&self.time);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tick.tick().await;
                time.go(100);
            }
        });
    }

    pub fn settings(&self) -> Settings {
        Settings {
            addr: self.addr,
            callers: Callers::read(|name| Some(if name.ends_with("BASTION") { "::1" } else { "127.0.0.1/32" }.into())).expect("both sides"),
            region: REGION.into(),
            table: TABLE.into(),
            bucket: BUCKET.into(),
            aws_file: self.dir.path().join("aws.json"),
            state_dir: self.dir.path().join("state"),
            log: self.dir.path().join("messenger.log"),
        }
    }

    /// The relay's process starts.
    pub async fn start(&mut self) {
        self.start_with(Wanted::Yes(self.settings())).await;
    }

    /// The same as if every crash before the last one were long ago.
    pub async fn start_after_one_crash(&mut self) {
        let _ = std::fs::remove_file(self.dir.path().join("state/ends"));
        self.start().await;
    }

    pub async fn start_with(&mut self, wanted: Wanted) {
        self.start_without(&[], wanted).await;
    }

    /// The same without these live files.
    pub async fn start_without(&mut self, skip: &'static [&'static str], wanted: Wanted) {
        assert!(self.run.is_none(), "it runs");
        let runtime = self.apart.clone().unwrap_or_else(tokio::runtime::Handle::current);
        // One session may ask as often as a test wants.
        let limits = Limits { session_burst: 10_000, session_per_min: 60_000, ..limits() };
        let rig = runtime.spawn(Rig::start_all(limits, skip, wanted)).await.expect("a relay");
        rig.clock.set(self.now());
        *self.time.relay.lock().unwrap() = Some((Arc::clone(&rig.clock), rig.dir.path().to_path_buf()));
        self.time.renew();
        rig.app.messenger_trusts(self.cloud.roots(), self.cloud.port());
        let app = rig.app.clone();
        self.run = Some(runtime.spawn(async move { app.run().await }));
        self.rig = Some(rig);
    }

    /// The relay's orderly end. How long it took, on tokio's clock.
    pub async fn stop(&mut self) -> Duration {
        let (rig, run) = self.take();
        let began = tokio::time::Instant::now();
        rig.app.shutdown();
        run.await.expect("no panic").expect("a clean end");
        began.elapsed()
    }

    /// The process dies on the spot.
    pub async fn crash(&mut self) {
        let (rig, run) = self.take();
        run.abort();
        assert!(run.await.is_err_and(|e| e.is_cancelled()));
        // What a process leaves nothing of: the rest of this relay ends as well.
        rig.app.shutdown();
    }

    fn take(&mut self) -> (Rig, JoinHandle<Result<(), RelayError>>) {
        *self.time.relay.lock().unwrap() = None;
        (self.rig.take().expect("a relay"), self.run.take().expect("a relay"))
    }

    pub fn now(&self) -> u64 {
        self.time.unix()
    }

    pub fn rig(&self) -> &Rig {
        self.rig.as_ref().expect("a relay")
    }

    pub fn status(&self) -> StatusLine {
        self.rig().app.snapshot()
    }

    /// Waits until this is so, for at most 20 s of real time and as long on tokio's clock as it takes.
    pub async fn until(&self, what: &str, so: impl Fn(&World) -> bool) {
        for _ in 0..10_000 {
            if so(self) {
                return;
            }
            let _ = tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(2))).await;
        }
        panic!("it did not become so: {what}; the messenger is {:?} ({:?})", self.status().messenger, self.status().messenger_why);
    }

    pub async fn open(&self) {
        self.until("the port is open", |w| w.status().messenger == "on").await;
    }

    pub async fn shut(&self, why: &str) {
        self.until(why, |w| w.status().messenger == "off" && w.status().messenger_why.contains(why)).await;
    }

    /// So many seconds go by.
    pub async fn pass(&self, seconds: u64) {
        let end = self.now() + seconds;
        self.time.step_ms.store(FAST_MS, Ordering::SeqCst);
        while self.now() < end {
            let _ = tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(1))).await;
        }
        self.time.step_ms.store(SLOW_MS, Ordering::SeqCst);
    }

    /// So many seconds go by at once, for the relay and for AWS; what waits on tokio's clock does not hear of it.
    pub fn leap(&self, seconds: u64) {
        self.time.go(seconds * 1_000);
    }

    /// Stops the clock, or lets it go on.
    pub fn freeze(&self, stands: bool) {
        self.time.step_ms.store(if stands { 0 } else { SLOW_MS }, Ordering::SeqCst);
    }

    /// Root's unit gives no keys any more, or gives them again.
    pub fn keys(&self, there: bool) {
        self.time.keys.store(there, Ordering::SeqCst);
        if there { self.time.renew() } else { std::fs::remove_file(self.dir.path().join("aws.json")).expect("the file") }
    }

    /// The reload confirms the lists no more, or does again.
    pub fn lists(&self, fresh: bool) {
        self.time.lists.store(fresh, Ordering::SeqCst);
        self.time.renew();
    }

    /// The owner's switch, as `ai-env messenger on|off` writes it.
    pub fn switch(&self, on: bool) {
        self.cloud.put("CONTROL", "SWITCH", json!({"on": on, "at": self.now()}));
    }

    pub fn state(&self, file: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.path().join("state").join(file)).ok()
    }

    /// An agent whose newest token was made now.
    pub fn agent(&self, name: &str, to: &[&str]) -> Agent {
        self.agent_of(claims(name, to, self.now()))
    }

    pub fn agent_of(&self, claims: Claims) -> Agent {
        Agent { name: claims.sub.clone(), token: sign(&test_mldsa_key(AGENT_KEY_N), &claims), jti: claims.jti, addr: self.addr, conn: Mutex::default(), tls: client_tls() }
    }

    /// The names in S3 under `record/<id>/`.
    pub fn record_of(&self, id: &str) -> Vec<String> {
        let place = format!("record/{id}/");
        self.cloud.objects(&place).iter().map(|key| key[place.len()..].to_string()).collect()
    }

    /// What `name` received as the table has it: numbers and states.
    pub fn received(&self, name: &str) -> Vec<(u64, String)> {
        let items = self.cloud.items(&format!("BOX#{name}"));
        let received = items.iter().filter(|(_, item)| item["dir"] == "in");
        received.map(|(sk, item)| (sk[2..].parse().expect("a number"), item["state"].as_str().expect("a state").to_string())).collect()
    }
}

/// A token's claims for the rig's relay.
pub fn claims(name: &str, to: &[&str], iat: u64) -> Claims {
    let mut to: Vec<String> = to.iter().map(|n| n.to_string()).collect();
    to.sort();
    let jti = uuid::Uuid::now_v7().to_string();
    Claims { iss: "mac".into(), sub: name.into(), aud: audience(RELAY_ID), iat, exp: iat + TOKEN_TTL_S, ttl: TOKEN_TTL_S, jti, per_hour: 60, to }
}

/// The token of `claims` that `key` signs.
pub fn sign(key: &MlDsa65Key, claims: &Claims) -> String {
    let input = signing_input(&key.public_key().kid(), claims).expect("claims in their grammar");
    assemble(&input, &key.sign(input.as_bytes()).expect("signs"))
}

/// The client's side of the messenger's TLS: the rig's CA, the hybrid key exchange only.
pub fn client_tls() -> TlsConnector {
    let ca = certs::Ca::new("test relay CA", key_seed(11));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert_der.into()).expect("the CA");
    let provider = rustls::crypto::CryptoProvider { kx_groups: vec![kx_group::X25519MLKEM768], ..default_provider() };
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(&[&rustls::version::TLS13]).expect("TLS 1.3");
    TlsConnector::from(Arc::new(builder.with_root_certificates(roots).with_no_client_auth()))
}

/// A new message with an id of its own.
pub fn new(to: &[&str], text: &str) -> NewMessage {
    let to = to.iter().map(|n| n.to_string()).collect();
    NewMessage { id: uuid::Uuid::now_v7().to_string(), to, kind: Kind::Text, text: text.into(), reply_to: None, files: vec![] }
}

/// An answer, whole.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Answer {
    pub fn json<T: DeserializeOwned>(&self) -> T {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| panic!("{e}: {} {}", self.status, String::from_utf8_lossy(&self.body)))
    }

    /// The refusal that it is.
    pub fn error(&self) -> ErrorInfo {
        let error = self.json::<ErrorBody>().error;
        assert_eq!(self.status, error.code.status());
        error
    }

    /// Its value, or its refusal.
    pub fn value<T: DeserializeOwned>(&self) -> Result<T, ErrorInfo> {
        if self.status == 200 { Ok(self.json()) } else { Err(self.error()) }
    }
}

/// An agent's program: one connection for its requests, and one more for each [`Agent::listen`].
pub struct Agent {
    pub name: String,
    pub token: String,
    pub jti: String,
    pub addr: SocketAddr,
    conn: Mutex<Option<SendRequest<Full<Bytes>>>>,
    tls: TlsConnector,
}

impl Agent {
    /// The same with another token, on a connection of its own.
    pub fn with_token(self, token: String) -> Self {
        Self { token, conn: Mutex::default(), ..self }
    }

    /// TLS to the port.
    pub async fn dial(&self) -> io::Result<TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(self.addr).await?;
        tcp.set_nodelay(true)?;
        self.tls.connect(ServerName::try_from("ai-env-relay").expect("a name"), tcp).await
    }

    async fn connection(&self) -> io::Result<SendRequest<Full<Bytes>>> {
        let (send, conn) = handshake(TokioIo::new(self.dial().await?)).await.map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(send)
    }

    /// Whether the connection of its last request is still there.
    pub fn connected(&self) -> bool {
        self.conn.lock().unwrap().as_ref().is_some_and(|conn| !conn.is_closed())
    }

    fn request(&self, method: &str, path: &str, body: Option<Vec<u8>>) -> Request<Full<Bytes>> {
        let ask = Request::builder().method(method).uri(path).header("host", "ai-env-relay").header(VERSION_HEADER, VERSION);
        let ask = ask.header("authorization", format!("Bearer {}", self.token));
        ask.body(Full::new(body.unwrap_or_default().into())).expect("a request")
    }

    /// Any request, on the connection that is there or a new one. An error: no answer came. A kept connection may end at the
    /// moment of the request, because the relay ends idle ones: then the request goes once more, on a new one.
    pub async fn ask(&self, ask: Request<Full<Bytes>>) -> io::Result<Answer> {
        let kept = self.conn.lock().unwrap().take();
        let kept = match kept {
            Some(mut conn) => conn.send_request(ask.clone()).await.ok().map(|answer| (conn, answer)),
            None => None,
        };
        let (conn, answer) = match kept {
            Some(there) => there,
            None => {
                let mut conn = self.connection().await?;
                let answer = conn.send_request(ask).await.map_err(io::Error::other)?;
                (conn, answer)
            }
        };
        let (head, body) = answer.into_parts();
        let body = body.collect().await.map_err(io::Error::other)?.to_bytes();
        *self.conn.lock().unwrap() = Some(conn);
        Ok(Answer { status: head.status.as_u16(), headers: head.headers, body })
    }

    pub async fn get(&self, path: &str) -> Answer {
        self.try_get(path).await.expect("an answer")
    }

    pub async fn try_get(&self, path: &str) -> io::Result<Answer> {
        self.ask(self.request("GET", path, None)).await
    }

    pub async fn post(&self, path: &str, body: &impl serde::Serialize) -> Answer {
        self.try_post(path, body).await.expect("an answer")
    }

    pub async fn try_post(&self, path: &str, body: &impl serde::Serialize) -> io::Result<Answer> {
        self.ask(self.request("POST", path, Some(serde_json::to_vec(body).expect("json")))).await
    }

    pub async fn present(&self) -> Result<Presented, ErrorInfo> {
        self.post("/v1/present", &json!({})).await.value()
    }

    /// The first message of a new holder of the name.
    pub async fn begin_anew(&self) -> Result<Presented, ErrorInfo> {
        self.post("/v1/present", &json!({"fresh": uuid::Uuid::now_v7().to_string()})).await.value()
    }

    pub async fn send(&self, new: &NewMessage) -> Result<Stored, ErrorInfo> {
        self.post("/v1/messages", new).await.value()
    }

    pub async fn waiting(&self) -> Waiting {
        self.get("/v1/messages?state=waiting").await.json()
    }

    pub async fn read(&self, number: u64) -> Result<Delivery, ErrorInfo> {
        self.get(&format!("/v1/messages/{number}")).await.value()
    }

    pub async fn status(&self, number: u64) -> Result<Status, ErrorInfo> {
        self.get(&format!("/v1/messages/{number}/status")).await.value()
    }

    pub async fn report(&self, number: u64, state: State) -> Result<Reported, ErrorInfo> {
        self.post(&format!("/v1/messages/{number}/state"), &json!({"state": state})).await.value()
    }

    /// The k-th file of a message: what it is, and its bytes. An error: the connection ended before the last one.
    pub async fn try_fetch(&self, number: u64, k: u32) -> io::Result<Result<(FileInfo, Bytes), ErrorInfo>> {
        let answer = self.ask(self.request("GET", &format!("/v1/messages/{number}/files/{k}"), None)).await?;
        if answer.status != 200 {
            return Ok(Err(answer.error()));
        }
        assert_eq!(answer.headers["content-type"], "application/octet-stream");
        let what = answer.headers[FILE_HEADER].to_str().ok().and_then(FileInfo::from_header).expect("what it is");
        Ok(Ok((what, answer.body)))
    }

    pub async fn fetch(&self, number: u64, k: u32) -> Result<(FileInfo, Bytes), ErrorInfo> {
        self.try_fetch(number, k).await.expect("a whole answer")
    }

    /// Announces a file, once.
    pub async fn announce(&self, name: &str, bytes: &[u8]) -> Result<Upload, ErrorInfo> {
        let file = json!({"name": name, "size": bytes.len(), "sha256": sha256(bytes)});
        self.post("/v1/files", &json!({"files": [file]})).await.value::<Uploads>().map(|mut up| up.uploads.remove(0))
    }

    /// Brings the bytes of an upload, once.
    pub async fn bring(&self, upload: &str, bytes: &[u8]) -> Result<(), ErrorInfo> {
        let brought = self.ask(self.request("PUT", &format!("/v1/files/{upload}"), Some(bytes.to_vec()))).await.expect("an answer").value::<Uploaded>()?;
        assert_eq!(brought.upload, upload);
        Ok(())
    }

    /// Uploads a file as an agent does, who comes again while all places are taken; the upload's id.
    pub async fn upload(&self, name: &str, bytes: &[u8]) -> String {
        loop {
            match self.announce(name, bytes).await {
                Ok(up) => {
                    self.bring(&up.upload, bytes).await.expect("it is there");
                    return up.upload;
                }
                Err(refused) => assert_eq!(refused.code, Code::Busy, "{refused:?}"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Listens, on a connection of its own.
    pub async fn try_listen(&self) -> Result<Ears, ErrorInfo> {
        self.listen_on(self.connection().await.expect("a connection")).await
    }

    /// Listens on the connection of its last request.
    pub async fn listen_there(&self) -> Result<Ears, ErrorInfo> {
        let there = self.conn.lock().unwrap().take();
        self.listen_on(there.expect("a connection")).await
    }

    async fn listen_on(&self, mut conn: SendRequest<Full<Bytes>>) -> Result<Ears, ErrorInfo> {
        let answer = conn.send_request(self.request("GET", "/v1/listen", None)).await.expect("an answer");
        let (head, body) = answer.into_parts();
        if head.status != 200 {
            let body = body.collect().await.expect("a body").to_bytes();
            return Err(Answer { status: head.status.as_u16(), headers: head.headers, body }.error());
        }
        assert_eq!(head.headers["content-type"], "application/x-ndjson");
        Ok(Ears { body, read: Vec::new(), _conn: conn })
    }

    /// The same, greeted.
    pub async fn listen(&self) -> Ears {
        let mut ears = self.try_listen().await.expect("a place");
        assert!(matches!(ears.next().await, Some(Event::Hello { name, .. }) if name == self.name));
        ears
    }
}

/// All of this at once; what each gave, in order.
pub async fn at_once<T: Send + 'static>(work: impl IntoIterator<Item = impl Future<Output = T> + Send + 'static>) -> Vec<T> {
    let running: Vec<_> = work.into_iter().map(tokio::spawn).collect();
    let mut gave = Vec::new();
    for one in running {
        gave.push(one.await.expect("no panic"));
    }
    gave
}

/// SHA-256 in hex.
pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes))
}

/// A listening agent's lines.
pub struct Ears {
    body: Incoming,
    read: Vec<u8>,
    _conn: SendRequest<Full<Bytes>>,
}

impl Ears {
    /// The next line; None when the connection has ended.
    pub async fn next(&mut self) -> Option<Event> {
        loop {
            if let Some(end) = self.read.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.read.drain(..=end).collect();
                return Some(serde_json::from_slice(&line).expect("an event"));
            }
            match self.body.frame().await {
                Some(Ok(frame)) => self.read.extend_from_slice(&frame.into_data().expect("data")),
                _ => return None,
            }
        }
    }

    /// The next line but ticks.
    pub async fn event(&mut self) -> Option<Event> {
        loop {
            match self.next().await {
                Some(Event::Tick) => {}
                other => return other,
            }
        }
    }

    pub async fn message(&mut self) -> Delivery {
        match self.event().await {
            Some(Event::Message(delivery)) => delivery,
            other => panic!("{other:?}"),
        }
    }

    /// The last line, and nothing behind it.
    pub async fn bye(&mut self) -> Code {
        let line = self.event().await;
        let Some(Event::Bye { code }) = line else { panic!("no last line: {line:?}") };
        assert!(self.next().await.is_none(), "nothing behind it");
        code
    }

    /// Nothing but ticks for a minute.
    pub async fn quiet(&mut self) {
        let heard = tokio::time::timeout(Duration::from_secs(61), self.event()).await;
        assert!(heard.is_err(), "{heard:?}");
    }
}
