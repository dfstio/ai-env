//! The in-process relay (I-L2): `RelayApp` with a `ManualClock`, a `MemorySink` and `params_key` `key_seed(9)`,
//! both faces served over `tokio::io::duplex` streams wrapped in `Peered::new`, and a live directory written at
//! run time (the four lists the relay needs, `tls.pem`, `fetched` and the two lists agent tokens are verified with;
//! `access.json` only when a test writes it, R-144). Every call and list of these helpers carries [`agent`]'s token, which
//! names every source, unless a test hands it others (`call_as`, `list_as`).

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ai_env_relay::files::{FETCHED_FILE, TLS_FILE};
use ai_env_relay::lists::{Grant, SignerEntry, WorkerEntry, AGENT_KEY_FILE, AGENT_REVOKED_FILE, GRANTS_FILE, SIGNERS_FILE, WORKERS_FILE};
use ai_env_relay::messenger::settings::Wanted;
use ai_env_relay::reqlog::MemorySink;
use ai_env_relay::{Config, Deps, Limits, Peered, RelayApp, RelayError};
use ai_env_relay_proto::v1::relay_client::RelayClient;
use ai_env_relay_proto::v1::{CallChunk, CallRequest, ListSourcesRequest, ListSourcesResponse, OpDescriptor, SourceDescriptor};
use ai_env_source::scope::{Scope, UrlEntry};
use ai_env_worker::agent_jwt::{self, AgentClaims};
use ai_env_worker::agent_lists::{self, AgentKeyEntry, RevokedEntry};
use ai_env_worker::mldsa::MlDsa65Key;
use ai_env_worker::policy;
use ai_env_worker::session::{self, SessionClaims};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::Code;

use super::certs;
use super::clock::ManualClock;
use super::keys::{key_seed, test_key, test_mldsa_key};

/// The rig's wall clock at start: 2027-01-15T08:00:00Z.
pub const T0: u64 = 1_800_000_000;
/// The workers' and the signer's `not_after` (well after `T0`).
pub const NOT_AFTER: &str = "2027-06-01T00:00:00Z";
/// The rig's relay id.
pub const RELAY_ID: &str = "relay-test";
/// The workers' address on the public face (a documentation range).
pub const WORKER_IP: &str = "198.51.100.10";
/// The VMs' address on the private face.
pub const VM_IP: &str = "10.42.1.10";
/// The VM id in every token.
pub const VM_ID: &str = "microvm-0199a1b2-0000-7000-8000-000000000001";

/// The plaintext rig's client certificate of a seed (R-129): the rig has no TLS, so a connection's fingerprint is a
/// label, the SHA-256 of `b"rig client certificate"` and the seed byte.
pub fn client_fp(seed: u8) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &[b"rig client certificate".as_slice(), &[seed]].concat());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// A whitelist entry of a seed's key and its client certificate (`client_fp`).
pub fn worker_entry(id: &str, seed: u8, globs: &[&str], not_after: &str) -> WorkerEntry {
    WorkerEntry {
        worker_id: id.into(),
        alg: "ed25519".into(),
        public_key: Some(test_key(seed).public_key().b64()),
        key_fp: None,
        sources: globs.iter().map(|g| g.to_string()).collect(),
        not_after: not_after.into(),
        tls_fp: Some(hex::encode(client_fp(seed))),
    }
}

/// The same of a seed's ML-DSA-65 key, which an entry names by its digest.
pub fn mldsa_entry(id: &str, seed: u8, globs: &[&str], not_after: &str) -> WorkerEntry {
    let key_fp = Some(test_mldsa_key(seed).public_key().key_fp());
    WorkerEntry { alg: "ml-dsa-65".into(), public_key: None, key_fp, ..worker_entry(id, seed, globs, not_after) }
}

/// A, B and C as §R-relay.7 seeds them.
pub fn default_workers() -> Vec<WorkerEntry> {
    vec![
        worker_entry("worker-a", 1, &["example.alpha*"], NOT_AFTER),
        worker_entry("worker-b", 2, &["example.beta*"], NOT_AFTER),
        worker_entry("worker-c", 5, &["example.gamma*"], NOT_AFTER),
    ]
}

/// The token signer `mac` (key 7).
pub fn mac_signer(not_after: &str) -> SignerEntry {
    SignerEntry { signer_id: "mac".into(), alg: "ed25519".into(), public_key: test_key(7).public_key().b64(), not_after: not_after.into(), grants: None }
}

/// `g-all` (`*/*`), `g-alpha-get` (`example.alpha/get`) and `g-example` (`example.*/*`).
pub fn default_grants() -> Vec<Grant> {
    vec![
        Grant { grant_id: "g-all".into(), allow: vec!["*/*".into()] },
        Grant { grant_id: "g-alpha-get".into(), allow: vec!["example.alpha/get".into()] },
        Grant { grant_id: "g-example".into(), allow: vec!["example.*/*".into()] },
    ]
}

/// The networks of the rig's peers file (R-89): loopback and the two documentation ranges every test dials from
/// (`WORKER_IP` among them).
pub const PEER_NETS: [&str; 3] = ["127.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24"];
/// The rig's peers' `not_after`: after `NOT_AFTER`, so a test that lets the workers lapse meets their verdict alone.
pub const PEERS_NOT_AFTER: &str = "2028-01-01T00:00:00Z";

/// One peers entry in force through `PEERS_NOT_AFTER`.
pub fn peer_entry(cidr: &str, label: &str) -> ai_env_worker::policy::PeerEntry {
    ai_env_worker::policy::PeerEntry { cidr: cidr.into(), label: label.into(), not_after: PEERS_NOT_AFTER.into() }
}

/// `PEER_NETS`, labelled `loopback`, `test-net-2` and `test-net-3`.
pub fn default_peers() -> Vec<ai_env_worker::policy::PeerEntry> {
    PEER_NETS.iter().zip(["loopback", "test-net-2", "test-net-3"]).map(|(cidr, label)| peer_entry(cidr, label)).collect()
}

/// A chat's access id (R-148), the `chat_id` of `Rig::chat_token`.
pub const CHAT: &str = "0199a1b2-0000-7000-8000-0000000012a3";
/// Another chat's.
pub const OTHER_CHAT: &str = "0199a1b2-0000-7000-8000-0000000012a4";

/// One access entry in force through `NOT_AFTER` (R-143).
pub fn access_entry(chat: &str, grants: &[&str]) -> ai_env_worker::policy::AccessEntry {
    ai_env_worker::policy::AccessEntry { chat: chat.into(), grants: grants.iter().map(|g| g.to_string()).collect(), not_after: NOT_AFTER.into() }
}

/// The number of the key that signs the rig's agent tokens.
pub const AGENT_KEY_N: u8 = 20;

/// That key's entry at the relay: its tokens are held to `allow`, and `restricted` needs the chat's approval too.
pub fn agent_entry(allow: &[&str], restricted: &[&str]) -> AgentKeyEntry {
    let rules = |list: &[&str]| Some(list.iter().map(|r| r.to_string()).collect());
    AgentKeyEntry { allow: rules(allow), restricted: rules(restricted), ..agent_lists::key_entry("mac", test_mldsa_key(AGENT_KEY_N).public_key(), PEERS_NOT_AFTER, agent_lists::ACTIVE) }
}

/// A fresh token id.
pub fn jti() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("0199a1b2-0000-7000-9000-{:012x}", NEXT.fetch_add(1, Ordering::SeqCst))
}

/// The claims of an agent token of the rig's Mac for this relay, for 24 h from `T0`, naming these rules' sources (none of
/// the rig's is a database or a log).
pub fn agent_claims(rules: &[&str]) -> AgentClaims {
    let entry = |rule: &&str| {
        let (source, op) = rule.split_once('/').expect("a rule");
        UrlEntry { source: source.into(), ops: vec![op.into()], paths: None }
    };
    let scope = Scope { url: rules.iter().map(entry).collect(), ..Scope::default() };
    AgentClaims { iss: "mac".into(), sub: "research".into(), aud: RELAY_ID.into(), iat: T0, exp: T0 + 86_400, ttl: 86_400, jti: jti(), scope }
}

/// The token of `claims` that `key` signs.
pub fn sign_agent(key: &MlDsa65Key, claims: &AgentClaims) -> String {
    let input = agent_jwt::signing_input(&key.public_key().kid(), claims).expect("claims in their grammar");
    agent_jwt::assemble(&input, &key.sign(input.as_bytes()).expect("signs"))
}

/// An agent token of `agent_claims(rules)`.
pub fn agent_for(rules: &[&str]) -> String {
    sign_agent(&test_mldsa_key(AGENT_KEY_N), &agent_claims(rules))
}

/// This process's agent token for every source.
pub fn agent() -> String {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| agent_for(&["*/*"])).clone()
}

/// A source with these ops (JSON output, read-only, an object schema).
pub fn source(name: &str, ops: &[&str]) -> SourceDescriptor {
    SourceDescriptor {
        name: name.into(),
        version: "1.0.0".into(),
        description: "a test source".into(),
        kind: 7,
        env: "test".into(),
        sensitivity: 2,
        ops: ops
            .iter()
            .map(|o| OpDescriptor {
                name: o.to_string(),
                description: "a test op".into(),
                params_json_schema: "{\"type\":\"object\"}".into(),
                output: 1,
                read_only: true,
                ..Default::default()
            })
            .collect(),
        honors_scope: false,
    }
}

/// A's catalog: `example.alpha` (its `get` capped at {2 MiB, 500 rows, 0}) and `example.alpha.logs`.
pub fn catalog_a() -> Vec<SourceDescriptor> {
    let mut alpha = source("example.alpha", &["get", "list"]);
    alpha.ops[0].max_limits = Some(ai_env_relay_proto::v1::Limits { max_bytes: 2 << 20, max_rows: 500, max_chunks: 0 });
    vec![alpha, source("example.alpha.logs", &["get", "list"])]
}

/// B's catalog: `example.beta`.
pub fn catalog_b() -> Vec<SourceDescriptor> {
    vec![source("example.beta", &["get", "list"])]
}

/// C's catalog: `example.gamma`.
pub fn catalog_c() -> Vec<SourceDescriptor> {
    vec![source("example.gamma", &["get"])]
}

/// The rig's limits: the defaults, with the HTTP/2 keepalive off.
pub fn limits() -> Limits {
    Limits { h2_keepalive_s: 0, ..Limits::default() }
}

/// One side of a connection the test can pause (its reads stop) or cut (the stream is dropped).
pub struct Link {
    ctl: Arc<LinkCtl>,
}

struct LinkCtl {
    io: Mutex<Option<DuplexStream>>,
    paused: AtomicBool,
    waker: Mutex<Option<Waker>>,
    /// When the relay's end went (the client read the connection's end), on tokio's clock.
    peer_closed: Mutex<Option<tokio::time::Instant>>,
}

impl Link {
    /// Stops reading: the peer's writes fill the pipe and then wait.
    pub fn pause(&self) {
        self.ctl.paused.store(true, Ordering::SeqCst);
    }

    /// Reads again.
    pub fn resume(&self) {
        self.ctl.paused.store(false, Ordering::SeqCst);
        if let Some(w) = self.ctl.waker.lock().unwrap().take() {
            w.wake();
        }
    }

    /// Drops the transport: the peer sees the connection end.
    pub fn cut(&self) {
        self.ctl.io.lock().unwrap().take();
        if let Some(w) = self.ctl.waker.lock().unwrap().take() {
            w.wake();
        }
    }

    /// When the relay closed the connection (the client read its end), if it did.
    pub fn peer_closed_at(&self) -> Option<tokio::time::Instant> {
        *self.ctl.peer_closed.lock().unwrap()
    }
}

/// The client's end of a `Link`.
pub struct LinkIo(Arc<LinkCtl>);

impl AsyncRead for LinkIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.0.paused.load(Ordering::SeqCst) {
            *self.0.waker.lock().unwrap() = Some(cx.waker().clone());
            if self.0.paused.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
        }
        let mut io = self.0.io.lock().unwrap();
        match io.as_mut() {
            Some(s) => {
                let before = buf.filled().len();
                let read = Pin::new(s).poll_read(cx, buf);
                if matches!(read, Poll::Ready(Ok(()))) && buf.filled().len() == before && buf.remaining() > 0 {
                    self.0.peer_closed.lock().unwrap().get_or_insert_with(tokio::time::Instant::now);
                }
                read
            }
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for LinkIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut io = self.0.io.lock().unwrap();
        match io.as_mut() {
            Some(s) => Pin::new(s).poll_write(cx, buf),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = self.0.io.lock().unwrap();
        match io.as_mut() {
            Some(s) => Pin::new(s).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = self.0.io.lock().unwrap();
        match io.as_mut() {
            Some(s) => Pin::new(s).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

type Incoming = mpsc::UnboundedSender<Result<Peered<DuplexStream>, io::Error>>;

/// A client over a new duplex connection to one face, presenting the certificate of `cert_fp`; the endpoint's options
/// are the caller's.
pub async fn connect_with(tx: &Incoming, ip: IpAddr, cert_fp: Option<[u8; 32]>, endpoint: Endpoint, pipe: usize) -> (Channel, Link) {
    let (client, server) = tokio::io::duplex(pipe);
    tx.send(Ok(Peered::new(server, ip, cert_fp))).expect("the face is served");
    let ctl = Arc::new(LinkCtl { io: Mutex::new(Some(client)), paused: AtomicBool::new(false), waker: Mutex::new(None), peer_closed: Mutex::new(None) });
    let mut once = Some(LinkIo(Arc::clone(&ctl)));
    let channel = endpoint
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let io = once.take();
            async move { io.map(hyper_util::rt::TokioIo::new).ok_or_else(|| io::Error::other("one connection per channel")) }
        }))
        .await
        .expect("the duplex connects");
    (channel, Link { ctl })
}

/// The relay in-process.
pub struct Rig {
    pub app: RelayApp,
    pub clock: Arc<ManualClock>,
    pub sink: Arc<MemorySink>,
    pub dir: tempfile::TempDir,
    public: Incoming,
    private: Incoming,
    pub public_srv: Option<JoinHandle<Result<(), RelayError>>>,
    pub private_srv: Option<JoinHandle<Result<(), RelayError>>>,
    sessions: AtomicU64,
}

impl Rig {
    /// The rig with the rig's limits.
    pub async fn start() -> Rig {
        Rig::start_with(limits()).await
    }

    /// The rig with these limits, every live file written and polled once.
    pub async fn start_with(limits: Limits) -> Rig {
        Rig::start_without(limits, &[]).await
    }

    /// The rig with these limits and every live file but `skip` written, then polled once.
    pub async fn start_without(limits: Limits, skip: &[&str]) -> Rig {
        Rig::start_all(limits, skip, Wanted::No).await
    }

    /// The same with a messenger, which only `app.run()` starts.
    pub async fn start_all(limits: Limits, skip: &[&str], messenger: Wanted) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::at(T0);
        let sink = Arc::new(MemorySink::default());
        let cfg = Config {
            relay_id: RELAY_ID.into(),
            public_addr: "127.0.0.1:0".parse().unwrap(),
            private_addr: "127.0.0.1:0".parse().unwrap(),
            private_peers: vec!["10.42.1.0/24".parse().unwrap()],
            live_dir: dir.path().to_path_buf(),
            request_log: dir.path().join("requests.log"),
            messenger,
            limits,
        };
        let deps = Deps { clock: clock.clone(), sink: sink.clone(), params_key: key_seed(9), notifier: ai_env_relay::notify::Notifier::disabled() };
        let app = RelayApp::new(cfg, deps).expect("the rig's config is valid");
        let (public, public_rx) = mpsc::unbounded_channel();
        let (private, private_rx) = mpsc::unbounded_channel();
        let public_srv = tokio::spawn({
            let app = app.clone();
            async move { app.serve_public(tokio_stream::wrappers::UnboundedReceiverStream::new(public_rx)).await }
        });
        let private_srv = tokio::spawn({
            let app = app.clone();
            async move { app.serve_private(tokio_stream::wrappers::UnboundedReceiverStream::new(private_rx)).await }
        });
        let rig = Rig { app, clock, sink, dir, public, private, public_srv: Some(public_srv), private_srv: Some(private_srv), sessions: AtomicU64::new(1) };
        if !skip.contains(&WORKERS_FILE) {
            rig.write_workers(&default_workers());
        }
        if !skip.contains(&SIGNERS_FILE) {
            rig.write_signers(&[mac_signer(NOT_AFTER)]);
        }
        if !skip.contains(&GRANTS_FILE) {
            rig.write_grants(&default_grants());
        }
        if !skip.contains(&TLS_FILE) {
            let ca = certs::Ca::new("test relay CA", key_seed(11));
            let leaf = ca.leaf(1, &["ai-env-relay"], &[[10, 42, 0, 20]], key_seed(12));
            rig.write(TLS_FILE, certs::tls_pem(&leaf, &ca).as_bytes());
        }
        if !skip.contains(&ai_env_relay::lists::PEERS_FILE) {
            rig.write_peers(&default_peers());
        }
        if !skip.contains(&AGENT_KEY_FILE) {
            rig.write_agent_key(&[agent_entry(&["*/*"], &[])]);
        }
        if !skip.contains(&AGENT_REVOKED_FILE) {
            rig.write_revoked(&[]);
        }
        if !skip.contains(&FETCHED_FILE) {
            rig.write_fetched(T0);
        }
        rig.app.poll_files();
        rig
    }

    pub fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }

    /// Replaces a live file by one rename, as I's reload does.
    pub fn write(&self, file: &str, bytes: &[u8]) {
        let tmp = self.dir.path().join(format!(".{file}.tmp"));
        std::fs::write(&tmp, bytes).unwrap();
        std::fs::rename(&tmp, self.path(file)).unwrap();
    }

    pub fn remove(&self, file: &str) {
        let _ = std::fs::remove_file(self.path(file));
    }

    pub fn write_workers(&self, list: &[WorkerEntry]) {
        self.write(WORKERS_FILE, policy::render_workers(list).unwrap().as_bytes());
    }

    pub fn write_signers(&self, list: &[SignerEntry]) {
        self.write(SIGNERS_FILE, policy::render_signers(list).unwrap().as_bytes());
    }

    pub fn write_grants(&self, list: &[Grant]) {
        self.write(GRANTS_FILE, policy::render_grants(list).unwrap().as_bytes());
    }

    pub fn write_peers(&self, list: &[ai_env_worker::policy::PeerEntry]) {
        self.write(ai_env_relay::lists::PEERS_FILE, policy::render_peers(list).unwrap().as_bytes());
    }

    pub fn write_access(&self, list: &[ai_env_worker::policy::AccessEntry]) {
        self.write(ai_env_relay::lists::ACCESS_FILE, policy::render_access(list).unwrap().as_bytes());
    }

    pub fn write_agent_key(&self, list: &[AgentKeyEntry]) {
        self.write(AGENT_KEY_FILE, agent_lists::render_agent_key(list).unwrap().as_bytes());
    }

    pub fn write_revoked(&self, list: &[RevokedEntry]) {
        self.write(AGENT_REVOKED_FILE, agent_lists::render_revoked(list).unwrap().as_bytes());
    }

    pub fn write_fetched(&self, unix: u64) {
        self.write(FETCHED_FILE, format!("{unix}\n").as_bytes());
    }

    /// The live files' bytes.
    pub fn read(&self, file: &str) -> Vec<u8> {
        std::fs::read(self.path(file)).unwrap()
    }

    /// `poll_files()`.
    pub fn poll(&self) -> [(&'static str, ai_env_relay::files::Poll); 8] {
        self.app.poll_files()
    }

    /// A worker's connection to the public face, presenting key 1's certificate.
    pub async fn public_channel(&self) -> (Channel, Link) {
        self.public_channel_as(1).await
    }

    /// A worker's connection to the public face, presenting this seed's certificate (R-129).
    pub async fn public_channel_as(&self, seed: u8) -> (Channel, Link) {
        connect_with(&self.public, WORKER_IP.parse().unwrap(), Some(client_fp(seed)), Endpoint::from_static("http://ai-env-relay"), 1 << 20).await
    }

    /// A connection to the public face that presents no certificate (R-129): `admit` never lets one through (R-124).
    pub async fn public_channel_bare(&self) -> (Channel, Link) {
        connect_with(&self.public, WORKER_IP.parse().unwrap(), None, Endpoint::from_static("http://ai-env-relay"), 1 << 20).await
    }

    /// A worker's connection with these endpoint options and pipe size, presenting key 1's certificate.
    pub async fn public_channel_with(&self, endpoint: Endpoint, pipe: usize) -> (Channel, Link) {
        connect_with(&self.public, WORKER_IP.parse().unwrap(), Some(client_fp(1)), endpoint, pipe).await
    }

    /// A worker's connection to the public face from `ip` (every other channel dials from `WORKER_IP`), presenting key
    /// 1's certificate (R-129).
    pub async fn public_channel_from(&self, ip: IpAddr) -> (Channel, Link) {
        self.public_channel_from_as(ip, 1).await
    }

    /// A worker's connection to the public face from `ip`, presenting this seed's certificate: relay 37's second address.
    pub async fn public_channel_from_as(&self, ip: IpAddr, seed: u8) -> (Channel, Link) {
        connect_with(&self.public, ip, Some(client_fp(seed)), Endpoint::from_static("http://ai-env-relay"), 1 << 20).await
    }

    /// A VM's connection to the private face.
    pub async fn private_channel(&self) -> (Channel, Link) {
        connect_with(&self.private, VM_IP.parse().unwrap(), None, Endpoint::from_static("http://10.42.0.20"), 1 << 20).await
    }

    /// A VM's connection with these endpoint options and pipe size.
    pub async fn private_channel_with(&self, endpoint: Endpoint, pipe: usize) -> (Channel, Link) {
        connect_with(&self.private, VM_IP.parse().unwrap(), None, endpoint, pipe).await
    }

    /// A bare connection to the private face, its client's end, for a test that speaks HTTP/2 frame by frame.
    pub fn private_raw(&self, pipe: usize) -> DuplexStream {
        let (client, server) = tokio::io::duplex(pipe);
        self.private.send(Ok(Peered::new(server, VM_IP.parse().unwrap(), None))).expect("the face is served");
        client
    }

    /// A bare connection to the public face from the worker's address, presenting key 1's certificate, its client's
    /// end (relay 36).
    pub fn public_raw(&self, pipe: usize) -> DuplexStream {
        let (client, server) = tokio::io::duplex(pipe);
        self.public.send(Ok(Peered::new(server, WORKER_IP.parse().unwrap(), Some(client_fp(1))))).expect("the face is served");
        client
    }

    /// A VM client.
    pub async fn client(&self) -> RelayClient<Channel> {
        RelayClient::new(self.private_channel().await.0)
    }

    /// A fresh session id.
    pub fn session_id(&self) -> String {
        format!("0199a1b2-0000-7000-8000-{:012x}", self.sessions.fetch_add(1, Ordering::SeqCst))
    }

    /// The claims of a fresh session with `grant_id`, for this relay (R-137), issued now for an hour.
    pub fn claims(&self, grant_id: &str) -> SessionClaims {
        let iat = self.clock.unix();
        SessionClaims {
            kid: "mac".into(),
            aud: RELAY_ID.into(),
            caller_id: "mac".into(),
            session_id: self.session_id(),
            chat_id: None,
            grant_id: grant_id.into(),
            vm_id: VM_ID.into(),
            iat,
            exp: iat + 3600,
        }
    }

    /// A token of a fresh session with `grant_id`, minted with W/M's `session::mint_for` by `mac` (key 7).
    pub fn token(&self, grant_id: &str) -> String {
        mint(7, &self.claims(grant_id))
    }

    /// The same, of the chat whose access id is `chat` (R-145: the access list's key).
    pub fn chat_token(&self, grant_id: &str, chat: &str) -> String {
        mint(7, &SessionClaims { chat_id: Some(chat.into()), ..self.claims(grant_id) })
    }

    /// The request log's lines of one kind.
    pub fn lines(&self, ev: &str) -> Vec<serde_json::Value> {
        self.sink.lines().iter().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["ev"] == ev).collect()
    }

    /// Waits (polling, on tokio's clock) until `f` holds; panics after `within`.
    pub async fn until(&self, within: Duration, what: &str, f: impl Fn(&Rig) -> bool) {
        let until = tokio::time::Instant::now() + within;
        while !f(self) {
            assert!(tokio::time::Instant::now() < until, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// Waits until `n` tunnels are installed.
    pub async fn tunnels(&self, n: u64) {
        self.until(Duration::from_secs(10), &format!("{n} tunnels"), |r| r.app.snapshot().tunnels == n).await;
    }
}

/// A token of `claims`, for the relay its `aud` names, signed by a seed's key.
pub fn mint(seed: u8, claims: &SessionClaims) -> String {
    session::mint_for(&test_key(seed), claims, &claims.aud, claims.iat).expect("W/M's mint")
}

/// A request carrying `token` in `x-ai-env-session`.
pub fn with_token<T>(msg: T, token: &str) -> tonic::Request<T> {
    let mut r = tonic::Request::new(msg);
    r.metadata_mut().insert(ai_env_relay::session::SESSION_HEADER, token.parse().unwrap());
    r
}

/// `ListSources` with `token` and [`agent`]'s.
pub async fn list(client: &mut RelayClient<Channel>, token: &str) -> Result<ListSourcesResponse, tonic::Status> {
    list_as(client, token, &[agent()]).await
}

/// `ListSources` with `token` and these agent tokens.
pub async fn list_as(client: &mut RelayClient<Channel>, token: &str, agents: &[String]) -> Result<ListSourcesResponse, tonic::Status> {
    client.list_sources(with_token(ListSourcesRequest { agent_tokens: agents.join(" ") }, token)).await.map(|r| r.into_inner())
}

/// A `Call` of `source`/`op` with `params`, `token` and [`agent`]'s; its stream.
pub async fn call(client: &mut RelayClient<Channel>, token: &str, source: &str, op: &str, params: &[u8]) -> Result<tonic::Streaming<CallChunk>, tonic::Status> {
    call_with(client, token, request(source, op, params)).await
}

/// A `Call` of `source`/`op` with `token` and this agent token.
pub async fn call_as(client: &mut RelayClient<Channel>, token: &str, agent: &str, source: &str, op: &str) -> Result<tonic::Streaming<CallChunk>, tonic::Status> {
    call_with(client, token, CallRequest { agent_token: agent.into(), ..request(source, op, b"{}") }).await
}

/// A `Call` of this request with `token`.
pub async fn call_with(client: &mut RelayClient<Channel>, token: &str, req: CallRequest) -> Result<tonic::Streaming<CallChunk>, tonic::Status> {
    client.call(with_token(req, token)).await.map(|r| r.into_inner())
}

/// Every chunk of a call's stream, then its status.
pub async fn drain(mut s: tonic::Streaming<CallChunk>) -> (Vec<CallChunk>, Result<(), tonic::Status>) {
    let mut out = Vec::new();
    loop {
        match s.message().await {
            Ok(Some(c)) => out.push(c),
            Ok(None) => return (out, Ok(())),
            Err(e) => return (out, Err(e)),
        }
    }
}

/// The names (and availability) `ListSources` shows.
pub fn names(r: &ListSourcesResponse) -> Vec<(String, bool)> {
    r.sources.iter().map(|s| (s.descriptor.as_ref().unwrap().name.clone(), s.available)).collect()
}

/// A path under the rig (for tests that write extra files).
pub fn join(dir: &Path, file: &str) -> PathBuf {
    dir.join(file)
}

/// A `Call` with `token`, its whole response (the request id is in its metadata).
pub async fn call_response(client: &mut RelayClient<Channel>, token: &str, req: CallRequest) -> Result<tonic::Response<tonic::Streaming<CallChunk>>, tonic::Status> {
    client.call(with_token(req, token)).await
}

/// A call request with [`agent`]'s token, no deadline and no limits.
pub fn request(source: &str, op: &str, params: &[u8]) -> CallRequest {
    CallRequest { source: source.into(), op: op.into(), params_json: params.to_vec(), deadline_ms: 0, limits: None, agent_token: agent() }
}

/// The request id a response or a refusal carries (R-30).
pub fn request_id(metadata: &tonic::metadata::MetadataMap) -> String {
    metadata.get(ai_env_relay::private::REQUEST_ID_HEADER).expect("x-ai-env-request-id").to_str().unwrap().to_string()
}

/// A source's name and its ops, as `ListSources` shows them.
pub fn listed_ops(r: &ListSourcesResponse) -> Vec<(String, Vec<String>)> {
    r.sources.iter().map(|s| s.descriptor.as_ref().unwrap()).map(|d| (d.name.clone(), d.ops.iter().map(|o| o.name.clone()).collect())).collect()
}

/// One row of `listed_ops`.
pub fn ops_row(name: &str, ops: &[&str]) -> (String, Vec<String>) {
    (name.to_string(), ops.iter().map(|o| o.to_string()).collect())
}

/// A refused call's (code, message).
pub fn refusal(r: Result<tonic::Streaming<CallChunk>, tonic::Status>) -> (Code, String) {
    let s = r.expect_err("refused");
    (s.code(), s.message().to_string())
}

/// The call answered: its chunks' one final and no error. `Script::echo`'s answer, or a held call's.
pub async fn answered(r: Result<tonic::Streaming<CallChunk>, tonic::Status>) {
    let (chunks, end) = drain(r.expect("granted")).await;
    assert!(end.is_ok(), "{end:?}");
    assert!(chunks.last().is_some_and(|c| c.r#final && c.error.is_none()), "{chunks:?}");
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Unpadded base64url.
pub fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(B64URL[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

/// Its bytes back.
pub fn b64url_decode(s: &str) -> Vec<u8> {
    let vals: Vec<u32> = s.bytes().map(|b| B64URL.iter().position(|x| *x == b).unwrap() as u32).collect();
    let mut out = Vec::new();
    for c in vals.chunks(4) {
        let n = c.iter().enumerate().fold(0u32, |acc, (i, v)| acc | (v << (18 - 6 * i)));
        for i in 0..c.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    out
}
