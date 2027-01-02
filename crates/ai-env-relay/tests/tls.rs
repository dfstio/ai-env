//! The relay's TLS and process (§R-relay.7, tls 1 to 27): real loopback sockets through `run`, or
//! `tokio::io::duplex` through `admit`; certificates from `tests/common/certs.rs`, built at run time.

mod common;

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use ai_env_relay::files::TLS_FILE;
use ai_env_relay::lists::{GRANTS_FILE, SIGNERS_FILE, WORKERS_FILE};
use ai_env_relay::notify::Notifier;
use ai_env_relay::reqlog::MemorySink;
use ai_env_relay::{Config, Deps, Face, Limits, RelayApp};
use ai_env_relay_proto::v1::relay_client::RelayClient;
use ai_env_relay_proto::v1::worker_tunnel_client::WorkerTunnelClient;
use ai_env_relay_proto::v1::{worker_frame, ListSourcesRequest, WorkerFrame};
use ai_env_worker::policy;
use common::certs::{self, Ca, Leaf};
use common::clock::ManualClock;
use common::keys::key_seed;
use common::rig::{callers, catalog_a, default_grants, default_workers, mac_signer, mint, with_token, worker_entry, NOT_AFTER, T0};
use common::worker::{hello, proof, Script, TestWorker};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{HandshakeKind, NamedGroup};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::Code;

/// One test of this binary at a time: tls 4 sets `WATCHDOG_USEC` for `run` to read, and every other test's `run`
/// reads it too, as C code beside them may (aws-lc reads the environment at its first use); `setenv` must never run
/// beside those reads. A tokio lock, held across each test's awaits (R-73 keeps `std::sync` guards off them).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `WATCHDOG_USEC` set for one test (with no `WATCHDOG_PID`: any pid), and removed when it ends, pass or fail.
struct WatchdogEnv;

impl WatchdogEnv {
    fn set(usec: &str) -> WatchdogEnv {
        std::env::set_var("WATCHDOG_USEC", usec);
        std::env::remove_var("WATCHDOG_PID");
        WatchdogEnv
    }
}

impl Drop for WatchdogEnv {
    fn drop(&mut self) {
        std::env::remove_var("WATCHDOG_USEC");
    }
}

/// The bastion of these tests, from which every client of the public face comes: the loopback's address, because `run`'s
/// sockets see no other.
const BASTION: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

/// A relay with its live directory, for `run` or `admit`.
struct Box_ {
    app: RelayApp,
    cfg: Config,
    sink: Arc<MemorySink>,
    dir: tempfile::TempDir,
    ca: Ca,
    clock: Arc<ManualClock>,
}

fn write(dir: &std::path::Path, file: &str, bytes: &[u8]) {
    let tmp = dir.join(format!(".{file}.tmp"));
    std::fs::write(&tmp, bytes).unwrap();
    std::fs::rename(&tmp, dir.join(file)).unwrap();
}

fn leaf(ca: &Ca, serial: u64, seed: u8) -> Leaf {
    ca.leaf(serial, &["ai-env-relay"], &[[10, 42, 0, 20]], key_seed(seed))
}

/// The rig's worker of a key: 1 is `worker-a`, 2 `worker-b`, 5 `worker-c`.
fn worker_of(seed: u8) -> &'static str {
    match seed {
        1 => "worker-a",
        2 => "worker-b",
        5 => "worker-c",
        other => panic!("no worker of key {other}"),
    }
}

/// That worker's client certificate under `ca` (R-129), its TLS key from a seed of its own. `Ca::client_leaf` makes the
/// same bytes each time, so this is the certificate whose `tls_fp` `relay()` wrote.
fn client_leaf(ca: &Ca, seed: u8) -> Leaf {
    ca.client_leaf(100 + u64::from(seed), worker_of(seed), key_seed(seed + 30))
}

/// A `tls_fp`, as a list holds it.
fn tls_fp(leaf: &Leaf) -> Option<String> {
    Some(hex::encode(leaf.sha256()))
}

/// The rig's workers A, B and C, each holding its real client certificate under `ca` (R-129).
fn workers_under(ca: &Ca) -> Vec<policy::WorkerEntry> {
    default_workers().into_iter().zip([1, 2, 5]).map(|(entry, seed)| policy::WorkerEntry { tls_fp: tls_fp(&client_leaf(ca, seed)), ..entry }).collect()
}

/// The rig's agent key, its tokens held to nothing, and no revoked token.
fn write_agent_lists(dir: &std::path::Path) {
    let key = ai_env_worker::agent_lists::render_agent_key(&[common::rig::agent_entry(&["*/*"], &[])]).unwrap();
    write(dir, ai_env_relay::lists::AGENT_KEY_FILE, key.as_bytes());
    write(dir, ai_env_relay::lists::AGENT_REVOKED_FILE, b"[]");
}

/// The public face at the relay's one address, the private face for `peers`.
fn relay(limits: Limits, peers: &[&str], with_tls: bool, notifier: Notifier) -> Box_ {
    relay_at("[::1]:0", limits, peers, with_tls, notifier)
}

/// The same with its public face at `public`.
fn relay_at(public: &str, limits: Limits, peers: &[&str], with_tls: bool, notifier: Notifier) -> Box_ {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("test relay CA", key_seed(11));
    write(dir.path(), WORKERS_FILE, policy::render_workers(&workers_under(&ca)).unwrap().as_bytes());
    write(dir.path(), SIGNERS_FILE, policy::render_signers(&[mac_signer(NOT_AFTER)]).unwrap().as_bytes());
    write(dir.path(), GRANTS_FILE, policy::render_grants(&default_grants()).unwrap().as_bytes());
    write_agent_lists(dir.path());
    write(dir.path(), "fetched", format!("{T0}\n").as_bytes());
    if with_tls {
        write(dir.path(), TLS_FILE, certs::tls_pem(&leaf(&ca, 1, 12), &ca).as_bytes());
    }
    let clock = ManualClock::at(T0);
    let sink = Arc::new(MemorySink::default());
    let cfg = Config {
        relay_id: "relay-test".into(),
        public_addr: public.parse().unwrap(),
        private_addr: "127.0.0.1:0".parse().unwrap(),
        callers: callers(&BASTION.to_string(), &peers.join(",")),
        live_dir: dir.path().to_path_buf(),
        request_log: dir.path().join("requests.log"),
        messenger: Default::default(),
        limits,
    };
    let app = RelayApp::new(cfg.clone(), Deps { clock: clock.clone(), sink: sink.clone(), params_key: key_seed(9), notifier }).unwrap();
    Box_ { app, cfg, sink, dir, ca, clock }
}

/// What the logs call a certificate.
fn cert_word(leaf: &Leaf) -> String {
    hex::encode(leaf.sha256())[..12].to_string()
}

/// A worker with a key and a client certificate of its own, for what counts by certificate.
struct Holder {
    id: String,
    seed: u8,
    leaf: Leaf,
    cfg: Arc<rustls::ClientConfig>,
}

impl Holder {
    fn word(&self) -> String {
        cert_word(&self.leaf)
    }

    /// A new connection's handshake whose proof `breaks` or not (`handshake_of`).
    async fn shakes(&self, app: &RelayApp, face: &PublicFace, breaks: bool) -> Result<TestWorker, Code> {
        handshake_of(app, face, Arc::clone(&self.cfg), &self.id, self.seed, breaks).await
    }
}

/// `N` such workers on the relay's list, beside the rig's three.
fn holders<const N: usize>(b: &Box_) -> [Holder; N] {
    let mut list = workers_under(&b.ca);
    let made = std::array::from_fn(|i| {
        let seed = 60 + i as u8;
        let id = format!("worker-{seed}");
        let leaf = b.ca.client_leaf(u64::from(seed), &id, key_seed(seed + 100));
        list.push(policy::WorkerEntry { tls_fp: tls_fp(&leaf), ..worker_entry(&id, seed, &["example.alpha*"], NOT_AFTER) });
        let cfg = client_presenting(&[&b.ca], &[&rustls::version::TLS13], &[&leaf.cert_der], &leaf);
        Holder { id, seed, leaf, cfg }
    });
    write(b.dir.path(), WORKERS_FILE, policy::render_workers(&list).unwrap().as_bytes());
    b.app.poll_files();
    made
}

fn limits() -> Limits {
    Limits { h2_keepalive_s: 0, ..Limits::default() }
}

/// Starts `run` and waits for both faces to be bound.
async fn running(b: &Box_) -> (tokio::task::JoinHandle<Result<(), ai_env_relay::RelayError>>, SocketAddr, SocketAddr) {
    let app = b.app.clone();
    let task = tokio::spawn(async move { app.run().await });
    for _ in 0..500 {
        if let Some((public, private)) = b.app.bound() {
            return (task, public, private);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("run never bound its faces");
}

/// A client under `roots`, about to say which certificate it presents.
fn client_builder(roots: &[&Ca], versions: &[&'static rustls::SupportedProtocolVersion]) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert> {
    let mut store = rustls::RootCertStore::empty();
    for ca in roots {
        store.add(CertificateDer::from(ca.cert_der.clone())).unwrap();
    }
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_protocol_versions(versions).unwrap().with_root_certificates(store)
}

fn h2_client(mut cfg: rustls::ClientConfig) -> Arc<rustls::ClientConfig> {
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

/// A client with `worker-a`'s certificate under the first of `roots` (R-129): the public face requires one, and the
/// private face never asks for it.
fn client_config(roots: &[&Ca], versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<rustls::ClientConfig> {
    let identity = client_leaf(roots[0], 1);
    client_presenting(roots, versions, &[&identity.cert_der], &identity)
}

/// A client presenting `chain`, its leaf first, with `key_of`'s key.
fn client_presenting(roots: &[&Ca], versions: &[&'static rustls::SupportedProtocolVersion], chain: &[&[u8]], key_of: &Leaf) -> Arc<rustls::ClientConfig> {
    let chain = chain.iter().map(|der| CertificateDer::from(der.to_vec())).collect();
    let key = PrivatePkcs8KeyDer::from(key_of.key_pkcs8.clone());
    h2_client(client_builder(roots, versions).with_client_auth_cert(chain, key.into()).unwrap())
}

/// A client with no certificate.
fn client_bare(roots: &[&Ca], versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<rustls::ClientConfig> {
    h2_client(client_builder(roots, versions).with_no_client_auth())
}

/// Presents one certificate with whatever key it was given.
#[derive(Debug)]
struct Presents(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for Presents {
    fn resolve(&self, _hints: &[&[u8]], _schemes: &[rustls::SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A client presenting `holder`'s certificate, which is no secret, and signing with `key_of`'s key: rustls's builder
/// refuses that pair, a resolver does not.
fn client_without_its_key(roots: &[&Ca], versions: &[&'static rustls::SupportedProtocolVersion], holder: &Leaf, key_of: &Leaf) -> Arc<rustls::ClientConfig> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let key = provider.key_provider.load_private_key(PrivatePkcs8KeyDer::from(key_of.key_pkcs8.clone()).into()).unwrap();
    let presented = rustls::sign::CertifiedKey::new(vec![CertificateDer::from(holder.cert_der.clone())], key);
    h2_client(client_builder(roots, versions).with_client_cert_resolver(Arc::new(Presents(Arc::new(presented)))))
}

async fn tls_connect(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    tokio_rustls::TlsConnector::from(cfg).connect(ServerName::try_from("ai-env-relay").unwrap(), tcp).await
}

async fn channel(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> Channel {
    Endpoint::from_static("http://ai-env-relay")
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let cfg = Arc::clone(&cfg);
            async move { tls_connect(addr, cfg).await.map(hyper_util::rt::TokioIo::new) }
        }))
        .await
        .expect("a TLS channel")
}

fn token() -> String {
    let claims = ai_env_worker::session::SessionClaims {
        kid: "mac".into(),
        aud: "relay-test".into(),
        caller_id: "mac".into(),
        session_id: "0199a1b2-0000-7000-8000-000000000002".into(),
        chat_id: None,
        grant_id: "g-all".into(),
        vm_id: common::rig::VM_ID.into(),
        iat: T0,
        exp: T0 + 3600,
    };
    mint(7, &claims)
}

fn rustls_error(e: &io::Error) -> Option<&rustls::Error> {
    e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>())
}

/// Reads until the peer closes; the bytes it wrote.
async fn read_to_close(mut s: TcpStream, within: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    tokio::time::timeout(within, s.read_to_end(&mut out)).await.expect("closed in time").ok();
    out
}

/// TLS 1.
#[tokio::test]
async fn the_relay_speaks_tls13_only() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    let (task, public, private) = running(&b).await;
    let mut client = RelayClient::new(channel(private, client_config(&[&b.ca], &[&rustls::version::TLS13])).await);
    let listed = client.list_sources(with_token(ListSourcesRequest::default(), &token())).await.expect("ListSources over TLS 1.3");
    assert!(listed.into_inner().sources.is_empty());
    let worker = TestWorker::open_on(channel(public, client_config(&[&b.ca], &[&rustls::version::TLS13])).await).await.expect("the Challenge over TLS 1.3");
    drop(worker);

    // Both faces, each client with its certificate (R-124).
    let other = Ca::new("another CA", key_seed(21));
    for face in [public, private] {
        let old = tls_connect(face, client_config(&[&b.ca], &[&rustls::version::TLS12])).await.expect_err("TLS 1.2 refused");
        assert!(matches!(rustls_error(&old), Some(rustls::Error::AlertReceived(rustls::AlertDescription::ProtocolVersion))), "{old:?}");
        let refused = tls_connect(face, client_config(&[&other], &[&rustls::version::TLS13])).await.expect_err("another CA");
        assert!(
            matches!(rustls_error(&refused), Some(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))),
            "{refused:?}"
        );
    }

    let mismatched = certs::tls_pem_with_key(&leaf(&b.ca, 2, 12), &b.ca, &leaf(&b.ca, 3, 13));
    assert!(ai_env_relay::tls::server_config(mismatched.as_bytes()).is_err());
    let configs = ai_env_relay::tls::server_config(certs::tls_pem(&leaf(&b.ca, 4, 14), &b.ca).as_bytes()).unwrap();
    for config in [&configs.public, &configs.private] {
        assert_eq!(config.alpn_protocols, vec![b"h2".to_vec()]);
        assert_eq!((config.max_early_data_size, config.send_tls13_tickets), (0, 0));
    }
    b.app.shutdown();
    task.await.unwrap().unwrap();
}

/// Through `run`, on a socket for both families: the public face admits the bastion's one address. Anybody else is closed with
/// no byte written, an IPv4 caller too, which the socket shows as `::ffff:a.b.c.d`: a MicroVM's side is named in the peer
/// line, a stranger's address is in it. The private face stays as it is.
#[tokio::test]
async fn the_public_face_admits_the_bastion_alone() {
    let _serial = SERIAL.lock().await;
    for (inside, other) in [("127.0.0.0/8", "inside"), ("10.42.1.0/24", "127.0.0.1")] {
        let b = relay_at("[::]:0", limits(), &[inside], true, Notifier::disabled());
        let (task, public, private) = running(&b).await;
        assert!(public.is_ipv6() && private.is_ipv4());
        let at = |ip: &str| SocketAddr::from((ip.parse::<IpAddr>().unwrap(), public.port()));
        let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
        let worker = TestWorker::open_on(channel(at("::1"), cfg).await).await.expect("the Challenge for the bastion");
        drop(worker);
        let refused = TcpStream::connect(at("127.0.0.1")).await.unwrap();
        assert!(read_to_close(refused, Duration::from_secs(30)).await.is_empty(), "closed with no byte written");
        assert_eq!(public_refusals(&b), [("not_in_peers".to_string(), other.to_string())]);
        b.app.shutdown();
        task.await.unwrap().unwrap();
    }
}

/// TLS 2.
#[tokio::test]
async fn no_tls_material_means_no_service() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], false, Notifier::disabled());
    let (task, _public, private) = running(&b).await;
    let tcp = TcpStream::connect(private).await.unwrap();
    assert!(read_to_close(tcp, Duration::from_secs(5)).await.is_empty(), "closed with no byte written");
    assert!(b.sink.lines().iter().any(|l| l.contains("\"reason\":\"no_tls\"")));

    write(b.dir.path(), TLS_FILE, certs::tls_pem(&leaf(&b.ca, 1, 12), &b.ca).as_bytes());
    b.app.poll_files();
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let mut old = RelayClient::new(channel(private, Arc::clone(&cfg)).await);
    old.list_sources(with_token(ListSourcesRequest::default(), &token())).await.expect("served once tls.pem is there");

    let new_leaf = leaf(&b.ca, 2, 13);
    write(b.dir.path(), TLS_FILE, certs::tls_pem(&new_leaf, &b.ca).as_bytes());
    b.app.poll_files();
    let fresh = tls_connect(private, Arc::clone(&cfg)).await.unwrap();
    let seen = fresh.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec();
    assert_eq!(seen, new_leaf.cert_der, "a new connection sees the new leaf");
    old.list_sources(with_token(ListSourcesRequest::default(), &token())).await.expect("an older connection keeps working");
    // A TLS connection that never speaks HTTP/2 would hold the drain to its 5 s.
    drop((fresh, old));
    b.app.shutdown();
    task.await.unwrap().unwrap();
}

/// TLS 3.
#[tokio::test]
async fn a_peer_outside_the_vm_cidr_is_dropped() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["10.42.1.0/24"], true, Notifier::disabled());
    let (task, _public, private) = running(&b).await;
    let tcp = TcpStream::connect(private).await.unwrap();
    assert!(read_to_close(tcp, Duration::from_secs(5)).await.is_empty());
    let peers: Vec<serde_json::Value> = b.sink.lines().iter().map(|l| serde_json::from_str(l).unwrap()).filter(|v: &serde_json::Value| v["ev"] == "peer").collect();
    assert_eq!(peers.len(), 1);
    assert_eq!((peers[0]["face"].as_str(), peers[0]["reason"].as_str(), peers[0]["peer"].as_str()), (Some("private"), Some("not_in_peers"), Some("127.0.0.1")));
    b.app.shutdown();
    task.await.unwrap().unwrap();

    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    let (task, _public, private) = running(&b).await;
    tls_connect(private, client_config(&[&b.ca], &[&rustls::version::TLS13])).await.expect("inside the peers, TLS completes");
    b.app.shutdown();
    task.await.unwrap().unwrap();
}

/// TLS 4.
#[tokio::test]
async fn run_binds_both_faces_then_notifies_ready_and_pings_the_watchdog() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("n.sock");
    let sock = tokio::net::UnixDatagram::bind(&path).unwrap();
    // A 200 ms watchdog interval: a third of WATCHDOG_USEC, read by `run` (no WATCHDOG_PID: any pid).
    let _env = WatchdogEnv::set("600000");
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::with_socket(path.clone()));
    let app = b.app.clone();
    let task = tokio::spawn(async move { app.run().await });
    let mut buf = [0u8; 256];
    let first = datagram(&sock, &mut buf).await;
    assert!(first.contains("READY=1"), "{first}");
    let (public, private) = b.app.bound().expect("bound before READY");
    TcpStream::connect(public).await.expect("the public face accepts");
    TcpStream::connect(private).await.expect("the private face accepts");
    // On the paused clock from here: a second holds its five pings however late a busy machine runs the relay's task.
    tokio::time::pause();
    tokio::time::sleep(Duration::from_millis(200)).await;
    pings_waiting(&sock);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let pings = pings_waiting(&sock);
    assert!((4..=6).contains(&pings), "{pings} pings in a second");
    let stopped = tokio::time::Instant::now();
    b.app.shutdown();
    let mut stopping = false;
    for _ in 0..20 {
        if datagram(&sock, &mut buf).await == "STOPPING=1\n" {
            stopping = true;
            break;
        }
    }
    assert!(stopping, "STOPPING=1 after shutdown");
    let done = tokio::time::timeout(Duration::from_secs(6), task).await.expect("run returns within 6 s");
    assert!(done.unwrap().is_ok());
    assert!(stopped.elapsed() <= Duration::from_secs(6));
}

/// Reads the sd_notify datagrams that wait; how many of them are pings.
fn pings_waiting(sock: &tokio::net::UnixDatagram) -> usize {
    let mut buf = [0u8; 256];
    let mut pings = 0;
    while let Ok(n) = sock.try_recv(&mut buf) {
        if &buf[..n] == b"WATCHDOG=1\n" {
            pings += 1;
        }
    }
    pings
}

/// The next sd_notify datagram.
async fn datagram(sock: &tokio::net::UnixDatagram, buf: &mut [u8; 256]) -> String {
    let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(buf)).await.expect("a datagram").unwrap();
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

/// TLS 5: a connection that never starts TLS is cut at `tls_handshake_timeout_ms` (R-2), here a tenth of the default's
/// 3 s (F24), with a peer line `tls_timeout`: through `admit` on the paused clock, at that instant; then a TCP
/// connection through `run`, on the real clock, not before it.
#[tokio::test(start_paused = true)]
async fn a_slow_tls_client_is_cut() {
    let _serial = SERIAL.lock().await;
    assert_eq!(Limits::default().tls_handshake_timeout_ms, 3000, "F24: 3 s, not 10");
    let l = Limits { tls_handshake_timeout_ms: Limits::default().tls_handshake_timeout_ms / 10, ..limits() };
    let b = relay(l.clone(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let (_client, server) = tokio::io::duplex(1 << 16);
    let t0 = tokio::time::Instant::now();
    assert!(b.app.admit(Face::Public, server, BASTION).await.is_none(), "no TLS");
    assert_eq!(t0.elapsed(), Duration::from_millis(300), "cut at the relay's own limit");
    assert_eq!(peer_lines(&b, "tls_timeout").len(), 1);

    tokio::time::resume();
    let b = relay(l, &["127.0.0.0/8"], true, Notifier::disabled());
    let (task, public, _private) = running(&b).await;
    let t0 = std::time::Instant::now();
    let tcp = TcpStream::connect(public).await.unwrap();
    read_to_close(tcp, Duration::from_secs(5)).await;
    let took = t0.elapsed();
    assert!(took >= Duration::from_millis(300), "{took:?}");
    assert!(b.sink.lines().iter().any(|l| l.contains("\"reason\":\"tls_timeout\"")));
    b.app.shutdown();
    task.await.unwrap().unwrap();
}

/// Both ends of an admitted duplex connection.
type Admitted = (ai_env_relay::Peered<tokio_rustls::server::TlsStream<tokio::io::DuplexStream>>, tokio_rustls::client::TlsStream<tokio::io::DuplexStream>);

/// One connection of the bastion's through `admit` over duplex, its TLS client run beside it; Some when admitted.
async fn admitted(app: &RelayApp, cfg: Arc<rustls::ClientConfig>) -> Option<Admitted> {
    admitted_over(app, cfg, 1 << 16).await
}

/// `admitted` over a pipe of `pipe` bytes each way.
async fn admitted_over(app: &RelayApp, cfg: Arc<rustls::ClientConfig>, pipe: usize) -> Option<Admitted> {
    let (client, server) = tokio::io::duplex(pipe);
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let (served, client) = tokio::join!(app.admit(Face::Public, server, BASTION), connector.connect(ServerName::try_from("ai-env-relay").unwrap(), client));
    match (served, client) {
        (Some(s), Ok(c)) => Some((s, c)),
        _ => None,
    }
}

/// One public connection that the certificate's own limits refuse, for `reason`: nothing but a finished handshake says whose
/// it is, so it is closed after that one, with no byte and one peer line that names the certificate.
async fn refused_after_tls(b: &Box_, cfg: &Arc<rustls::ClientConfig>, cert: &str, reason: &str) {
    let before = cert_lines(b, reason, cert);
    let (client, server) = tokio::io::duplex(1 << 16);
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(cfg));
    let (served, client) = tokio::join!(b.app.admit(Face::Public, server, BASTION), connector.connect(ServerName::try_from("ai-env-relay").unwrap(), client));
    assert!(served.is_none(), "{cert}: {reason}");
    let mut got = Vec::new();
    client.expect("the client's own handshake ends first").read_to_end(&mut got).await.ok();
    assert!(got.is_empty(), "{cert}: closed with no byte");
    assert_eq!(cert_lines(b, reason, cert), before + 1, "{cert}: {reason}: {:?}", b.sink.lines());
}

/// The public face's peer lines for `reason` that name this certificate.
fn cert_lines(b: &Box_, reason: &str, cert: &str) -> usize {
    peer_lines(b, reason).iter().filter(|l| l["face"] == "public" && l["peer"] == "bastion" && l["cert"] == cert).count()
}

/// TLS 6 (paused; R-2): every worker has the bastion's address, so what one does counts against its certificate. Twenty
/// connections of one within a minute, and its next is refused `rate_limited`, while another certificate's is admitted. Four
/// live ones, and its fifth is refused `too_many_connections`, while nine workers, more than an address had places for once, are
/// all connected. After the stop, on either face, a peer line `shutting_down`.
#[tokio::test(start_paused = true)]
async fn public_admission_limits_by_certificate() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let workers: [Holder; 10] = holders(&b);
    let (busy, workers) = workers.split_first().unwrap();
    for i in 0..20 {
        assert!(admitted(&b.app, Arc::clone(&busy.cfg)).await.is_some(), "connection {i} within the burst");
    }
    let t0 = tokio::time::Instant::now();
    refused_after_tls(&b, &busy.cfg, &busy.word(), "rate_limited").await;
    assert_eq!(t0.elapsed(), Duration::ZERO, "refused at once");
    let live: Vec<Admitted> = {
        let mut live = Vec::new();
        for worker in workers {
            live.push(admitted(&b.app, Arc::clone(&worker.cfg)).await.expect("nine workers behind the one address, each connected"));
        }
        live
    };
    assert_eq!(live.len(), 9);

    let ninth = &workers[8];
    let mut more = Vec::new();
    for _ in 0..3 {
        more.push(admitted(&b.app, Arc::clone(&ninth.cfg)).await.expect("four live ones of one certificate"));
    }
    refused_after_tls(&b, &ninth.cfg, &ninth.word(), "too_many_connections").await;
    drop(more);
    assert!(admitted(&b.app, Arc::clone(&ninth.cfg)).await.is_some(), "its places are free again");
    drop(live);

    // R-2's first check: after the stop, on either face, a peer line `shutting_down` (with no check, `admit` still ends
    // in None, but after the TLS timeout and with another line).
    b.app.shutdown();
    for (face, word, ip, side) in [(Face::Public, "public", BASTION, "bastion"), (Face::Private, "private", "127.0.0.1".parse().unwrap(), "inside")] {
        let (_client, server) = tokio::io::duplex(1 << 16);
        assert!(b.app.admit(face, server, ip).await.is_none(), "{word}: nobody is admitted after the stop");
        let lines = peer_lines(&b, "shutting_down");
        assert!(lines.last().is_some_and(|l| l["face"] == word && l["peer"] == side), "{word}: {lines:?}");
    }
    assert_eq!(peer_lines(&b, "shutting_down").len(), 2);
}

/// One silent caller of the public face: its client's end, and `admit`'s answer to it.
fn silent_caller(app: &RelayApp) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<bool>) {
    let (client, server) = tokio::io::duplex(1 << 16);
    let app = app.clone();
    (client, tokio::spawn(async move { app.admit(Face::Public, server, BASTION).await.is_some() }))
}

/// TLS 28 (paused): twelve callers that say nothing hold every place that the public face has for connections without a
/// finished handshake. A worker is admitted at once all the same: it takes the place of the oldest, which is closed then and
/// not at the TLS timeout, with a peer line `too_many_connections`. A new silent one follows each time, and nothing changes.
/// The status counts those that lost their place, and none whose handshake ran out of time by itself.
#[tokio::test(start_paused = true)]
async fn silent_callers_keep_no_worker_out() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    assert_eq!(Limits::default().public_unproven_max, 12);
    let mut silent = std::collections::VecDeque::new();
    for _ in 0..12 {
        silent.push_back(silent_caller(&b.app));
        // Each is in `admit` before the next one comes, so the first is the oldest.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(silent.iter().all(|(_, answer)| !answer.is_finished()), "all twelve have their place");
    assert_eq!(b.app.snapshot().refused_unproven, 0);
    for round in 1..=10u64 {
        let t0 = tokio::time::Instant::now();
        assert!(admitted(&b.app, Arc::clone(&cfg)).await.is_some(), "the worker gets in");
        let (_client, answer) = silent.pop_front().unwrap();
        assert!(!answer.await.unwrap(), "the oldest silent caller lost its place");
        assert_eq!(t0.elapsed(), Duration::ZERO, "at once, not at a timeout");
        assert_eq!((cert_lines(&b, "too_many_connections", "") as u64, b.app.snapshot().refused_unproven), (round, round));
        assert!(silent.iter().all(|(_, answer)| !answer.is_finished()), "and nobody else");
        silent.push_back(silent_caller(&b.app));
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    for (_client, answer) in silent {
        assert!(!answer.await.unwrap());
    }
    assert_eq!(cert_lines(&b, "tls_timeout", ""), 12);
    assert_eq!(b.app.snapshot().refused_unproven, 10, "a handshake that runs out of time is no matter of the limit");
}

/// TLS 29 (paused): the public face takes 20 new connections a second after a burst of 40, whoever they are, and closes the
/// next one before any TLS byte. What runs does not notice: a tunnel lives on, and a call goes through it.
#[tokio::test(start_paused = true)]
async fn a_flood_ends_at_the_bucket_and_no_tunnel_ends_with_it() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["10.42.1.0/24"], true, Notifier::disabled());
    b.app.poll_files();
    let (face, private) = (public_face(&b.app), private_face(&b.app));
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let flight = client_hello(&cfg);
    let (tunnel, closed) = worker_channel(&b.app, &face, Arc::clone(&cfg)).await;
    let mut w = TestWorker::open_on(tunnel).await.expect("the Challenge");
    w.authenticate("worker-a", 1).await.expect("authenticated");
    w.register(catalog_a()).await;
    let w = w.serve(Script::echo("worker-a"));
    installed(&b.app, 1).await;
    let vm: IpAddr = "10.42.1.10".parse().unwrap();
    let (channel, _closed) = vm_channel(&b.app, &private, Arc::clone(&cfg), vm).await;
    let mut client = RelayClient::new(channel);

    // A caller of the flood: gone as soon as it is in, so what refuses the next one is the bucket and not the places.
    let knock = || async {
        let (client, server) = tokio::io::duplex(1 << 16);
        drop(client);
        assert!(b.app.admit(Face::Public, server, BASTION).await.is_none());
    };
    // A full bucket again, whatever the lines above took of it.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut refused = b.app.snapshot().refused_unproven;
    for (second, taken) in [40, 20, 20, 20].into_iter().enumerate() {
        for i in 0..taken {
            knock().await;
            assert_eq!(b.app.snapshot().refused_unproven, refused, "second {second}, connection {i}: taken");
        }
        refused_before_tls(&b.app, Face::Public, &flight, BASTION).await;
        refused += 1;
        assert_eq!(b.app.snapshot().refused_unproven, refused);
        let answer = common::rig::call(&mut client, &token(), "example.alpha", "get", b"{}").await.expect("the call goes through");
        let (chunks, _) = common::rig::drain(answer).await;
        assert!(chunks.last().is_some_and(|c| c.r#final && c.error.is_none()), "{chunks:?}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(w.closes().is_empty() && closed.lock().unwrap().is_none(), "the tunnel lives on");
    assert_eq!(b.app.snapshot().tunnels, 1);
}

/// TLS 30 (paused): bans, buckets and counts live in the relay's memory alone. A certificate that is banned and has spent its
/// bucket is admitted by the relay's next process, on the same live directory.
#[tokio::test(start_paused = true)]
async fn a_restart_keeps_no_ban_and_no_count() {
    let _serial = SERIAL.lock().await;
    let b = relay(Limits { ban_faults: 1, cert_accepts_burst: 2, ..limits() }, &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let [spent, bad] = holders(&b);
    for _ in 0..2 {
        assert!(admitted(&b.app, Arc::clone(&spent.cfg)).await.is_some());
    }
    refused_after_tls(&b, &spent.cfg, &spent.word(), "rate_limited").await;
    let face = public_face(&b.app);
    assert_eq!(bad.shakes(&b.app, &face, true).await.err(), Some(Code::Unauthenticated));
    refused_after_tls(&b, &bad.cfg, &bad.word(), "banned").await;

    let next = RelayApp::new(b.cfg.clone(), Deps { clock: b.clock.clone(), sink: b.sink.clone(), params_key: key_seed(9), notifier: Notifier::disabled() }).unwrap();
    next.poll_files();
    let face = public_face(&next);
    for holder in [&spent, &bad] {
        holder.shakes(&next, &face, false).await.expect("the new process knows nothing of it");
    }
    assert_eq!(next.snapshot().refused_unproven, 0);
}

/// TLS 7.
#[tokio::test]
async fn each_face_serves_its_one_service() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    let (task, public, private) = running(&b).await;
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let mut wrong = RelayClient::new(channel(public, Arc::clone(&cfg)).await);
    let s = wrong.list_sources(with_token(ListSourcesRequest::default(), &token())).await.expect_err("Relay is not on the public face");
    assert_eq!(s.code(), Code::Unimplemented);
    assert!(!b.sink.lines().iter().any(|l| l.contains("\"ev\":\"list\"") || l.contains("\"ev\":\"call\"")), "no session or call line");

    let (out, rx) = tokio::sync::mpsc::channel::<WorkerFrame>(8);
    let h = common::worker::hello("worker-a", 1);
    out.send(common::worker::wf(worker_frame::Msg::Hello(h))).await.unwrap();
    let mut tunnel = WorkerTunnelClient::new(channel(private, cfg).await);
    let s = tunnel.open(tokio_stream::wrappers::ReceiverStream::new(rx)).await.expect_err("WorkerTunnel is not on the private face");
    assert_eq!(s.code(), Code::Unimplemented);
    assert_eq!(b.app.snapshot().tunnels, 0);
    let _ = (b.clock.unix(), b.dir.path());
    b.app.shutdown();
    task.await.unwrap().unwrap();
}

/// The public face's peer lines so far, as (reason, peer).
fn public_refusals(b: &Box_) -> Vec<(String, String)> {
    b.sink
        .lines()
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|v| v["ev"] == "peer" && v["face"] == "public")
        .map(|v| (v["reason"].as_str().unwrap().to_string(), v["peer"].as_str().unwrap().to_string()))
        .collect()
}

/// A TLS client's first flight for `cfg`: a whole ClientHello, which a relay that began TLS would answer.
fn client_hello(cfg: &Arc<rustls::ClientConfig>) -> Vec<u8> {
    let mut conn = rustls::ClientConnection::new(Arc::clone(cfg), ServerName::try_from("ai-env-relay").unwrap()).unwrap();
    let mut flight = Vec::new();
    conn.write_tls(&mut flight).unwrap();
    assert_eq!(flight.first(), Some(&0x16), "a handshake record");
    flight
}

/// One connection from `ip` through `admit`, on the paused clock, that must be refused before any TLS byte: a whole
/// ClientHello (`flight`) already waits in the pipe, `admit` gives nothing and takes no time (TLS would have waited up to
/// `tls_handshake_timeout_ms`), and the client reads the end with no byte (a relay that began TLS answers it).
async fn refused_before_tls(app: &RelayApp, face: Face, flight: &[u8], ip: IpAddr) {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    client.write_all(flight).await.unwrap();
    let t0 = tokio::time::Instant::now();
    assert!(app.admit(face, server, ip).await.is_none(), "{ip} refused");
    assert_eq!(t0.elapsed(), Duration::ZERO, "{ip}: refused at once, not after a handshake");
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.ok();
    assert!(got.is_empty(), "{ip}: closed before any TLS byte");
}

/// TLS 12 (paused): each face admits its own side alone, before its limits and before any TLS byte. The bastion is one
/// address: its neighbour in the same /64 is a stranger. An IPv4 address that a socket for both families gives as an
/// IPv4-mapped one is that IPv4 address. A MicroVM at the public face and the bastion at the private one are named by their
/// side, a stranger by its address. Each face has one accept a minute here, and is asked by the wrong ones first: they take
/// nothing of it. No file of the live directory has a say: with every list stale, both sides are admitted as before.
#[tokio::test(start_paused = true)]
async fn each_face_admits_its_own_side_alone() {
    let _serial = SERIAL.lock().await;
    let one = Limits { public_accepts_burst: 1, public_accepts_per_min: 1, private_accepts_burst: 1, private_accepts_per_min: 1, ..limits() };
    let b = relay(one, &["10.42.1.0/24", "2001:db8:0:1::/64"], true, Notifier::disabled());
    let polled = b.app.poll_files();
    assert_eq!(polled.iter().map(|(file, _)| *file).collect::<Vec<_>>(), ["workers", "token-signers", "grants", "tls", "access", "agent-key", "agent-revoked"]);
    assert_eq!(polled[4].1, ai_env_relay::files::Poll::Missing, "no access list written: {polled:?}");
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let flight = client_hello(&cfg);
    let strangers = [("::2", "::2"), ("2001:db8:0:9::17", "2001:db8:0:9::17"), ("198.51.100.8", "198.51.100.8"), ("::ffff:198.51.100.8", "198.51.100.8"), ("10.42.2.5", "10.42.2.5")];
    let inside = [("10.42.1.10", "inside"), ("::ffff:10.42.1.10", "inside"), ("2001:db8:0:1::5", "inside")];
    for (face, word, wrong) in [(Face::Public, "public", &inside[..]), (Face::Private, "private", &[("::1", "bastion")][..])] {
        for (ip, said) in strangers.iter().chain(wrong) {
            refused_before_tls(&b.app, face, &flight, ip.parse().unwrap()).await;
            let line = peer_lines(&b, "not_in_peers").pop().expect("a peer line");
            assert_eq!((line["face"].as_str(), line["peer"].as_str(), line["cert"].as_str()), (Some(word), Some(*said), Some("")), "{ip}");
        }
    }
    assert!(peer_lines(&b, "rate_limited").is_empty(), "none of them took a token");
    b.clock.set(T0 + 901);
    assert_eq!(b.app.poll_files()[0].1, ai_env_relay::files::Poll::Stale);
    assert!(admitted(&b.app, Arc::clone(&cfg)).await.is_some(), "the bastion, which is asked nothing else");
    assert!(admitted_private(&b.app, Arc::clone(&cfg), "::ffff:10.42.1.10".parse().unwrap()).await.is_some(), "a MicroVM");
    refused_before_tls(&b.app, Face::Public, &flight, BASTION).await;
    refused_before_tls(&b.app, Face::Private, &flight, "2001:db8:0:1::5".parse().unwrap()).await;
    let lines = peer_lines(&b, "rate_limited");
    let said: Vec<_> = lines.iter().map(|l| (l["face"].as_str().unwrap(), l["peer"].as_str().unwrap())).collect();
    assert_eq!(said, [("public", "bastion"), ("private", "inside")], "each face's one accept is its own side's");
}

/// TLS 13 (R-91, R-144): `ai-env-relay check`, the built binary, on a temporary env file and live directory: seven lines in
/// poll order and one for the messenger, the fifth `access.json: loaded version=<16 hex> entries=1 age_s=<n>`, exit 0 with every file loaded and every list fresh. access.json, agent-key.json
/// or agent-revoked.json refused: its line says so, the other six stand, and the exit is 1; removed: `FILE: missing` and
/// the exit is 0, the state of each until its first write. Every list stale, those among them: the exit is 1. token-signers.json
/// refused, then removed: its line says so, the others stand, and the exit is 1. No line holds a value of a list.
#[tokio::test]
async fn check_prints_one_line_per_live_file() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let live = dir.path().join("live");
    std::fs::create_dir(&live).unwrap();
    let ca = Ca::new("test relay CA", key_seed(11));
    write(&live, WORKERS_FILE, policy::render_workers(&default_workers()).unwrap().as_bytes());
    write(&live, SIGNERS_FILE, policy::render_signers(&[mac_signer(NOT_AFTER)]).unwrap().as_bytes());
    write(&live, GRANTS_FILE, policy::render_grants(&default_grants()).unwrap().as_bytes());
    write(&live, TLS_FILE, certs::tls_pem(&leaf(&ca, 1, 12), &ca).as_bytes());
    let access = policy::render_access(&[common::rig::access_entry(common::rig::CHAT, &["g-all"])]).unwrap();
    write(&live, ai_env_relay::lists::ACCESS_FILE, access.as_bytes());
    write_agent_lists(&live);
    // `check` reads the real clock: the reload's stamp is now.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    write(&live, "fetched", format!("{now}\n").as_bytes());
    let env = dir.path().join("relay.env");
    let vars = format!(
        "AI_ENV_RELAY_PUBLIC_ADDR=127.0.0.1:0\nAI_ENV_RELAY_PRIVATE_ADDR=127.0.0.1:0\nAI_ENV_RELAY_PRIVATE_PEERS=127.0.0.0/8\nAI_ENV_RELAY_BASTION=::1\nAI_ENV_RELAY_LIVE_DIR={}\nAI_ENV_RELAY_REQUEST_LOG={}\n",
        live.display(),
        dir.path().join("requests.log").display()
    );
    std::fs::write(&env, &vars).unwrap();
    let check = || {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_ai-env-relay")).arg("check").arg("--env-file").arg(&env).output().expect("the built binary runs");
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    };
    let access_file = ai_env_relay::lists::ACCESS_FILE;
    let agent_files = [ai_env_relay::lists::AGENT_KEY_FILE, ai_env_relay::lists::AGENT_REVOKED_FILE];
    let files = [WORKERS_FILE, SIGNERS_FILE, GRANTS_FILE, TLS_FILE, access_file, agent_files[0], agent_files[1]];
    // Every file loaded but the one at `but`.
    let others_stand = |lines: &[&str], but: usize| lines.iter().zip(files).enumerate().all(|(i, (line, file))| i == but || line.starts_with(&format!("{file}: loaded ")));

    let (code, stdout) = check();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 8, "{stdout}");
    assert!(others_stand(&lines, 7), "poll order: {stdout}");
    let version = ai_env_relay::files::content_version(access.as_bytes());
    let fifth = lines[4].strip_prefix(&format!("access.json: loaded version={version:016x} entries=1 age_s=")).unwrap_or_else(|| panic!("{stdout}"));
    assert!(fifth.parse::<u64>().is_ok_and(|age| age < 600), "a fresh list's age: {stdout}");
    for (line, entries) in lines[5..].iter().zip([1, 0]) {
        assert!(line.contains(&format!(" entries={entries} age_s=")), "{stdout}");
    }
    let agent_key = common::rig::agent_entry(&[], &[]);
    let values = [common::rig::CHAT, "g-all", "*", &agent_key.kid, &agent_key.public_key[..40]];
    assert!(values.iter().all(|v| !stdout.contains(v)), "no value of a list: {stdout}");
    assert_eq!(code, Some(0), "{stdout}");

    // The messenger's line is the last one, and no fault of its settings changes the exit.
    assert_eq!(lines[7], "messenger: none");
    std::fs::write(&env, format!("{vars}AI_ENV_RELAY_MESSENGER_ADDR=[::]:8443\nAI_ENV_RELAY_MESSENGER_REGION=xx\n")).unwrap();
    let (code, stdout) = check();
    let line = stdout.lines().last().unwrap();
    assert!(line.starts_with("messenger: off (not set: AI_ENV_RELAY_MESSENGER_TABLE, ") && code == Some(0), "{code:?}: {stdout}");
    std::fs::write(&env, &vars).unwrap();

    // An agent list: refused, exit 1; missing, exit 0.
    for (at, file) in [(5, agent_files[0]), (6, agent_files[1])] {
        let good = std::fs::read(live.join(file)).unwrap();
        write(&live, file, b"[");
        let (code, stdout) = check();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines[at], format!("{file}: refused ({}: not a JSON array (line 1, column 1))", file.trim_end_matches(".json")));
        assert!(lines.len() == 8 && others_stand(&lines, at) && code == Some(1), "{code:?}: {stdout}");
        std::fs::remove_file(live.join(file)).unwrap();
        let (code, stdout) = check();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines[at], format!("{file}: missing"));
        assert!(lines.len() == 8 && others_stand(&lines, at) && code == Some(0), "{code:?}: {stdout}");
        write(&live, file, &good);
    }

    // Refused: exit 1.
    write(&live, access_file, b"[");
    let (code, stdout) = check();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 8, "{stdout}");
    assert_eq!(lines[4], "access.json: refused (access: not a JSON array (line 1, column 1))");
    assert!(others_stand(&lines, 4), "{stdout}");
    assert_eq!(code, Some(1), "{stdout}");

    // Missing: exit 0.
    std::fs::remove_file(live.join(access_file)).unwrap();
    let (code, stdout) = check();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 8, "{stdout}");
    assert_eq!(lines[4], "access.json: missing");
    assert!(others_stand(&lines, 4), "{stdout}");
    assert_eq!(code, Some(0), "{stdout}");

    // Stale: `fetched` is every list's, so the exit is 1 for all of them.
    write(&live, access_file, access.as_bytes());
    write(&live, "fetched", format!("{}\n", now - 901).as_bytes());
    let (code, stdout) = check();
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.lines().nth(4).is_some_and(|l| l.starts_with("access.json: loaded ")), "{stdout}");
    write(&live, "fetched", format!("{now}\n").as_bytes());

    write(&live, SIGNERS_FILE, b"[");
    let (code, stdout) = check();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 8, "{stdout}");
    assert_eq!(lines[1], "token-signers.json: refused (token-signers: not a JSON array (line 1, column 1))");
    assert!(others_stand(&lines, 1), "{stdout}");
    assert_eq!(code, Some(1), "{stdout}");

    std::fs::remove_file(live.join(SIGNERS_FILE)).unwrap();
    let (code, stdout) = check();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 8, "{stdout}");
    assert_eq!(lines[1], "token-signers.json: missing");
    assert!(others_stand(&lines, 1), "{stdout}");
    assert_eq!(code, Some(1), "{stdout}");
}

/// The public face served in-process on the connections a test admits through `admit`.
type PublicFace = tokio::sync::mpsc::UnboundedSender<Result<ai_env_relay::Peered<tokio_rustls::server::TlsStream<tokio::io::DuplexStream>>, io::Error>>;

fn public_face(app: &RelayApp) -> PublicFace {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = app.clone();
    tokio::spawn(async move { app.serve_public(tokio_stream::wrappers::UnboundedReceiverStream::new(rx)).await });
    tx
}

/// When a client saw the relay close its connection, on tokio's clock.
type Closed = Arc<Mutex<Option<tokio::time::Instant>>>;

/// A client's TLS stream that notes when the relay closed it (its read ended).
struct Watched {
    io: tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
    closed: Closed,
}

impl AsyncRead for Watched {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        let ended = match &read {
            Poll::Ready(Ok(())) => buf.filled().len() == before && buf.remaining() > 0,
            Poll::Ready(Err(_)) => true,
            Poll::Pending => false,
        };
        if ended {
            self.closed.lock().unwrap().get_or_insert_with(tokio::time::Instant::now);
        }
        read
    }
}

impl AsyncWrite for Watched {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A worker's HTTP/2 channel over one connection admitted and served on `face`, and its close's instant.
async fn worker_channel(app: &RelayApp, face: &PublicFace, cfg: Arc<rustls::ClientConfig>) -> (Channel, Closed) {
    let (served, client) = admitted(app, cfg).await.expect("admitted");
    served_channel(face, served, client).await
}

/// A worker's HTTP/2 channel over one admitted connection, served on `face`, and its close's instant.
async fn served_channel(face: &PublicFace, served: ai_env_relay::Peered<tokio_rustls::server::TlsStream<tokio::io::DuplexStream>>, client: tokio_rustls::client::TlsStream<tokio::io::DuplexStream>) -> (Channel, Closed) {
    face.send(Ok(served)).unwrap();
    let closed: Closed = Arc::default();
    let mut once = Some(Watched { io: client, closed: Arc::clone(&closed) });
    let channel = Endpoint::from_static("http://ai-env-relay")
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let io = once.take();
            async move { io.map(hyper_util::rt::TokioIo::new).ok_or_else(|| io::Error::other("one connection per channel")) }
        }))
        .await
        .expect("HTTP/2 over the admitted connection");
    (channel, closed)
}

/// Waits (on tokio's clock, at most a second) until the relay watches `n` public connections (R-2a); when it did.
async fn watching(app: &RelayApp, n: usize) -> tokio::time::Instant {
    for _ in 0..1000 {
        if app.public_conns() == n {
            return tokio::time::Instant::now();
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("{} public connections watched, not {n}", app.public_conns());
}

/// The peer lines with reason `open_timeout` so far.
fn open_timeouts(b: &Box_) -> Vec<String> {
    b.sink.lines().into_iter().filter(|l| l.contains("\"reason\":\"open_timeout\"")).collect()
}

/// Waits (on tokio's clock) for the relay's close of a connection; when the client saw it.
async fn closed_at(closed: &Closed) -> tokio::time::Instant {
    for _ in 0..120_000 {
        let seen = *closed.lock().unwrap();
        if let Some(at) = seen {
            return at;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("the relay never closed the connection");
}

/// TLS 8 (paused): a public connection with no `Open` within `handshake_timeout_ms` (5 s) of its TLS accept is closed
/// then, not before, with a peer line `open_timeout`, and its slot is free again (R-2, R-2a): four idle connections
/// of one certificate are served and watched, and a fifth is refused; at 5 s the four are closed and no longer watched,
/// and a fifth is admitted.
#[tokio::test(start_paused = true)]
async fn an_idle_public_connection_is_closed_and_frees_its_slot() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let t0 = tokio::time::Instant::now();
    let mut idle = Vec::new();
    for _ in 0..4 {
        let (served, client) = admitted(&b.app, Arc::clone(&cfg)).await.expect("four of one certificate");
        face.send(Ok(served)).unwrap();
        idle.push(client);
    }
    assert!(admitted(&b.app, Arc::clone(&cfg)).await.is_none(), "a fifth while the four are up");
    watching(&b.app, 4).await;
    for mut client in idle {
        // The relay's SETTINGS, then the connection's end (with no close_notify: an error, or none).
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(60), client.read_to_end(&mut rest)).await.expect("closed by the relay");
        assert_eq!(t0.elapsed(), Duration::from_secs(5), "closed at handshake_timeout_ms, not before");
    }
    assert_eq!(b.app.public_conns(), 0, "each watch ended with its cut");
    let lines = open_timeouts(&b);
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(cert_lines(&b, "open_timeout", &cert_word(&client_leaf(&b.ca, 1))), 4, "each names the certificate: {lines:?}");
    assert!(admitted(&b.app, cfg).await.is_some(), "the slots are free again: a fifth is admitted");
}

/// TLS 9 (paused): a public connection closes 1 s after its tunnel ends, and never while the tunnel lives (R-2a). A
/// handshake that fails: the worker reads its 16, and the connection's close 1 s later. An `Open` at 4.9 s with its
/// `Hello` and `AuthProof` at once, inside the same 5 s from the accept (F24): the tunnel outlives the deadline
/// (still registered 30 s on, its connection up); revoked, the worker reads its `Close{1, "revoked"}` and the
/// stream's end, and the connection's close 1 s after the revocation.
#[tokio::test(start_paused = true)]
async fn a_public_connection_closes_after_its_tunnel_and_never_before() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);

    let (channel, closed) = worker_channel(&b.app, &face, Arc::clone(&cfg)).await;
    let mut w = TestWorker::open_on(channel).await.expect("the Challenge");
    let h = hello("worker-a", 1);
    let mut p = proof(&w.challenge, &h, 1);
    p.signature[0] ^= 1;
    w.send(worker_frame::Msg::Hello(h)).await;
    w.send(worker_frame::Msg::AuthProof(p)).await;
    assert_eq!(w.end().await.expect_err("a failed handshake").code(), Code::Unauthenticated);
    let ended = tokio::time::Instant::now();
    assert_eq!(closed_at(&closed).await - ended, Duration::from_secs(1), "closed 1 s after the tunnel's end");
    assert_eq!(b.app.public_conns(), 0, "the watch ended with its cut");

    let (channel, closed) = worker_channel(&b.app, &face, cfg).await;
    let accepted = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(4900)).await;
    let mut a = TestWorker::open_on(channel).await.expect("an Open before the deadline");
    a.authenticate("worker-a", 1).await.expect("authenticated");
    assert!(accepted.elapsed() < Duration::from_secs(5), "authenticated within the accept's 5 s: {:?}", accepted.elapsed());
    a.register(catalog_a()).await;
    let a = a.serve(Script::silent());
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(b.app.snapshot().tunnels, 1, "the tunnel outlives the deadline");
    assert!(closed.lock().unwrap().is_none(), "its connection is up");
    assert!(a.closes().is_empty());

    let others: Vec<_> = default_workers().into_iter().filter(|e| e.worker_id != "worker-a").collect();
    write(b.dir.path(), WORKERS_FILE, policy::render_workers(&others).unwrap().as_bytes());
    b.app.poll_files();
    let revoked = tokio::time::Instant::now();
    let close = a.closed().await;
    assert_eq!((close.code, close.reason.as_str()), (1, "revoked"));
    a.until("the stream's end", |r| r.ended.is_some()).await;
    assert_eq!(a.log.lock().unwrap().ended, Some(Ok(())), "status 0 after the Close: the cut came after both");
    assert_eq!(closed_at(&closed).await - revoked, Duration::from_secs(1), "closed 1 s after the tunnel's end");
    assert_eq!(b.app.public_conns(), 0, "the watch ended with its cut");
}

/// TLS 10 (paused): a public connection is watched from its TLS accept to its end, and no longer (R-2a). (i) A client
/// that leaves at 1 s with no `Open`: the relay forgets the connection then, and by 6 s has written no `open_timeout`
/// line. (ii) A connection the face takes 3 s after its TLS accept (`run` queues admitted connections for the
/// server): closed 5 s after the accept, 2 s after the face took it, with one `open_timeout` line.
#[tokio::test(start_paused = true)]
async fn a_public_connection_is_watched_from_its_accept_to_its_end() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);

    let t0 = tokio::time::Instant::now();
    let (served, client) = admitted(&b.app, Arc::clone(&cfg)).await.expect("admitted");
    face.send(Ok(served)).unwrap();
    watching(&b.app, 1).await;
    tokio::time::sleep_until(t0 + Duration::from_secs(1)).await;
    drop(client);
    let left = tokio::time::Instant::now();
    let forgotten = watching(&b.app, 0).await;
    assert!(forgotten - left < Duration::from_millis(10), "forgotten as the client left, not at the deadline: {:?}", forgotten - left);
    tokio::time::sleep_until(t0 + Duration::from_secs(6)).await;
    assert!(open_timeouts(&b).is_empty(), "a connection that ended before its deadline has no open_timeout line");

    let (served, mut client) = admitted(&b.app, cfg).await.expect("admitted");
    let accepted = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(3)).await;
    face.send(Ok(served)).unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(60), client.read_to_end(&mut rest)).await.expect("closed by the relay");
    assert_eq!(accepted.elapsed(), Duration::from_secs(5), "the deadline counts from the TLS accept, not from the face's take");
    assert_eq!(b.app.public_conns(), 0);
    let lines = open_timeouts(&b);
    assert_eq!((lines.len(), cert_lines(&b, "open_timeout", &cert_word(&client_leaf(&b.ca, 1)))), (1, 1), "{lines:?}");
}

/// TLS 11 (paused): an `Open` at 4.9 s after the TLS accept gets no fresh 5 s (F24): its `Hello` and `AuthProof` share
/// the accept's budget, so a `Hello` at 5.5 s finds the handshake refused at 5 s exactly (a tunnel line
/// `refused/timeout`, the worker's 16 `authentication failed`), and the connection closed 1 s later, at 6 s: an
/// unauthenticated connection lives at most 3 + 5 + 1 s, not 21.
#[tokio::test(start_paused = true)]
async fn an_open_late_in_its_window_gets_no_fresh_budget() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let (channel, closed) = worker_channel(&b.app, &face, cfg).await;
    let accepted = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(4900)).await;
    let mut w = TestWorker::open_on(channel).await.expect("an Open before the deadline gets its Challenge");
    let h = hello("worker-a", 1);
    let p = proof(&w.challenge, &h, 1);
    let out = w.out.clone();
    tokio::spawn(async move {
        tokio::time::sleep_until(accepted + Duration::from_millis(5500)).await;
        let _ = out.send(common::worker::wf(worker_frame::Msg::Hello(h))).await;
        let _ = out.send(common::worker::wf(worker_frame::Msg::AuthProof(p))).await;
    });
    let status = w.end().await.expect_err("the budget ran out at the accept's 5 s");
    assert_eq!((status.code(), status.message()), (Code::Unauthenticated, "authentication failed"));
    assert_eq!(accepted.elapsed(), Duration::from_secs(5), "refused 5 s from the accept, not from the Open (9.9 s)");
    let refused: Vec<String> = b.sink.lines().into_iter().filter(|l| l.contains("\"ev\":\"tunnel\"") && l.contains("\"outcome\":\"refused\"")).collect();
    assert!(refused.len() == 1 && refused[0].contains("\"reason\":\"timeout\""), "{refused:?}");
    assert_eq!(closed_at(&closed).await - accepted, Duration::from_secs(6), "closed 1 s after the refusal");
    assert_eq!(b.app.public_conns(), 0, "the watch ended with its cut");
    assert_eq!(b.app.snapshot().tunnels, 0);
}

/// The private face served in-process on the connections a test admits through `admit` (TLS 15, 16).
fn private_face(app: &RelayApp) -> PublicFace {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = app.clone();
    tokio::spawn(async move { app.serve_private(tokio_stream::wrappers::UnboundedReceiverStream::new(rx)).await });
    tx
}

/// One connection through `admit` on the private face over duplex from `ip`, its TLS client run beside it; Some when
/// admitted.
async fn admitted_private(app: &RelayApp, cfg: Arc<rustls::ClientConfig>, ip: IpAddr) -> Option<Admitted> {
    let (client, server) = tokio::io::duplex(1 << 16);
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let (served, client) = tokio::join!(app.admit(Face::Private, server, ip), connector.connect(ServerName::try_from("ai-env-relay").unwrap(), client));
    match (served, client) {
        (Some(s), Ok(c)) => Some((s, c)),
        _ => None,
    }
}

/// A VM's HTTP/2 channel over one connection admitted from `ip` and served on the private face, and its close's
/// instant.
async fn vm_channel(app: &RelayApp, face: &PublicFace, cfg: Arc<rustls::ClientConfig>, ip: IpAddr) -> (Channel, Closed) {
    let (served, client) = admitted_private(app, cfg, ip).await.expect("admitted on the private face");
    face.send(Ok(served)).unwrap();
    let closed: Closed = Arc::default();
    let mut once = Some(Watched { io: client, closed: Arc::clone(&closed) });
    let channel = Endpoint::from_static("http://10.42.0.20")
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let io = once.take();
            async move { io.map(hyper_util::rt::TokioIo::new).ok_or_else(|| io::Error::other("one connection per channel")) }
        }))
        .await
        .expect("HTTP/2 over the admitted connection");
    (channel, closed)
}

/// The peer lines with this reason so far.
fn peer_lines(b: &Box_, reason: &str) -> Vec<serde_json::Value> {
    b.sink.lines().iter().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["ev"] == "peer" && v["reason"] == reason).collect()
}

/// The tunnel lines of this certificate so far, all of them the bastion's.
fn tunnel_lines(b: &Box_, cert: &str) -> Vec<serde_json::Value> {
    b.sink.lines().iter().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["ev"] == "tunnel" && v["peer"] == "bastion" && v["cert"] == cert).collect()
}

/// `worker-a`'s handshake on a new connection (`handshake_of`).
async fn handshake(app: &RelayApp, face: &PublicFace, cfg: Arc<rustls::ClientConfig>, breaks: bool) -> Result<TestWorker, Code> {
    handshake_of(app, face, cfg, "worker-a", 1, breaks).await
}

/// This worker's handshake on a new connection, whose proof `breaks` or not; its end, 16 (the AuthOk when it authenticates).
async fn handshake_of(app: &RelayApp, face: &PublicFace, cfg: Arc<rustls::ClientConfig>, id: &str, seed: u8, breaks: bool) -> Result<TestWorker, Code> {
    let (channel, _closed) = worker_channel(app, face, cfg).await;
    let mut w = TestWorker::open_on(channel).await.expect("the Challenge");
    let h = hello(id, seed);
    let mut p = proof(&w.challenge, &h, seed);
    if breaks {
        p.signature[0] ^= 1;
    }
    w.send(worker_frame::Msg::Hello(h)).await;
    w.send(worker_frame::Msg::AuthProof(p)).await;
    match w.next().await {
        Ok(Some(ai_env_relay_proto::v1::RelayFrame { msg: Some(ai_env_relay_proto::v1::relay_frame::Msg::AuthOk(_)) })) => Ok(w),
        Ok(other) => panic!("an AuthOk or a status, not {other:?}"),
        Err(s) => Err(s.code()),
    }
}

/// TLS 14 (paused, through `admit`): twenty faults ban a certificate for `ban_s` (R-98 to R-102), and nobody else, though
/// everybody comes from one address. Twenty bad handshakes (`bad_signature`) of one certificate, and its next connection is
/// refused `banned` once its handshake has said whose it is; another certificate authenticates beside it, and `ban_s` later the
/// first one does. An `open_timeout` counts, and an undecodable frame before `AuthOk` (`malformed`). Never a fault, 25 times
/// each of a certificate of its own: a refusal while the workers file is not loaded (`not_loaded`, at `open()`, R-126) or
/// stale (at `open()`, and at the Hello of a connection opened before), and a client's end of stream after its `Hello`
/// (`eof`). Nobody's fault, 25 times each: a connection closed before any byte, one with a byte that is no TLS, one that is
/// silent until the TLS timeout. They have no certificate, so every worker is admitted after them. R-98's exemption, through
/// `Tunnel::run`: a certificate with a live tunnel takes 25 bad handshakes and is still admitted, with no `banned` line;
/// `ban_window_s` and a second after its tunnel's end, twenty bad handshakes ban it.
#[tokio::test(start_paused = true)]
async fn twenty_faults_ban_a_certificate_for_ban_s() {
    let _serial = SERIAL.lock().await;
    // R-2's buckets and live counts out of the way: the ban is the subject.
    let l = Limits { public_accepts_burst: 1000, public_accepts_per_min: 6000, cert_accepts_burst: 1000, cert_accepts_per_min: 6000, cert_conns_max: 1024, public_conns_max: 4096, ..limits() };
    let b = relay(l, &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let [a, other, c, d, e, f, j, k]: [Holder; 8] = holders(&b);
    let face = public_face(&b.app);

    for i in 0..20 {
        assert_eq!(a.shakes(&b.app, &face, true).await.err(), Some(Code::Unauthenticated), "bad handshake {i}");
    }
    refused_after_tls(&b, &a.cfg, &a.word(), "banned").await;
    other.shakes(&b.app, &face, false).await.expect("another certificate authenticates from the same address");
    tokio::time::sleep(Duration::from_secs(u64::from(Limits::default().ban_s))).await;
    a.shakes(&b.app, &face, false).await.expect("ban_s later the first authenticates");

    // Nineteen bad handshakes and one connection with no `Open`: the `open_timeout` is the twentieth fault.
    for _ in 0..19 {
        assert!(c.shakes(&b.app, &face, true).await.is_err());
    }
    let (served, mut idle) = admitted(&b.app, Arc::clone(&c.cfg)).await.expect("admitted after 19 faults");
    face.send(Ok(served)).unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(60), idle.read_to_end(&mut rest)).await.expect("cut at open_timeout");
    refused_after_tls(&b, &c.cfg, &c.word(), "banned").await;

    // The relay's own refusals: the workers file missing, then stale.
    let workers = std::fs::read(b.dir.path().join(WORKERS_FILE)).unwrap();
    std::fs::remove_file(b.dir.path().join(WORKERS_FILE)).unwrap();
    b.app.poll_files();
    for _ in 0..25 {
        let (channel, _closed) = worker_channel(&b.app, &face, Arc::clone(&d.cfg)).await;
        assert_eq!(TestWorker::open_on(channel).await.err().map(|s| s.code()), Some(Code::Unauthenticated), "not_loaded");
    }
    let lines = tunnel_lines(&b, &d.word());
    assert!(!lines.is_empty() && lines.iter().all(|l| l["reason"] == "not_loaded" && l["worker"] == ""), "refused at `open()`: {lines:?}");
    write(b.dir.path(), WORKERS_FILE, &workers);
    for _ in 0..25 {
        b.clock.set(T0);
        b.app.poll_files();
        let (channel, _closed) = worker_channel(&b.app, &face, Arc::clone(&e.cfg)).await;
        let mut w = TestWorker::open_on(channel).await.expect("the Challenge");
        b.clock.set(T0 + 901);
        b.app.poll_files();
        let h = hello(&e.id, e.seed);
        let p = proof(&w.challenge, &h, e.seed);
        w.send(worker_frame::Msg::Hello(h)).await;
        w.send(worker_frame::Msg::AuthProof(p)).await;
        assert_eq!(w.next().await.expect_err("stale").code(), Code::Unauthenticated);
        let (channel, _closed) = worker_channel(&b.app, &face, Arc::clone(&e.cfg)).await;
        assert_eq!(TestWorker::open_on(channel).await.err().map(|s| s.code()), Some(Code::Unauthenticated), "stale at `open()`");
    }
    let lines = tunnel_lines(&b, &e.word());
    assert!(!lines.is_empty() && lines.iter().all(|l| l["reason"] == "stale"), "{lines:?}");
    write(b.dir.path(), "fetched", format!("{}\n", T0 + 901).as_bytes());
    b.app.poll_files();
    // A client's end of stream after its Hello.
    for _ in 0..25 {
        let (channel, _closed) = worker_channel(&b.app, &face, Arc::clone(&f.cfg)).await;
        let w = TestWorker::open_on(channel).await.expect("the Challenge");
        w.send(worker_frame::Msg::Hello(hello(&f.id, f.seed))).await;
        let TestWorker { out, mut inbound, .. } = w;
        drop(out);
        assert_eq!(inbound.message().await.expect_err("eof: 16").code(), Code::Unauthenticated);
    }
    // Callers that prove no certificate: closed before any byte (a bare probe, `relay status`'s among them), one byte that is
    // no TLS, and silence until the TLS timeout.
    for sent in [&b""[..], &b"x"[..]] {
        for _ in 0..25 {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            client.write_all(sent).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(b.app.admit(Face::Public, server, BASTION).await.is_none(), "no TLS");
        }
    }
    assert_eq!(cert_lines(&b, "tls_failed", ""), 50);
    for _ in 0..25 {
        let (_client, server) = tokio::io::duplex(1 << 16);
        let start = tokio::time::Instant::now();
        assert!(b.app.admit(Face::Public, server, BASTION).await.is_none(), "no TLS");
        assert_eq!(start.elapsed(), Duration::from_millis(u64::from(Limits::default().tls_handshake_timeout_ms)), "cut at the TLS timeout");
    }
    assert!(cert_lines(&b, "tls_timeout", "") > 0);
    for holder in [&d, &e, &f] {
        holder.shakes(&b.app, &face, false).await.unwrap_or_else(|code| panic!("{} was banned: {code:?}", holder.id));
    }
    assert_eq!(peer_lines(&b, "banned").len(), 2, "only the first two certificates were ever banned");

    // A frame that does not decode before AuthOk (here a Hello over `catalog_max_bytes`) is `malformed`, a fault: 20
    // of them ban their certificate.
    for _ in 0..20 {
        let (channel, _closed) = worker_channel(&b.app, &face, Arc::clone(&j.cfg)).await;
        let w = TestWorker::open_on(channel).await.expect("the Challenge");
        let mut h = hello(&j.id, j.seed);
        h.public_key = vec![0; 300_000];
        w.send(worker_frame::Msg::Hello(h)).await;
        let TestWorker { out, mut inbound, .. } = w;
        assert_eq!(inbound.message().await.expect_err("refused").code(), Code::Unauthenticated);
        drop(out);
    }
    let lines = tunnel_lines(&b, &j.word());
    assert!(lines.len() == 20 && lines.iter().all(|l| l["reason"] == "malformed"), "{lines:?}");
    refused_after_tls(&b, &j.cfg, &j.word(), "banned").await;

    // R-98's exemption, wired: `Tunnel::run`'s `Exempt`, at the tunnel's AuthOk and at its end.
    let w = k.shakes(&b.app, &face, false).await.expect("authenticated");
    w.register(catalog_a()).await;
    installed(&b.app, 1).await;
    for i in 0..25 {
        assert_eq!(k.shakes(&b.app, &face, true).await.err(), Some(Code::Unauthenticated), "bad handshake {i} beside a live tunnel");
    }
    assert!(admitted(&b.app, Arc::clone(&k.cfg)).await.is_some(), "a live tunnel's certificate is never banned");
    assert_eq!(cert_lines(&b, "banned", &k.word()), 0);
    drop(w);
    tokio::time::sleep(Duration::from_secs(u64::from(Limits::default().ban_window_s) + 1)).await;
    for i in 0..20 {
        assert_eq!(k.shakes(&b.app, &face, true).await.err(), Some(Code::Unauthenticated), "bad handshake {i} after its tunnel's window");
    }
    refused_after_tls(&b, &k.cfg, &k.word(), "banned").await;
}

/// Waits (on tokio's clock, at most a second) until `n` tunnels are installed (R-12's count).
async fn installed(app: &RelayApp, n: u64) {
    for _ in 0..1000 {
        if app.snapshot().tunnels == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("{} tunnels installed, not {n}", app.snapshot().tunnels);
}

/// TLS 15 (paused): a private connection is watched from its TLS accept (R-103). With no request it is cut 5 s after
/// its accept (`handshake_timeout_ms`), with a peer line `auth_timeout`, and its slot is free again (the face's one
/// here); one that sent refused tokens at 2 s and 4 s is cut at 5 s the same way (a refused request restarts
/// nothing); one whose token verified is cut `private_idle_s` (600 s) after its last request with a peer line `idle`,
/// and never while a call is pending. One whose client closes at 1 s leaves no `auth_timeout` at 5 s. After a verified
/// token, a refused request at 300 s moves the idle cut to 900 s: every request counts, refused or not.
#[tokio::test(start_paused = true)]
async fn an_idle_private_connection_is_cut_and_frees_its_slot() {
    let _serial = SERIAL.lock().await;
    let b = relay(Limits { private_conns_max: 1, ..limits() }, &["10.42.1.0/24"], true, Notifier::disabled());
    b.app.poll_files();
    let private = private_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let vm: IpAddr = "10.42.1.10".parse().unwrap();

    let (channel, closed) = vm_channel(&b.app, &private, Arc::clone(&cfg), vm).await;
    let accepted = tokio::time::Instant::now();
    assert!(admitted_private(&b.app, Arc::clone(&cfg), vm).await.is_none(), "its one slot is held");
    assert_eq!(closed_at(&closed).await - accepted, Duration::from_secs(5), "cut 5 s after its accept");
    drop(channel);

    let (channel, closed) = vm_channel(&b.app, &private, Arc::clone(&cfg), vm).await;
    let accepted = tokio::time::Instant::now();
    let mut client = RelayClient::new(channel);
    for at in [2, 4] {
        tokio::time::sleep_until(accepted + Duration::from_secs(at)).await;
        let s = client.list_sources(with_token(ListSourcesRequest::default(), "v1.not-a-token.x")).await.expect_err("refused");
        assert_eq!(s.code(), Code::Unauthenticated);
    }
    assert_eq!(closed_at(&closed).await - accepted, Duration::from_secs(5), "a refused request restarts nothing");
    let lines = peer_lines(&b, "auth_timeout");
    assert!(lines.len() == 2 && lines.iter().all(|l| l["face"] == "private" && l["peer"] == "inside"), "{lines:?}");
    drop(client);

    // A verified token, then a call pending its whole 600 s deadline: no cut while it is pending; the idle cut 600 s
    // after it ended.
    let public = public_face(&b.app);
    let (wchannel, _wclosed) = worker_channel(&b.app, &public, Arc::clone(&cfg)).await;
    let mut w = TestWorker::open_on(wchannel).await.expect("the Challenge");
    w.authenticate("worker-a", 1).await.expect("authenticated");
    w.register(catalog_a()).await;
    let _w = w.serve(Script::silent());
    for _ in 0..1000 {
        if b.app.snapshot().sources_live == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let (channel, closed) = vm_channel(&b.app, &private, Arc::clone(&cfg), vm).await;
    let mut client = RelayClient::new(channel);
    client.list_sources(with_token(ListSourcesRequest::default(), &token())).await.expect("a verified token");
    tokio::time::sleep(Duration::from_secs(10)).await;
    let started = tokio::time::Instant::now();
    let call = {
        let mut c = client.clone();
        tokio::spawn(async move {
            let req = ai_env_relay_proto::v1::CallRequest { deadline_ms: 600_000, ..common::rig::request("example.alpha", "get", b"{}") };
            common::rig::drain(common::rig::call_with(&mut c, &token(), req).await.expect("a call")).await
        })
    };
    tokio::time::sleep_until(started + Duration::from_secs(610)).await;
    assert!(closed.lock().unwrap().is_none(), "never cut while its call was pending");
    let (chunks, _) = call.await.unwrap();
    assert_eq!(chunks.last().and_then(|c| c.error.as_ref()).map(|e| e.code), Some(4), "the call's deadline ended it");
    tokio::time::sleep_until(started + Duration::from_secs(1199)).await;
    assert!(closed.lock().unwrap().is_none(), "not before 600 s after its last request");
    assert_eq!(closed_at(&closed).await - started, Duration::from_secs(1200), "cut 600 s after the call ended");
    let lines = peer_lines(&b, "idle");
    assert!(lines.len() == 1 && lines[0]["face"] == "private", "{lines:?}");

    // A client that closes at 1 s: the watch ends with it, with no line then or at its deadline, and the slot is free.
    let (served, client) = admitted_private(&b.app, Arc::clone(&cfg), vm).await.expect("the slot is free");
    private.send(Ok(served)).unwrap();
    let accepted = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(client);
    tokio::time::sleep_until(accepted + Duration::from_secs(6)).await;
    assert_eq!(peer_lines(&b, "auth_timeout").len(), 2, "no line for a connection its client closed");

    // Verified, then a refused request at 300 s: idle 600 s after that request, not after the verified one.
    let (channel, closed) = vm_channel(&b.app, &private, Arc::clone(&cfg), vm).await;
    let verified = tokio::time::Instant::now();
    let mut client = RelayClient::new(channel);
    client.list_sources(with_token(ListSourcesRequest::default(), &token())).await.expect("a verified token");
    tokio::time::sleep_until(verified + Duration::from_secs(300)).await;
    let s = client.list_sources(with_token(ListSourcesRequest::default(), "v1.not-a-token.x")).await.expect_err("refused");
    assert_eq!(s.code(), Code::Unauthenticated);
    tokio::time::sleep_until(verified + Duration::from_secs(899)).await;
    assert!(closed.lock().unwrap().is_none(), "a refused request moved the idle cut");
    assert_eq!(closed_at(&closed).await - verified, Duration::from_secs(900), "cut 600 s after the refused request");
    assert_eq!(peer_lines(&b, "idle").len(), 2);
}

/// TLS 16 (paused): 32 idle private connections hold the face's 32 slots; the 33rd is refused
/// `too_many_connections`, and admitted once the token deadline cuts them, 5 s after their accept (R-103, R-2).
#[tokio::test(start_paused = true)]
async fn the_thirty_third_private_connection_waits_for_a_cut() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["10.42.1.0/24"], true, Notifier::disabled());
    b.app.poll_files();
    let private = private_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let vm: IpAddr = "10.42.1.10".parse().unwrap();
    assert_eq!(Limits::default().private_conns_max, 32);
    let t0 = tokio::time::Instant::now();
    let mut idle = Vec::new();
    for _ in 0..32 {
        idle.push(vm_channel(&b.app, &private, Arc::clone(&cfg), vm).await);
    }
    assert!(admitted_private(&b.app, Arc::clone(&cfg), vm).await.is_none(), "the 33rd");
    let refused = peer_lines(&b, "too_many_connections");
    assert!(refused.len() == 1 && refused[0]["face"] == "private", "{refused:?}");
    for (_, closed) in &idle {
        assert_eq!(closed_at(closed).await - t0, Duration::from_secs(5));
    }
    assert_eq!(peer_lines(&b, "auth_timeout").len(), 32);
    assert!(admitted_private(&b.app, cfg, vm).await.is_some(), "admitted after the cut");

    // R-104's order (LD-R42): a stranger's address is refused before the face's one bucket, so with a
    // burst of 4, five of them take none of its tokens (each `not_in_peers`, none `rate_limited`), and a VM is
    // admitted after them.
    let b = relay(Limits { private_accepts_burst: 4, ..limits() }, &["10.42.1.0/24"], true, Notifier::disabled());
    b.app.poll_files();
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let outside: IpAddr = "198.51.100.7".parse().unwrap();
    for _ in 0..5 {
        assert!(admitted_private(&b.app, Arc::clone(&cfg), outside).await.is_none());
    }
    assert_eq!(peer_lines(&b, "not_in_peers").len(), 5);
    assert!(peer_lines(&b, "rate_limited").is_empty(), "none took a token of the face's bucket");
    assert!(admitted_private(&b.app, cfg, vm).await.is_some(), "a VM is admitted after them");
}

/// One public connection through `admit` whose certificate the relay must refuse: `admit` gives nothing, and
/// the client reads no byte, only the alert. TLS 1.3 ends the client's handshake with its Finished, before the relay's
/// verdict on its certificate, so the verdict is the first thing it reads; no byte before it, so no HTTP/2 and no
/// `Challenge`.
async fn refused_by_tls(app: &RelayApp, cfg: Arc<rustls::ClientConfig>) -> rustls::AlertDescription {
    let (client, server) = tokio::io::duplex(1 << 16);
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let (served, client) = tokio::join!(app.admit(Face::Public, server, BASTION), connector.connect(ServerName::try_from("ai-env-relay").unwrap(), client));
    assert!(served.is_none(), "refused");
    let mut client = client.expect("the client's own handshake ends first");
    let mut first = [0u8; 1];
    let refused = client.read(&mut first).await.expect_err("an alert, and no byte");
    match rustls_error(&refused) {
        Some(rustls::Error::AlertReceived(alert)) => *alert,
        other => panic!("{other:?}"),
    }
}

/// TLS 17 (R-124, R-125, R-132, LD-R61; `run`'s faces and `admit`): the public face requires a client certificate under the CA.
/// A client with none, one under another CA, one with EKU serverAuth only (the relay's own leaf), a leaf under a sub-CA
/// of the CA sent with that sub-CA (the leaf alone is read, `LeafOnly`), and a worker's certificate without its key each
/// fail the handshake and get no `Challenge`: one peer line `tls_failed` that names no certificate, no tunnel
/// line, and nobody's fault (with `ban_faults` 1, `worker-a`'s own certificate is admitted after all five). A certificate under the CA is admitted with its
/// leaf's SHA-256 in `PeerInfo` and is served on `run`'s public face (TLS 1's other cases hold with identities). The
/// private face serves a client without a certificate, and asks for none from one that has it (`cert_fp` none).
/// `client_certs` follows the loaded config, and a first `tls.pem` that is refused loads none: both faces refuse `no_tls`
/// (R-124). The public face's reload: a `tls.pem` under a new CA refuses the old CA's client and admits the new one's; a
/// refused `tls.pem` leaves the loaded config, still requiring a certificate; a missing one closes the connection (`no_tls`).
#[tokio::test]
async fn the_public_face_requires_a_client_certificate_under_the_ca() {
    let _serial = SERIAL.lock().await;
    let b = relay(Limits { ban_faults: 1, ..limits() }, &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let tls13: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let other = Ca::new("another CA", key_seed(21));
    let foreign = client_leaf(&other, 1);
    let own = leaf(&b.ca, 1, 12);
    let sub = b.ca.sub_ca(50, "a sub-CA", key_seed(22));
    let under_sub = sub.client_leaf(51, "worker-a", key_seed(31));
    let cases = [
        ("none", client_bare(&[&b.ca], tls13), rustls::AlertDescription::CertificateRequired),
        ("another CA's", client_presenting(&[&b.ca], tls13, &[&foreign.cert_der], &foreign), rustls::AlertDescription::UnknownCA),
        ("the relay's own", client_presenting(&[&b.ca], tls13, &[&own.cert_der], &own), rustls::AlertDescription::UnsupportedCertificate),
        ("a sub-CA's", client_presenting(&[&b.ca], tls13, &[&under_sub.cert_der, &sub.cert_der], &under_sub), rustls::AlertDescription::UnknownCA),
        ("worker-a's without its key", client_without_its_key(&[&b.ca], tls13, &client_leaf(&b.ca, 1), &own), rustls::AlertDescription::DecryptError),
    ];
    for (n, (what, cfg, alert)) in cases.into_iter().enumerate() {
        assert_eq!(refused_by_tls(&b.app, cfg).await, alert, "{what}");
        assert_eq!((cert_lines(&b, "tls_failed", ""), peer_lines(&b, "tls_failed").len()), (n + 1, n + 1), "{what}: {:?}", peer_lines(&b, "tls_failed"));
    }
    assert!(!b.sink.lines().iter().any(|l| l.contains("\"ev\":\"tunnel\"")), "nothing reached `open()`");

    let identity = client_leaf(&b.ca, 1);
    let (served, _client) = admitted(&b.app, client_config(&[&b.ca], tls13)).await.expect("a certificate under the CA");
    assert_eq!(served.info().cert_fp, Some(identity.sha256()), "the SHA-256 of its leaf");
    let local: IpAddr = "127.0.0.1".parse().unwrap();
    let (served, _client) = admitted_private(&b.app, client_bare(&[&b.ca], tls13), local).await.expect("the private face asks for no certificate");
    assert_eq!(served.info().cert_fp, None);
    let (served, _client) = admitted_private(&b.app, client_config(&[&b.ca], tls13), local).await.expect("nor minds one the client holds");
    assert_eq!(served.info().cert_fp, None, "never asked, never presented");

    let (task, public, private) = running(&b).await;
    let mut w = TestWorker::open_on(channel(public, client_config(&[&b.ca], tls13)).await).await.expect("the Challenge");
    w.authenticate("worker-a", 1).await.expect("its own certificate, its own key");
    let mut vm = RelayClient::new(channel(private, client_bare(&[&b.ca], tls13)).await);
    vm.list_sources(with_token(ListSourcesRequest::default(), &token())).await.expect("a VM's client has no certificate");
    let status = b.app.snapshot();
    assert_eq!((status.tls_loaded, status.client_certs), (true, true));
    drop((w, vm));
    b.app.shutdown();
    task.await.unwrap().unwrap();

    let none = relay(limits(), &["127.0.0.0/8"], false, Notifier::disabled());
    none.app.poll_files();
    let status = none.app.snapshot();
    assert_eq!((status.tls_loaded, status.client_certs), (false, false), "no TLS config, no client certificates");

    // A first `tls.pem` that is refused: nothing to keep, so no TLS config, and each face closes its connection with no byte.
    let first = relay(limits(), &["127.0.0.0/8"], false, Notifier::disabled());
    let served = leaf(&first.ca, 2, 14);
    let no_issuer = [certs::pem_block("CERTIFICATE", &served.cert_der), certs::pem_block(certs::KEY_LABEL, &served.key_pkcs8)].concat();
    write(first.dir.path(), TLS_FILE, no_issuer.as_bytes());
    assert_eq!(first.app.poll_files()[3].1, ai_env_relay::files::Poll::Refused("tls.pem: no issuer for client certificates".into()));
    let status = first.app.snapshot();
    assert_eq!((status.tls_loaded, status.client_certs), (false, false), "a refused first file loads nothing");
    for (face, ip, word) in [(Face::Public, BASTION, "public"), (Face::Private, "127.0.0.1".parse().unwrap(), "private")] {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        assert!(first.app.admit(face, server, ip).await.is_none(), "{word}: no TLS material, no service");
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.ok();
        assert!(got.is_empty(), "{word}: closed with no byte written");
        assert_eq!(peer_lines(&first, "no_tls").iter().filter(|l| l["face"] == word).count(), 1, "{word}");
    }

    // The reload, on the public face.
    let r = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    r.app.poll_files();
    let new_ca = Ca::new("the replacing CA", key_seed(23));
    let new_leaf = leaf(&new_ca, 2, 13);
    write(r.dir.path(), TLS_FILE, certs::tls_pem(&new_leaf, &new_ca).as_bytes());
    assert!(matches!(r.app.poll_files()[3].1, ai_env_relay::files::Poll::Loaded { .. }));
    let under_old = client_leaf(&r.ca, 1);
    let old_client = client_presenting(&[&new_ca], tls13, &[&under_old.cert_der], &under_old);
    assert_eq!(refused_by_tls(&r.app, old_client).await, rustls::AlertDescription::UnknownCA, "the old CA's client");
    let (served, _client) = admitted(&r.app, client_config(&[&new_ca], tls13)).await.expect("the new CA's client");
    assert_eq!(served.info().cert_fp, Some(client_leaf(&new_ca, 1).sha256()));

    let no_issuer = [certs::pem_block("CERTIFICATE", &new_leaf.cert_der), certs::pem_block(certs::KEY_LABEL, &new_leaf.key_pkcs8)].concat();
    write(r.dir.path(), TLS_FILE, no_issuer.as_bytes());
    assert_eq!(r.app.poll_files()[3].1, ai_env_relay::files::Poll::Refused("tls.pem: no issuer for client certificates".into()));
    assert_eq!(refused_by_tls(&r.app, client_bare(&[&new_ca], tls13)).await, rustls::AlertDescription::CertificateRequired, "the loaded config stands");
    let status = r.app.snapshot();
    assert_eq!((status.tls_loaded, status.client_certs), (true, true), "the loaded config stands");

    std::fs::remove_file(r.dir.path().join(TLS_FILE)).unwrap();
    assert_eq!(r.app.poll_files()[3].1, ai_env_relay::files::Poll::Missing);
    let (mut client, server) = tokio::io::duplex(1 << 16);
    assert!(r.app.admit(Face::Public, server, BASTION).await.is_none(), "no TLS material, no service");
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.ok();
    assert!(got.is_empty(), "closed with no byte written");
    assert_eq!(peer_lines(&r, "no_tls").iter().filter(|l| l["face"] == "public").count(), 1);
    let status = r.app.snapshot();
    assert_eq!((status.tls_loaded, status.client_certs), (false, false), "no TLS config now");
}

/// One public connection presenting `cfg`'s certificate, which the logs call `cert`, refused at `open()` (R-126): 16 `authentication
/// failed` with no `Challenge` and no frame (`open_on` panics at any other first frame), its tunnel line (phase `auth`,
/// outcome `refused`, reason `reason`, no worker, no sdk), and the connection closed 1 s later.
async fn refused_at_open(b: &Box_, face: &PublicFace, cfg: Arc<rustls::ClientConfig>, cert: &str, reason: &str) {
    let (channel, closed) = worker_channel(&b.app, face, cfg).await;
    let status = TestWorker::open_on(channel.clone()).await.err().unwrap_or_else(|| panic!("{cert}: a Challenge, not {reason}"));
    let refused = tokio::time::Instant::now();
    assert_eq!((status.code(), status.message()), (Code::Unauthenticated, "authentication failed"), "{cert}: {reason}");
    let lines = b.sink.lines();
    let line = lines.iter().rfind(|l| l.contains("\"ev\":\"tunnel\"")).expect("a tunnel line");
    let line: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!((line["phase"].as_str(), line["outcome"].as_str(), line["reason"].as_str()), (Some("auth"), Some("refused"), Some(reason)), "{line}");
    assert_eq!((line["peer"].as_str(), line["cert"].as_str(), line["worker"].as_str(), line["sdk"].as_str()), (Some("bastion"), Some(cert), Some(""), Some("")), "{line}");
    assert_eq!(line["kx"], "x25519mlkem768", "rustls' default groups: {line}");
    assert_eq!(closed_at(&closed).await - refused, Duration::from_secs(1), "{cert}: {reason}: closed 1 s after the refusal");
    drop(channel);
}

/// TLS 18 (paused, through `admit`; `ban_faults` 2): a certificate under the CA gets a `Challenge` only when an entry in
/// force holds its fingerprint (R-126). One that no entry holds: refused at `open()`, `unknown_cert`, one fault (it is
/// admitted again, and the second refusal bans it). A certificate with another worker's key is `cert_mismatch`, which counts the same. A lapsed entry's certificate the same, while an entry at
/// its `not_after` second is in force. With the workers file unloaded, and then stale, each `not_loaded` and `stale` at `open()`, and no fault however many (LD-R33).
/// A client presenting `[leaf, CA]` is served under its leaf's `tls_fp`.
#[tokio::test(start_paused = true)]
async fn an_unknown_certificate_gets_no_challenge() {
    let _serial = SERIAL.lock().await;
    let b = relay(Limits { ban_faults: 2, ..limits() }, &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let tls13: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

    let stranger = b.ca.client_leaf(200, "worker-x", key_seed(41));
    let unknown = client_presenting(&[&b.ca], tls13, &[&stranger.cert_der], &stranger);
    refused_at_open(&b, &face, Arc::clone(&unknown), &cert_word(&stranger), "unknown_cert").await;
    refused_at_open(&b, &face, Arc::clone(&unknown), &cert_word(&stranger), "unknown_cert").await;
    refused_after_tls(&b, &unknown, &cert_word(&stranger), "banned").await;
    assert_eq!(b.app.public_conns(), 0, "each watch ended with its cut");

    // A listed certificate and another worker's key with a sound proof: R-127's fault is the certificate's.
    let [mixed]: [Holder; 1] = holders(&b);
    for _ in 0..2 {
        assert_eq!(handshake_of(&b.app, &face, Arc::clone(&mixed.cfg), "worker-b", 2, false).await.err(), Some(Code::Unauthenticated));
        assert_eq!(tunnel_lines(&b, &mixed.word()).pop().unwrap()["reason"], "cert_mismatch");
    }
    refused_after_tls(&b, &mixed.cfg, &mixed.word(), "banned").await;

    // B's entry lapsed before T0, C's lapsing at T0 itself: in force through that second.
    let mut list = workers_under(&b.ca);
    list[1].not_after = "2027-01-15T07:59:59Z".into();
    list[2].not_after = "2027-01-15T08:00:00Z".into();
    write(b.dir.path(), WORKERS_FILE, policy::render_workers(&list).unwrap().as_bytes());
    b.app.poll_files();
    let (lapsed, at_not_after) = (client_leaf(&b.ca, 2), client_leaf(&b.ca, 5));
    refused_at_open(&b, &face, client_presenting(&[&b.ca], tls13, &[&lapsed.cert_der], &lapsed), &cert_word(&lapsed), "unknown_cert").await;
    let (channel, _closed) = worker_channel(&b.app, &face, client_presenting(&[&b.ca], tls13, &[&at_not_after.cert_der], &at_not_after)).await;
    let mut c = TestWorker::open_on(channel).await.expect("in force through its not_after second");
    c.authenticate("worker-c", 5).await.expect("authenticated");
    drop(c);

    // The workers file unloaded: the relay's own refusal, no fault of the peer's.
    let a = client_config(&[&b.ca], tls13);
    let word = cert_word(&client_leaf(&b.ca, 1));
    std::fs::remove_file(b.dir.path().join(WORKERS_FILE)).unwrap();
    b.app.poll_files();
    for _ in 0..3 {
        refused_at_open(&b, &face, Arc::clone(&a), &word, "not_loaded").await;
    }
    // Stale alone: every list fresh as of T0 + 1000, then the workers file loaded as of a fetch 901 s older (LD-R47).
    b.clock.set(T0 + 1000);
    write(b.dir.path(), "fetched", format!("{}\n", T0 + 1000).as_bytes());
    b.app.poll_files();
    write(b.dir.path(), "fetched", format!("{}\n", T0 + 99).as_bytes());
    write(b.dir.path(), WORKERS_FILE, policy::render_workers(&workers_under(&b.ca)).unwrap().as_bytes());
    b.app.poll_files();
    for _ in 0..3 {
        refused_at_open(&b, &face, Arc::clone(&a), &word, "stale").await;
    }
    assert_eq!(peer_lines(&b, "banned").len(), 2, "neither word is a fault");

    // Fresh again, and the same certificate, never banned, gets its Challenge. Then a client presenting its chain: the
    // first certificate is its leaf.
    write(b.dir.path(), "fetched", format!("{}\n", T0 + 1000).as_bytes());
    b.app.poll_files();
    let (channel, _closed) = worker_channel(&b.app, &face, Arc::clone(&a)).await;
    drop(TestWorker::open_on(channel).await.expect("the Challenge"));
    let identity = client_leaf(&b.ca, 1);
    let chain = client_presenting(&[&b.ca], tls13, &[&identity.cert_der, &b.ca.cert_der], &identity);
    let (channel, _closed) = worker_channel(&b.app, &face, chain).await;
    let mut w = TestWorker::open_on(channel).await.expect("served under its leaf's tls_fp");
    w.authenticate("worker-a", 1).await.expect("authenticated");
}

/// A bare HTTP/2 client over an admitted connection (relay.rs's `h2raw`, over TLS): it writes what it likes and reads
/// what the relay answers (RFC 9113 §4, RFC 7541).
mod h2bare {
    use ai_env_relay_proto::prost::Message as _;
    use ai_env_relay_proto::v1::{RelayFrame, WorkerFrame};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    pub const DATA: u8 = 0x0;
    pub const HEADERS: u8 = 0x1;
    pub const RST_STREAM: u8 = 0x3;
    pub const SETTINGS: u8 = 0x4;
    pub const PING: u8 = 0x6;
    pub const GOAWAY: u8 = 0x7;
    pub const WINDOW_UPDATE: u8 = 0x8;
    /// A frame type HTTP/2 does not define, which a receiver ignores whole (RFC 9113 §4.1).
    pub const UNKNOWN: u8 = 0xfa;
    pub const ACK: u8 = 0x1;
    pub const END_HEADERS: u8 = 0x4;
    /// RST_STREAM's REFUSED_STREAM and GOAWAY's ENHANCE_YOUR_CALM (RFC 9113 §7).
    pub const REFUSED_STREAM: u32 = 0x7;
    pub const ENHANCE_YOUR_CALM: u32 = 0xb;

    /// One frame's bytes.
    pub fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
        let id = stream.to_be_bytes();
        let mut f = vec![len[1], len[2], len[3], kind, flags, id[0], id[1], id[2], id[3]];
        f.extend_from_slice(payload);
        f
    }

    /// The next frame the relay wrote, as (kind, flags, stream, payload); None once it ended the connection.
    pub async fn next<R: AsyncRead + Unpin>(r: &mut R) -> Option<(u8, u8, u32, Vec<u8>)> {
        let mut head = [0u8; 9];
        r.read_exact(&mut head).await.ok()?;
        let mut payload = vec![0u8; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
        r.read_exact(&mut payload).await.ok()?;
        Some((head[3], head[4], u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff, payload))
    }

    /// Exactly `bytes` (at least 9) of frames the relay reads and ignores: an unknown one, then PING ACKs of no PING.
    pub fn filler(bytes: usize) -> Vec<u8> {
        let ack = frame(PING, ACK, 0, &[0; 8]);
        let pad = (bytes - 9) % ack.len();
        let mut f = frame(UNKNOWN, 0, 0, &vec![0; pad]);
        f.extend(ack.repeat((bytes - 9 - pad) / ack.len()));
        f
    }

    /// One worker frame's gRPC message as DATA frames of stream 1, at most 16 KiB a frame.
    pub fn grpc_data(message: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8];
        body.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
        body.extend_from_slice(message);
        body.chunks(16_384).flat_map(|c| frame(DATA, 0, 1, c)).collect()
    }

    /// Writes `bytes` to the relay and flushes them; how many.
    pub async fn put<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> usize {
        w.write_all(bytes).await.unwrap();
        w.flush().await.unwrap();
        bytes.len()
    }

    /// `frame` with bytes of an unknown field appended, `len` encoded bytes in all.
    pub fn padded(frame: &WorkerFrame, len: usize) -> Vec<u8> {
        let mut b = frame.encode_to_vec();
        // Field 100, length-delimited, with a three-byte length: five bytes before the padding.
        let pad = len - b.len() - 5;
        let l = u32::try_from(pad).unwrap();
        b.extend_from_slice(&[0xa2, 0x06, (l & 0x7f) as u8 | 0x80, ((l >> 7) & 0x7f) as u8 | 0x80, (l >> 14) as u8]);
        b.resize(len, 0);
        b
    }

    /// What a bare client has read of the relay's answers.
    #[derive(Default)]
    pub struct Seen {
        /// The relay's SETTINGS frames, its acks left out.
        pub settings: u32,
        /// The PINGs answered.
        pub pings: Vec<Vec<u8>>,
        /// Stream 1's gRPC messages.
        pub messages: Vec<RelayFrame>,
        /// Stream 1's bytes of a message not yet whole.
        partial: Vec<u8>,
        /// The WINDOW_UPDATE credit so far: the connection's, then stream 1's.
        pub credit: (u64, u64),
    }

    impl Seen {
        /// Reads frames until `done` holds; false if the relay ended the connection first.
        pub async fn read_until<R: AsyncRead + Unpin>(&mut self, r: &mut R, done: impl Fn(&Seen) -> bool) -> bool {
            while !done(self) {
                let Some((kind, flags, stream, payload)) = next(r).await else { return false };
                match kind {
                    SETTINGS if flags & ACK == 0 => self.settings += 1,
                    PING if flags & ACK != 0 => self.pings.push(payload),
                    WINDOW_UPDATE => {
                        let increment = u64::from(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]));
                        match stream {
                            0 => self.credit.0 += increment,
                            1 => self.credit.1 += increment,
                            _ => {}
                        }
                    }
                    DATA if stream == 1 => {
                        self.partial.extend_from_slice(&payload);
                        while self.partial.len() >= 5 {
                            let len = u32::from_be_bytes([self.partial[1], self.partial[2], self.partial[3], self.partial[4]]) as usize;
                            if self.partial.len() < 5 + len {
                                break;
                            }
                            self.messages.push(RelayFrame::decode(&self.partial[5..5 + len]).expect("a relay frame"));
                            self.partial.drain(..5 + len);
                        }
                    }
                    _ => {}
                }
            }
            true
        }

        /// Reads every frame until the relay ends the connection.
        pub async fn read_to_end<R: AsyncRead + Unpin>(&mut self, r: &mut R) {
            assert!(!self.read_until(r, |_| false).await);
        }
    }

    /// `WorkerTunnel.Open`'s header block: literal fields, never indexed, never Huffman-coded, each short.
    pub fn open_headers() -> Vec<u8> {
        let fields: [(&str, &str); 6] = [
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/ai_env.relay.v1.WorkerTunnel/Open"),
            (":authority", "ai-env-relay"),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
        ];
        let mut b = Vec::new();
        for (name, value) in fields {
            b.push(0x00);
            b.push(u8::try_from(name.len()).unwrap());
            b.extend_from_slice(name.as_bytes());
            b.push(u8::try_from(value.len()).unwrap());
            b.extend_from_slice(value.as_bytes());
        }
        b
    }

    /// `open_headers` and one field more, so the header list's size (RFC 9113 §6.5.2: 32 a field beside its name and
    /// value) is `list` exactly.
    pub fn open_headers_of_size(list: usize) -> Vec<u8> {
        const FIELDS: usize = 6;
        const NAME: &[u8] = b"x-pad";
        let mut b = open_headers();
        let names_and_values = b.len() - 3 * FIELDS;
        let value = list - (names_and_values + 32 * FIELDS) - (NAME.len() + 32);
        b.push(0x00);
        b.push(u8::try_from(NAME.len()).unwrap());
        b.extend_from_slice(NAME);
        // RFC 7541 §5.1: a length past the 7-bit prefix.
        let rest = u32::try_from(value - 127).unwrap();
        b.extend_from_slice(&[0x7f, (rest & 0x7f) as u8 | 0x80, (rest >> 7) as u8]);
        b.resize(b.len() + value, b'a');
        b
    }
}

/// `ban_faults` 2 makes one certificate's faults countable: with exactly one so far, its next connection is admitted, and
/// that connection's own `open_timeout` then bans the certificate.
async fn assert_one_fault(b: &Box_, face: &PublicFace, cfg: &Arc<rustls::ClientConfig>, cert: &str) {
    let (served, mut idle) = admitted(&b.app, Arc::clone(cfg)).await.unwrap_or_else(|| panic!("{cert}: more than one fault"));
    assert_eq!(cert_lines(b, "banned", cert), 0);
    face.send(Ok(served)).unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(60), idle.read_to_end(&mut rest)).await.expect("cut at its open_timeout");
    refused_after_tls(b, cfg, cert, "banned").await;
}

/// Runs the other tasks until `f` holds, without moving tokio's clock (a read budget refills with time).
async fn settled(what: &str, f: impl Fn() -> bool) {
    for _ in 0..200_000 {
        if f() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("never: {what}");
}

/// A public connection's read budget before its `AuthOk` (LD-R60), on a clock that stands still, so with no refill:
/// `2 * public_window()`, as the unit's budget says.
const UNAUTHENTICATED_READS: usize = 557_056;

/// TLS 19 (paused, through `admit`; LD-R60): a public connection's reads are budgeted from its TLS accept. On a pipe
/// wide enough to take all it writes, a raw client that sends exactly the 557 056 bytes has the PING that ends them
/// answered, and the next PING not; a raw client that sends a PING (answered) and then 1 MiB of PING ACKs before any
/// `Open` has the PING after them never answered. Each is cut at its 5 s deadline, with one peer line `open_timeout` and
/// one fault. The budget's entry lasts as long as the connection, however it ends: the deadline's cut, a client that
/// leaves first, a refused handshake's cut, `open()`'s refusal's (R-126), or a tunnel's end after its `AuthOk`.
#[tokio::test(start_paused = true)]
async fn a_flood_before_auth_meets_its_read_budget() {
    use ai_env_relay::tls::is_metered;
    use h2bare::*;
    let _serial = SERIAL.lock().await;
    let b = relay(Limits { ban_faults: 2, ..limits() }, &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let [exact, flood] = holders(&b);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let ack = frame(PING, ACK, 0, &[0; 8]);
    let ping = |payload: &[u8; 8]| frame(PING, 0, 0, payload);
    // Reads frames until the relay ends the connection, or until `until`'s PING is answered: the PINGs answered so far.
    async fn answers<R: AsyncRead + Unpin>(r: &mut R, until: Option<&[u8]>) -> Vec<Vec<u8>> {
        let mut seen = Vec::new();
        while let Some((kind, flags, _, payload)) = next(r).await {
            if kind == PING && flags & ACK != 0 {
                let done = until == Some(payload.as_slice());
                seen.push(payload);
                if done {
                    break;
                }
            }
        }
        seen
    }

    // Exactly the budget, the PING at its end answered: one byte over it would not be.
    let accepted = tokio::time::Instant::now();
    let (served, client) = admitted_over(&b.app, Arc::clone(&exact.cfg), 1 << 22).await.expect("admitted");
    let seq = served.info().conn_seq;
    face.send(Ok(served)).unwrap();
    settled("its read budget", || is_metered(seq)).await;
    let (mut rd, mut wr) = tokio::io::split(client);
    let mut flight = PREFACE.to_vec();
    flight.extend(frame(SETTINGS, 0, 0, &[]));
    let tail = ping(b"at-limit");
    flight.extend(filler(UNAUTHENTICATED_READS - flight.len() - tail.len()));
    flight.extend(&tail);
    assert_eq!(flight.len(), UNAUTHENTICATED_READS);
    wr.write_all(&flight).await.unwrap();
    wr.flush().await.unwrap();
    assert_eq!(answers(&mut rd, Some(b"at-limit")).await, [b"at-limit".to_vec()], "the budget's last bytes are read");
    assert_eq!(accepted.elapsed(), Duration::ZERO, "no virtual time for a refill");
    wr.write_all(&ping(b"past-end")).await.unwrap();
    wr.flush().await.unwrap();
    assert!(answers(&mut rd, None).await.is_empty(), "past the budget nothing more is read");
    assert_eq!(accepted.elapsed(), Duration::from_secs(5), "cut at its deadline");
    watching(&b.app, 0).await;
    assert_eq!(cert_lines(&b, "open_timeout", &exact.word()), 1);
    assert!(!is_metered(seq), "the deadline's cut forgets its budget");
    drop((rd, wr));
    assert_one_fault(&b, &face, &exact.cfg, &exact.word()).await;

    // 1 MiB of PING ACKs with no `Open`: a PING before them answered, the PING after them never.
    let (served, client) = admitted_over(&b.app, Arc::clone(&flood.cfg), 1 << 22).await.expect("admitted");
    let seq = served.info().conn_seq;
    let accepted = tokio::time::Instant::now();
    face.send(Ok(served)).unwrap();
    let (mut rd, mut wr) = tokio::io::split(client);
    let mut flight = PREFACE.to_vec();
    flight.extend(frame(SETTINGS, 0, 0, &[]));
    flight.extend(ping(b"before-1"));
    wr.write_all(&flight).await.unwrap();
    wr.flush().await.unwrap();
    assert_eq!(answers(&mut rd, Some(b"before-1")).await, [b"before-1".to_vec()], "a PING inside the budget");
    let mut flight = ack.repeat((1 << 20) / ack.len());
    flight.extend(ping(b"after-1m"));
    wr.write_all(&flight).await.unwrap();
    wr.flush().await.unwrap();
    assert!(answers(&mut rd, None).await.is_empty(), "the PING after the flood is never answered");
    assert_eq!(accepted.elapsed(), Duration::from_secs(5), "cut at its deadline, with nothing more read");
    watching(&b.app, 0).await;
    assert_eq!(cert_lines(&b, "open_timeout", &flood.word()), 1);
    assert!(!is_metered(seq), "no entry outlives its connection");
    drop((rd, wr));
    assert_one_fault(&b, &face, &flood.cfg, &flood.word()).await;

    // A client that leaves first.
    let (served, client) = admitted(&b.app, Arc::clone(&cfg)).await.expect("admitted");
    let seq = served.info().conn_seq;
    face.send(Ok(served)).unwrap();
    settled("its read budget", || is_metered(seq)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(client);
    watching(&b.app, 0).await;
    assert!(!is_metered(seq), "the client's leaving forgets it");

    // A refused handshake: the cut a second after it.
    let (served, client) = admitted(&b.app, Arc::clone(&cfg)).await.expect("admitted");
    let seq = served.info().conn_seq;
    let (channel, closed) = served_channel(&face, served, client).await;
    let mut w = TestWorker::open_on(channel).await.expect("the Challenge");
    let h = hello("worker-a", 1);
    let mut p = proof(&w.challenge, &h, 1);
    p.signature[0] ^= 1;
    w.send(worker_frame::Msg::Hello(h)).await;
    w.send(worker_frame::Msg::AuthProof(p)).await;
    assert_eq!(w.end().await.expect_err("a failed handshake").code(), Code::Unauthenticated);
    assert!(is_metered(seq), "metered through its grace");
    closed_at(&closed).await;
    watching(&b.app, 0).await;
    assert!(!is_metered(seq), "the refused handshake's cut forgets it");

    // A refusal at `open()` (R-126): the same cut, and no Challenge.
    let stranger = b.ca.client_leaf(200, "worker-x", key_seed(41));
    let unknown = client_presenting(&[&b.ca], &[&rustls::version::TLS13], &[&stranger.cert_der], &stranger);
    let (served, client) = admitted(&b.app, unknown).await.expect("admitted");
    let seq = served.info().conn_seq;
    let (channel, closed) = served_channel(&face, served, client).await;
    assert!(TestWorker::open_on(channel.clone()).await.is_err(), "unknown_cert at `open()`");
    assert!(is_metered(seq), "metered through its grace");
    closed_at(&closed).await;
    drop(channel);
    watching(&b.app, 0).await;
    assert!(!is_metered(seq), "the refusal's cut forgets it");

    // A tunnel: its own budget replaces this one at its AuthOk, and goes at its end.
    let (served, client) = admitted(&b.app, Arc::clone(&cfg)).await.expect("admitted");
    let seq = served.info().conn_seq;
    let (channel, _closed) = served_channel(&face, served, client).await;
    let mut w = TestWorker::open_on(channel).await.expect("the Challenge");
    w.authenticate("worker-a", 1).await.expect("authenticated");
    w.register(catalog_a()).await;
    installed(&b.app, 1).await;
    assert!(is_metered(seq), "its tunnel's");
    drop(w);
    watching(&b.app, 0).await;
    assert!(!is_metered(seq), "the tunnel's end forgets it");
}

/// TLS 20 (paused, through `admit`; R-12, R-102): at `tunnels_max` a new worker's handshake reads 8 `too many tunnels`
/// after its proof, 25 times with one certificate, and that is no fault: its next connection is admitted, with no `banned`
/// line. The tunnel's own worker may still reconnect (R-12 spares the id it holds).
#[tokio::test(start_paused = true)]
async fn too_many_tunnels_is_refused_and_no_fault() {
    let _serial = SERIAL.lock().await;
    let l = Limits { tunnels_max: 1, public_accepts_burst: 1000, public_accepts_per_min: 6000, cert_accepts_burst: 1000, cert_accepts_per_min: 6000, cert_conns_max: 1024, public_conns_max: 4096, ..limits() };
    let b = relay(l, &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let (channel, _closed) = worker_channel(&b.app, &face, Arc::clone(&cfg)).await;
    let mut a = TestWorker::open_on(channel).await.expect("the Challenge");
    a.authenticate("worker-a", 1).await.expect("authenticated");
    a.register(catalog_a()).await;
    installed(&b.app, 1).await;

    // Worker-b's own certificate (R-127), so worker-a's exemption (R-98) hides no fault.
    let holder_b = client_leaf(&b.ca, 2);
    let worker_b = client_presenting(&[&b.ca], &[&rustls::version::TLS13], &[&holder_b.cert_der], &holder_b);
    for i in 0..25 {
        let (channel, _closed) = worker_channel(&b.app, &face, Arc::clone(&worker_b)).await;
        let mut w = TestWorker::open_on(channel).await.expect("the Challenge");
        let s = w.authenticate("worker-b", 2).await.expect_err("the one tunnel is worker-a's");
        assert_eq!((s.code(), s.message()), (Code::ResourceExhausted, "too many tunnels"), "attempt {i}");
    }
    let refused = tunnel_lines(&b, &cert_word(&holder_b)).iter().filter(|l| l["reason"] == "too_many_tunnels").count();
    assert_eq!(refused, 25);
    assert!(admitted(&b.app, worker_b).await.is_some(), "no fault: its next connection is admitted");
    assert!(peer_lines(&b, "banned").is_empty(), "{:?}", peer_lines(&b, "banned"));
    let (channel, _closed) = worker_channel(&b.app, &face, cfg).await;
    let mut again = TestWorker::open_on(channel).await.expect("the Challenge");
    again.authenticate("worker-a", 1).await.expect("the holder of the one tunnel may reconnect");
}

/// TLS 21 (paused, through `admit`; R-5): refused streams count toward `http2_max_local_error_reset_streams` (64), as
/// h2 counts them. With the face's one stream held by an `Open`, a raw client's further HEADERS are refused
/// REFUSED_STREAM, 64 of them; the 65th brings GOAWAY(ENHANCE_YOUR_CALM), and the connection ends. The `Open`'s
/// handshake reads that as a stream error: one tunnel line `refused`, `malformed`, and one fault.
#[tokio::test(start_paused = true)]
async fn sixty_five_refused_streams_end_a_connection_with_a_fault() {
    use h2bare::*;
    let _serial = SERIAL.lock().await;
    let b = relay(Limits { ban_faults: 2, ..limits() }, &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let word = cert_word(&client_leaf(&b.ca, 1));
    let (served, client) = admitted_over(&b.app, Arc::clone(&cfg), 1 << 20).await.expect("admitted");
    face.send(Ok(served)).unwrap();
    let (mut rd, mut wr) = tokio::io::split(client);
    let headers = open_headers();
    let mut flight = PREFACE.to_vec();
    flight.extend(frame(SETTINGS, 0, 0, &[]));
    flight.extend(frame(HEADERS, END_HEADERS, 1, &headers));
    wr.write_all(&flight).await.unwrap();
    wr.flush().await.unwrap();
    // The Challenge: the `Open` holds the one stream.
    loop {
        let (kind, _, stream, _) = next(&mut rd).await.expect("the Challenge");
        if kind == DATA && stream == 1 {
            break;
        }
    }
    let flight: Vec<u8> = (0..65u32).flat_map(|i| frame(HEADERS, END_HEADERS, 2 * i + 3, &headers)).collect();
    wr.write_all(&flight).await.unwrap();
    wr.flush().await.unwrap();
    let (mut refused, mut away) = (0, None);
    while let Some((kind, _, _, payload)) = next(&mut rd).await {
        let code = |at: usize| u32::from_be_bytes([payload[at], payload[at + 1], payload[at + 2], payload[at + 3]]);
        match kind {
            RST_STREAM if code(0) == REFUSED_STREAM => refused += 1,
            GOAWAY => away = Some(code(4)),
            _ => {}
        }
    }
    assert_eq!(refused, 64, "the budget's refusals");
    assert_eq!(away, Some(ENHANCE_YOUR_CALM), "the 65th ends the connection");
    drop((rd, wr));
    watching(&b.app, 0).await;
    settled("the tunnel line", || b.sink.lines().iter().any(|l| l.contains("\"ev\":\"tunnel\""))).await;
    let lines: Vec<serde_json::Value> = b.sink.lines().iter().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["ev"] == "tunnel").collect();
    assert!(lines.len() == 1 && lines[0]["outcome"] == "refused" && lines[0]["reason"] == "malformed" && lines[0]["cert"] == word.as_str(), "{lines:?}");
    assert!(peer_lines(&b, "open_timeout").is_empty());
    assert_one_fault(&b, &face, &cfg, &word).await;
}

/// The Challenge that opened a bare client's stream.
fn challenge_of(seen: &h2bare::Seen) -> ai_env_relay_proto::v1::Challenge {
    match seen.messages.first().and_then(|m| m.msg.clone()) {
        Some(ai_env_relay_proto::v1::relay_frame::Msg::Challenge(c)) => c,
        other => panic!("the first frame is the Challenge, not {other:?}"),
    }
}

/// TLS 22 (paused, through `admit`; LD-R60's second exit): a raw client that holds an `Open` and then floods, 1 MiB of
/// PING ACKs, has the PING after them never answered. A stalled read cannot end the connection early, so the handshake's
/// budget ends it: at 5 s one tunnel line `refused`, `timeout`, and one fault; a second later the cut. No peer line
/// `open_timeout`: the `Open` came in time.
#[tokio::test(start_paused = true)]
async fn a_flood_with_an_open_held_meets_the_handshake_timeout() {
    use ai_env_relay::tls::is_metered;
    use h2bare::*;
    let _serial = SERIAL.lock().await;
    let b = relay(Limits { ban_faults: 2, ..limits() }, &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let word = cert_word(&client_leaf(&b.ca, 1));
    let (served, client) = admitted_over(&b.app, Arc::clone(&cfg), 1 << 22).await.expect("admitted");
    let seq = served.info().conn_seq;
    let accepted = tokio::time::Instant::now();
    face.send(Ok(served)).unwrap();
    let (mut rd, mut wr) = tokio::io::split(client);
    let mut seen = Seen::default();
    put(&mut wr, &[PREFACE.to_vec(), frame(SETTINGS, 0, 0, &[]), frame(HEADERS, END_HEADERS, 1, &open_headers())].concat()).await;
    assert!(seen.read_until(&mut rd, |s| !s.messages.is_empty()).await, "the Challenge");
    let mut flood = filler(1 << 20);
    flood.extend(frame(PING, 0, 0, b"after-1m"));
    put(&mut wr, &flood).await;
    seen.read_to_end(&mut rd).await;
    assert!(seen.pings.is_empty(), "the PING after the flood is never answered: {:?}", seen.pings);
    assert_eq!(accepted.elapsed(), Duration::from_secs(6), "the handshake's 5 s and the cut's second");
    watching(&b.app, 0).await;
    assert!(!is_metered(seq), "no entry outlives its connection");
    let lines = tunnel_lines(&b, &word);
    assert!(lines.len() == 1 && lines[0]["outcome"] == "refused" && lines[0]["reason"] == "timeout", "{lines:?}");
    assert!(peer_lines(&b, "open_timeout").is_empty(), "its `Open` came in time");
    drop((rd, wr));
    assert_one_fault(&b, &face, &cfg, &word).await;
}

/// TLS 23 (paused, through `admit`; LD-R60): the largest handshake the face's caps let through fits its read budget. A
/// raw client, minding the windows R-5 sets, sends a header list of 16 383 bytes (h2 takes one under its cap), a `Hello`
/// of `catalog_max_bytes` padded in `sdk_version` and an `AuthProof` of `catalog_max_bytes` padded with an unknown field,
/// over 540 KB in all, and reads its `AuthOk`. The tunnel's budget then replaces this one: more than was left of it is
/// read.
#[tokio::test(start_paused = true)]
async fn the_largest_handshake_fits_its_read_budget() {
    use ai_env_relay_proto::prost::Message as _;
    use ai_env_relay_proto::v1::relay_frame;
    use common::worker::wf;
    use h2bare::*;
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let cap = limits().catalog_max_bytes as usize;
    let (served, client) = admitted_over(&b.app, cfg, 1 << 22).await.expect("admitted");
    let accepted = tokio::time::Instant::now();
    face.send(Ok(served)).unwrap();
    let (mut rd, mut wr) = tokio::io::split(client);
    let mut seen = Seen::default();

    // The windows: h2's default until the relay's SETTINGS is acked and its connection's WINDOW_UPDATE read.
    let window = (UNAUTHENTICATED_READS / 2) as u64;
    let mut sent = put(&mut wr, &[PREFACE.to_vec(), frame(SETTINGS, 0, 0, &[])].concat()).await;
    assert!(seen.read_until(&mut rd, |s| s.settings == 1 && 65_535 + s.credit.0 >= window).await, "the relay's SETTINGS and window");
    sent += put(&mut wr, &frame(SETTINGS, ACK, 0, &[])).await;
    sent += put(&mut wr, &frame(HEADERS, END_HEADERS, 1, &open_headers_of_size(16_383))).await;
    assert!(seen.read_until(&mut rd, |s| !s.messages.is_empty()).await, "the Challenge");

    // A `Hello` at the decode cap, its windows back, then an `AuthProof` at the decode cap.
    let mut h = hello("worker-a", 1);
    let p = proof(&challenge_of(&seen), &h, 1);
    h.sdk_version = "0".repeat(cap - 1024);
    let over = wf(worker_frame::Msg::Hello(h.clone())).encoded_len() - (cap - 1024);
    h.sdk_version = "0".repeat(cap - over);
    let hello_frame = wf(worker_frame::Msg::Hello(h)).encode_to_vec();
    assert_eq!(hello_frame.len(), cap);
    let data = (cap + 5) as u64;
    sent += put(&mut wr, &grpc_data(&hello_frame)).await;
    assert!(seen.read_until(&mut rd, |s| (65_535 + s.credit.0).min(window + s.credit.1) >= 2 * data).await, "the `Hello`'s windows back");
    sent += put(&mut wr, &grpc_data(&padded(&wf(worker_frame::Msg::AuthProof(p)), cap))).await;
    assert!(seen.read_until(&mut rd, |s| s.messages.len() == 2).await, "the largest handshake reaches its AuthOk");
    assert!(matches!(seen.messages[1].msg, Some(relay_frame::Msg::AuthOk(_))), "{:?}", seen.messages[1]);
    assert!(sent > 540_000 && sent <= UNAUTHENTICATED_READS, "{sent} bytes");
    assert_eq!(accepted.elapsed(), Duration::ZERO, "no virtual time for a refill");

    // The tunnel's budget from here: more than was left of the first is read.
    let mut more = filler(UNAUTHENTICATED_READS - sent + 1);
    more.extend(frame(PING, 0, 0, b"its-own!"));
    put(&mut wr, &more).await;
    assert!(seen.read_until(&mut rd, |s| !s.pings.is_empty()).await, "the tunnel's budget replaced what was left");
    assert_eq!(seen.pings, [b"its-own!".to_vec()]);
    assert_eq!(accepted.elapsed(), Duration::ZERO, "no virtual time for a refill");
}

/// TLS 24 (paused, through `admit`; LD-R60, R-107): a read budget that runs short with a good proof already read stays
/// short past the `AuthOk`, so the bytes it dropped are followed by no others. With 32 KiB of the budget left beside the
/// proof, one flight holds the `AuthProof` and twice that: the relay's reads, 8 KiB each, take the proof and then run
/// short, in one turn of the connection's task, before the handshake's task runs (on this paused clock, one thread and
/// a pinned tokio; if that order ever changes, this test fails at the PING's assert). The client reads
/// `Close{3, "inbound rate"}`, which overtakes the queued `AuthOk` (R-27); a PING after it is never answered; the cut
/// comes a second after the tunnel's end, and the entry goes with it.
#[tokio::test(start_paused = true)]
async fn a_read_budget_short_at_the_auth_ok_stays_short() {
    use ai_env_relay::tls::is_metered;
    use ai_env_relay_proto::prost::Message as _;
    use ai_env_relay_proto::v1::relay_frame;
    use common::worker::wf;
    use h2bare::*;
    const LEFT: usize = 32 * 1024;
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let cfg = client_config(&[&b.ca], &[&rustls::version::TLS13]);
    let (served, client) = admitted_over(&b.app, cfg, 1 << 22).await.expect("admitted");
    let seq = served.info().conn_seq;
    let accepted = tokio::time::Instant::now();
    face.send(Ok(served)).unwrap();
    let (mut rd, mut wr) = tokio::io::split(client);
    let mut seen = Seen::default();
    let sent = put(&mut wr, &[PREFACE.to_vec(), frame(SETTINGS, 0, 0, &[]), frame(HEADERS, END_HEADERS, 1, &open_headers())].concat()).await;
    assert!(seen.read_until(&mut rd, |s| !s.messages.is_empty()).await, "the Challenge");

    // The `Hello` and frames to spend the budget, all read (the PING at their end answered), LEFT bytes to spare after
    // the proof, and no virtual time for a refill.
    let h = hello("worker-a", 1);
    let the_proof = grpc_data(&wf(worker_frame::Msg::AuthProof(proof(&challenge_of(&seen), &h, 1))).encode_to_vec());
    let mut flight = grpc_data(&wf(worker_frame::Msg::Hello(h)).encode_to_vec());
    let last = frame(PING, 0, 0, b"its-last");
    flight.extend(filler(UNAUTHENTICATED_READS - sent - flight.len() - last.len() - the_proof.len() - LEFT));
    flight.extend(&last);
    put(&mut wr, &flight).await;
    assert!(seen.read_until(&mut rd, |s| !s.pings.is_empty()).await, "all of it is read");
    assert_eq!(accepted.elapsed(), Duration::ZERO, "no virtual time for a refill");

    let mut flight = the_proof;
    flight.extend(filler(2 * LEFT));
    put(&mut wr, &flight).await;
    assert!(seen.read_until(&mut rd, |s| s.messages.len() >= 2).await, "the tunnel's first answer");
    put(&mut wr, &frame(PING, 0, 0, b"past-end")).await;
    seen.read_to_end(&mut rd).await;
    assert_eq!(seen.pings, [b"its-last".to_vec()], "the bytes it dropped are followed by no others");
    match seen.messages.last().and_then(|m| m.msg.as_ref()) {
        Some(relay_frame::Msg::Close(c)) => assert_eq!((c.code, c.reason.as_str()), (3, "inbound rate")),
        other => panic!("a Close, not {other:?}"),
    }
    assert_eq!(accepted.elapsed(), Duration::from_secs(1), "the cut, a second after the tunnel's end");
    watching(&b.app, 0).await;
    assert!(!is_metered(seq), "no entry outlives its connection");
    let lines = tunnel_lines(&b, &cert_word(&client_leaf(&b.ca, 1)));
    assert!(lines.len() == 2 && lines[0]["outcome"] == "ok" && lines[1]["outcome"] == "closed" && lines[1]["reason"] == "rate", "{lines:?}");
}

/// The default groups of rustls 0.23.46, in its order: those of a worker or a VM older than this release.
static OLDER_GROUPS: [&dyn SupportedKxGroup; 4] = [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1, kx_group::X25519MLKEM768];

/// The one key share such a client sends: of the group its last handshake took, else of its list's first. This version
/// sends two by default.
#[derive(Debug)]
struct OneShare;

impl rustls::client::KeyShareSelector for OneShare {
    fn select_key_shares(&self, hint: Option<usize>, _supported: &[&'static dyn SupportedKxGroup]) -> rustls::client::KeyShareSelection {
        rustls::client::KeyShareSelection::new().with(hint.unwrap_or(0))
    }
}

/// `cfg` with `worker-a`'s certificate under `ca`, for the public face; the private one never asks for it.
fn with_certificate(mut cfg: rustls::ClientConfig, ca: &Ca) -> Arc<rustls::ClientConfig> {
    cfg.client_auth_cert_resolver = Arc::clone(&client_config(&[ca], &[&rustls::version::TLS13]).client_auth_cert_resolver);
    h2_client(cfg)
}

/// The VM client's own config.
fn vm_client(ca: &Ca) -> Arc<rustls::ClientConfig> {
    with_certificate(ai_env_relay_client::tls::client_config(&ca.cert_der).unwrap(), ca)
}

/// A client of these groups alone, with `OneShare`.
fn client_of(kx_groups: &[&'static dyn SupportedKxGroup], ca: &Ca) -> Arc<rustls::ClientConfig> {
    let provider = CryptoProvider { kx_groups: kx_groups.to_vec(), ..rustls::crypto::aws_lc_rs::default_provider() };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.cert_der.clone())).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(&[&rustls::version::TLS13]).unwrap();
    let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
    cfg.kx_selector = &OneShare;
    with_certificate(cfg, ca)
}

/// The group a new client of `cfg` agrees on through `admit`, and how its handshake went, the same on both faces. The
/// relay's `PeerInfo` holds the group the client's end names.
async fn agreed(b: &Box_, cfg: impl Fn() -> Arc<rustls::ClientConfig>) -> (NamedGroup, HandshakeKind) {
    let public = admitted(&b.app, cfg()).await.expect("the public face");
    let private = admitted_private(&b.app, cfg(), "127.0.0.1".parse().unwrap()).await.expect("the private face");
    let [public, private] = [public, private].map(|(served, client)| {
        let client = client.get_ref().1;
        let group = client.negotiated_key_exchange_group().expect("a group").name();
        assert_eq!(served.info().kx, Some(group));
        (group, client.handshake_kind().expect("a handshake"))
    });
    assert_eq!(public, private);
    public
}

/// TLS 25 (through `admit`, on both faces): the key exchange each client gets. The VM's of this release has
/// secp384r1MLKEM1024 in one round trip, and one of rustls' default groups, as a worker before `relay-v0.3.0` is, X25519MLKEM768.
/// One of rustls 0.23.46 lists that group last and sends no key share for it: it has it too, after a HelloRetryRequest.
/// One with no hybrid group is served with X25519.
#[tokio::test]
async fn each_client_gets_a_hybrid_key_exchange_when_it_has_one() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    assert_eq!(agreed(&b, || vm_client(&b.ca)).await, (NamedGroup::secp384r1MLKEM1024, HandshakeKind::Full));
    assert_eq!(agreed(&b, || client_config(&[&b.ca], &[&rustls::version::TLS13])).await, (NamedGroup::X25519MLKEM768, HandshakeKind::Full));
    assert_eq!(agreed(&b, || client_of(&OLDER_GROUPS, &b.ca)).await, (NamedGroup::X25519MLKEM768, HandshakeKind::FullWithHelloRetryRequest));
    assert_eq!(agreed(&b, || client_of(&[kx_group::X25519], &b.ca)).await, (NamedGroup::X25519, HandshakeKind::Full));
}

/// TLS 26 (paused, through `admit`): what the log says of the key exchange comes from the handshakes. Every line of a
/// worker's tunnel names its connection's group: its auth, its close, a refused proof (and `refused_at_open`'s). The
/// status line counts the completed handshakes of both faces, hybrid and classical: a refused proof's is one, a failed
/// handshake is none, and a reloaded `tls.pem` resets neither count.
#[tokio::test(start_paused = true)]
async fn the_log_names_and_counts_each_key_exchange() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    b.app.poll_files();
    let face = public_face(&b.app);
    let tls13: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let counts = || {
        let s = b.app.snapshot();
        (s.kx_hybrid, s.kx_classic)
    };
    assert_eq!(counts(), (0, 0));
    let workers = [
        (vm_client(&b.ca), "secp384r1mlkem1024", (2, 0)),
        (client_config(&[&b.ca], tls13), "x25519mlkem768", (4, 0)),
        (client_of(&OLDER_GROUPS, &b.ca), "x25519mlkem768", (6, 0)),
        (client_of(&[kx_group::X25519], &b.ca), "x25519", (6, 2)),
        (client_of(&[kx_group::SECP384R1], &b.ca), "secp384r1", (6, 4)),
    ];
    // Each of them has worker-a's certificate: its lines are those since the last one.
    let since = |before: usize| tunnel_lines(&b, &cert_word(&client_leaf(&b.ca, 1))).split_off(before);
    for (cfg, word, total) in workers {
        let before = since(0).len();
        drop(handshake(&b.app, &face, Arc::clone(&cfg), false).await.expect("authenticated"));
        settled("its tunnel's close line", || since(before).len() == 2).await;
        assert_eq!(handshake(&b.app, &face, cfg, true).await.err(), Some(Code::Unauthenticated));
        let lines = since(before);
        let said: Vec<_> = lines.iter().map(|l| (l["phase"].as_str().unwrap(), l["outcome"].as_str().unwrap(), l["kx"].as_str().unwrap())).collect();
        assert_eq!(said, [("auth", "ok", word), ("close", "closed", word), ("auth", "refused", word)], "{word}");
        assert_eq!(counts(), total, "{word}");
    }

    let vm: IpAddr = "127.0.0.1".parse().unwrap();
    for (cfg, total) in [(vm_client(&b.ca), (7, 4)), (client_of(&[kx_group::X25519], &b.ca), (7, 5))] {
        admitted_private(&b.app, cfg, vm).await.expect("the private face");
        assert_eq!(counts(), total, "the private face's");
    }
    assert_eq!(refused_by_tls(&b.app, client_bare(&[&b.ca], tls13)).await, rustls::AlertDescription::CertificateRequired);
    let mut pem = std::fs::read(b.dir.path().join(TLS_FILE)).unwrap();
    pem.push(b'\n');
    write(b.dir.path(), TLS_FILE, &pem);
    assert!(matches!(b.app.poll_files()[3].1, ai_env_relay::files::Poll::Loaded { .. }));
    tokio::time::sleep(Duration::from_secs(u64::from(limits().status_log_s) + 1)).await;
    let lines = b.sink.lines();
    let status: serde_json::Value = serde_json::from_str(lines.iter().rfind(|l| l.contains("\"ev\":\"status\"")).expect("a status line")).unwrap();
    assert_eq!((status["kx_hybrid"].as_u64(), status["kx_classic"].as_u64()), (Some(7), Some(5)), "{status}");
}

/// TLS 27: the VM client's own list of groups is the relay's, in its order, and both faces take that list.
#[tokio::test]
async fn the_vm_client_lists_the_relays_groups() {
    let _serial = SERIAL.lock().await;
    let b = relay(limits(), &["127.0.0.0/8"], true, Notifier::disabled());
    let groups = |p: &CryptoProvider| p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>();
    let relays = groups(&ai_env_worker::tls::transition_provider());
    assert_eq!(groups(vm_client(&b.ca).crypto_provider()), relays);
    let configs = ai_env_relay::tls::server_config(&std::fs::read(b.dir.path().join(TLS_FILE)).unwrap()).unwrap();
    for config in [&configs.public, &configs.private] {
        assert_eq!(groups(config.crypto_provider()), relays);
    }
}
