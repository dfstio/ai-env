//! S6 T6.1's TLS half (plan S6, W5): the Mac's one client policy
//! (`bridge::tls`) against local listeners. `openssl s_server` serves a P-256
//! key and a self-signed certificate for localhost, both made in a tempdir at
//! test time (no key is committed): the WebSocket connector, the reqwest
//! client and the SDK's HTTP client refuse it (UnknownIssuer: Amazon Root CA
//! 1–4 are the only anchors), and a `-tls1_2`-only listener gets a
//! protocol-version alert from the 1.3-only WebSocket and reqwest paths (the
//! SDK client negotiates 1.2 by the documented exception in `tls.rs`, then
//! refuses the certificate). In a child process of this binary — a fresh
//! process with `HTTPS_PROXY`/`ALL_PROXY` (both spellings) at 127.0.0.1:9 and
//! no `NO_PROXY` — the same dials still reach the listeners (their TLS
//! errors, never a refused proxy connect), and the process default crypto
//! provider is none before the three clients are built and aws-lc-rs after.
//! The WebSocket leg reproduces `transport`'s handshake (its own TCP connect,
//! then `tls::ws_connector()`): it checks the connector in a proxy-env
//! process, while `dial_agent`'s immunity to the proxy rests on transport's
//! own `TcpStream::connect` (no other file may dial: `make lint`), since the
//! production path cannot be aimed at a local `s_server` (wss dials port 443
//! and the lab knob forces `ws://`). H2: every client holds each of the four
//! roots (a leaf that names one as its issuer but carries another key's
//! signature is refused for that signature, not for an unknown issuer) and no
//! other public root (such a leaf of another of Mozilla's comes from an
//! unknown issuer), and none takes its roots from `SSL_CERT_FILE`, as the
//! SDK's own default client does (a child process; the CA that file names is
//! made at test time).
#[path = "common/temp_values.rs"]
mod temp_values;

use ai_env_cli::bridge::tls;
use aws_sdk_lambdamicrovms::config::SharedHttpClient;
use aws_sdk_lambdamicrovms::error::SdkError;
use aws_sdk_lambdamicrovms::operation::list_microvms::ListMicrovmsError;
use rustls::crypto::CryptoProvider;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Every wait of these tests (a dial, a listener coming up, the child): no proof of a time.
const LIMIT: Duration = Duration::from_secs(120);

/// Set (to the mode) only in the child process this binary re-executes.
const CHILD: &str = "AI_ENV_TLS_POLICY_CHILD";

/// The program and its arguments, never the environment (`Command`'s `Debug` shows both).
fn shown(cmd: &Command) -> String {
    std::iter::once(cmd.get_program()).chain(cmd.get_args()).map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ")
}

/// `cmd` to its end within `limit`, stdout and stderr collected; killed and
/// failed past it.
fn output_within(cmd: &mut Command, limit: Duration) -> Output {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap_or_else(|e| panic!("{}: {e}", shown(cmd)));
    let drain = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = r.read_to_end(&mut buf);
            buf
        })
    };
    let (out, err) = (drain(Box::new(child.stdout.take().unwrap())), drain(Box::new(child.stderr.take().unwrap())));
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{} did not finish within {limit:?}", shown(cmd));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Output { status, stdout: out.join().unwrap(), stderr: err.join().unwrap() }
}

fn run_ok(cmd: &mut Command) {
    let out = output_within(cmd, LIMIT);
    assert!(out.status.success(), "{}: {}", shown(cmd), String::from_utf8_lossy(&out.stderr));
}

/// The openssl CLI: Homebrew's when present, else the PATH's; OpenSSL 3 or
/// later (macOS's own `openssl` is LibreSSL). Checked once per process.
fn openssl() -> &'static Path {
    static BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        let brew = Path::new("/opt/homebrew/bin/openssl");
        let bin = if brew.is_file() { brew.to_path_buf() } else { PathBuf::from("openssl") };
        let out = output_within(Command::new(&bin).arg("version"), LIMIT);
        let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let major: u32 = version.strip_prefix("OpenSSL ").and_then(|v| v.split('.').next()).and_then(|m| m.parse().ok()).unwrap_or(0);
        assert!(major >= 3, "{} is {version:?}: the TLS negatives need the OpenSSL 3+ CLI (brew install openssl)", bin.display());
        bin
    })
}

/// The self-signed certificate's extensions: a leaf (`req -x509` would
/// otherwise mark it a CA, which webpki refuses as `CaUsedAsEndEntity`
/// before it asks who issued it).
const LEAF_CNF: &str = "[req]\ndistinguished_name = dn\nx509_extensions = leaf\nprompt = no\n[dn]\nCN = localhost\n\
                        [leaf]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\n\
                        subjectAltName = DNS:localhost,IP:127.0.0.1\n";

/// A P-256 key and a self-signed leaf certificate for localhost (SAN
/// DNS:localhost, IP:127.0.0.1) in `dir`: (key, cert).
fn self_signed(dir: &Path) -> (PathBuf, PathBuf) {
    let (key, cert, cnf) = (dir.join("key.pem"), dir.join("cert.pem"), dir.join("leaf.cnf"));
    std::fs::write(&cnf, LEAF_CNF).unwrap();
    run_ok(Command::new(openssl()).args(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out"]).arg(&key));
    run_ok(Command::new(openssl()).args(["req", "-x509", "-key"]).arg(&key).arg("-out").arg(&cert).args(["-days", "1", "-config"]).arg(&cnf));
    (key, cert)
}

/// `genpkey`'s arguments for a key of each kind the four roots have.
const RSA: &[&str] = &["RSA", "-pkeyopt", "rsa_keygen_bits:2048"];
const P256: &[&str] = &["EC", "-pkeyopt", "ec_paramgen_curve:P-256"];
const P384: &[&str] = &["EC", "-pkeyopt", "ec_paramgen_curve:P-384"];

/// H2: a CA made now, `C=US, O=<organization>, CN=<name>` (PrintableStrings,
/// as the public roots': webpki compares names byte for byte), its key of the
/// kind `algorithm` names, and [`self_signed`]'s leaf issued by it, all in
/// `dir`: (the leaf's key, the leaf, the CA).
fn ca_signed(dir: &Path, organization: &str, name: &str, algorithm: &[&str]) -> (PathBuf, PathBuf, PathBuf) {
    let (ca_key, ca, cnf, leaf) = (dir.join("ca-key.pem"), dir.join("ca.pem"), dir.join("ca.cnf"), dir.join("leaf.pem"));
    let text = format!("[req]\ndistinguished_name = dn\nx509_extensions = ca\nprompt = no\nstring_mask = nombstr\n[dn]\nC = US\nO = {organization}\nCN = {name}\n[ca]\nbasicConstraints = critical,CA:TRUE\n");
    std::fs::write(&cnf, text).unwrap();
    run_ok(Command::new(openssl()).args(["genpkey", "-algorithm"]).args(algorithm).arg("-out").arg(&ca_key));
    run_ok(Command::new(openssl()).args(["req", "-x509", "-key"]).arg(&ca_key).arg("-out").arg(&ca).args(["-days", "1", "-config"]).arg(&cnf));
    let (key, _) = self_signed(dir);
    run_ok(Command::new(openssl()).args(["req", "-x509", "-key"]).arg(&key).arg("-CA").arg(&ca).arg("-CAkey").arg(&ca_key).arg("-out").arg(&leaf).args(["-days", "1", "-config"]).arg(dir.join("leaf.cnf")));
    (key, leaf, ca)
}

/// A port nobody listens on right now (s_server binds it next; a lost race is retried): one that refuses a connection, since
/// a child another test starts holds a copy of the listener let go here until its exec.
fn free_port() -> u16 {
    loop {
        let at = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap();
        if std::net::TcpStream::connect(at).is_err() {
            return at.port();
        }
    }
}

/// `openssl s_server` on 127.0.0.1 with one key, its certificate and one
/// protocol version (`-tls1_3` or `-tls1_2`); killed on drop.
struct Server {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    /// With the self-signed pair.
    fn start(version: &str) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let (key, cert) = self_signed(dir.path());
        Server::serve(version, dir, &key, &cert)
    }

    /// With `key` and `cert`, files of `dir`, which the server keeps.
    fn serve(version: &str, dir: tempfile::TempDir, key: &Path, cert: &Path) -> Server {
        let log = dir.path().join("s_server.log");
        for _ in 0..5 {
            let port = free_port();
            let mut child = Command::new(openssl())
                .args(["s_server", "-accept", &format!("127.0.0.1:{port}"), "-cert"])
                .arg(cert)
                .arg("-key")
                .arg(key)
                .args([version, "-www", "-quiet"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(&log).unwrap())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + LIMIT;
            loop {
                if std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(200)).is_ok() {
                    return Server { child, port, _dir: dir };
                }
                // Exited: the port was taken between the probe and its bind.
                if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        panic!("openssl s_server {version} never listened: {}", std::fs::read_to_string(&log).unwrap_or_default());
    }
}

/// What rustls reported, anywhere in `e`'s chain: an `io::Error` carries it
/// inside, where `source()` does not look.
fn rustls_error(e: &(dyn std::error::Error + 'static)) -> Option<rustls::Error> {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if let Some(r) = err.downcast_ref::<rustls::Error>() {
            return Some(r.clone());
        }
        if let Some(inner) = err.downcast_ref::<std::io::Error>().and_then(std::io::Error::get_ref) {
            if let Some(r) = rustls_error(inner) {
                return Some(r);
            }
        }
        cur = err.source();
    }
    None
}

/// The rustls error of a failed dial, or a panic naming the whole chain (a
/// refused proxy connect has none).
fn tls_failure(what: &str, e: &(dyn std::error::Error + 'static)) -> rustls::Error {
    rustls_error(e).unwrap_or_else(|| {
        let mut chain = vec![e.to_string()];
        let mut cur = e.source();
        while let Some(s) = cur {
            chain.push(s.to_string());
            cur = s.source();
        }
        panic!("{what}: not a TLS error: {}", chain.join(": "))
    })
}

fn unknown_issuer() -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
}

fn bad_signature() -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
}

fn protocol_version_alert() -> rustls::Error {
    rustls::Error::AlertReceived(rustls::AlertDescription::ProtocolVersion)
}

/// The WebSocket dial as `transport::dial_agent` makes it (a copy, not a
/// call): a TCP connect of its own (no proxy setting can apply), then the
/// one connector.
async fn ws_dial(port: u16) -> rustls::Error {
    ws_dial_with(tls::ws_connector(), port).await
}

async fn ws_dial_with(connector: tokio_tungstenite::Connector, port: u16) -> rustls::Error {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let dial = tokio_tungstenite::client_async_tls_with_config(format!("wss://localhost:{port}/agent"), tcp, None, Some(connector));
    match tokio::time::timeout(LIMIT, dial).await.expect("the WebSocket dial ends in time") {
        Ok(_) => panic!("the WebSocket connector accepted the listener on {port}"),
        Err(e) => tls_failure("the WebSocket dial", &e),
    }
}

async fn reqwest_get(port: u16) -> rustls::Error {
    let get = tls::reqwest_client().unwrap().get(format!("https://localhost:{port}/")).send();
    match tokio::time::timeout(LIMIT, get).await.expect("the reqwest GET ends in time") {
        Ok(r) => panic!("reqwest got {} from the listener on {port}", r.status()),
        Err(e) => tls_failure("the reqwest GET", &e),
    }
}

/// One `ListMicrovms` through the SDK over `client`, its endpoint the
/// listener: static test credentials, no retry, nothing read from the
/// environment or a profile. The listener is no AWS endpoint: the error.
async fn sdk_error(client: SharedHttpClient, port: u16) -> SdkError<ListMicrovmsError> {
    use aws_sdk_lambdamicrovms::config::retry::RetryConfig;
    use aws_sdk_lambdamicrovms::config::timeout::TimeoutConfig;
    use aws_sdk_lambdamicrovms::config::{BehaviorVersion, Credentials, Region};
    let conf = aws_sdk_lambdamicrovms::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new(ai_env_cli::bridge::config::REGION))
        .endpoint_url(format!("https://localhost:{port}"))
        .credentials_provider(Credentials::new(temp_values::aws_key_id(), temp_values::aws_secret(), None, None, "tls_policy"))
        .retry_config(RetryConfig::disabled())
        .timeout_config(TimeoutConfig::builder().operation_timeout(LIMIT).build())
        .http_client(client)
        .build();
    let call = aws_sdk_lambdamicrovms::Client::from_conf(conf).list_microvms().send();
    match tokio::time::timeout(LIMIT + Duration::from_secs(5), call).await.expect("the SDK call ends in time") {
        Ok(_) => panic!("the listener on {port} answered as the service"),
        Err(e) => e,
    }
}

/// [`sdk_error`] with `tls::sdk_http_client()`: its TLS error.
async fn sdk_call(port: u16) -> rustls::Error {
    tls_failure("the SDK call", &sdk_error(tls::sdk_http_client(), port).await)
}

/// The messenger's two clients: the one for S3 and DynamoDB, and the one for
/// the relay, which looks for its name at the listener.
async fn messenger_gets(port: u16) -> [rustls::Error; 2] {
    let ca = ai_env_worker::certs::relay_ca(ai_env_cli::wire::time::unix_now()).unwrap();
    let relay = tls::messenger_client(ca.cert_der.clone().into(), ([127, 0, 0, 1], port).into(), LIMIT).unwrap();
    let mut out = Vec::new();
    for (what, client, host) in [("the messenger's GET from AWS", tls::aws_client(LIMIT).unwrap(), "localhost"), ("the messenger's GET from the relay", relay, "ai-env-relay")] {
        match tokio::time::timeout(LIMIT, client.get(format!("https://{host}:{port}/")).send()).await.expect("the messenger's GET ends in time") {
            Ok(r) => panic!("{what} got {} from the listener on {port}", r.status()),
            Err(e) => out.push(tls_failure(what, &e)),
        }
    }
    out.try_into().unwrap()
}

/// Every client against both listeners: the self-signed one is refused by
/// all three and by the messenger's two; the 1.2-only one gets the alert from the 1.3-only paths, and
/// the SDK path (1.2 allowed) refuses its certificate.
async fn dial_all(self_signed: u16, tls12: u16) {
    assert_eq!(ws_dial(self_signed).await, unknown_issuer(), "WebSocket, self-signed");
    assert_eq!(ws_dial(tls12).await, protocol_version_alert(), "WebSocket, TLS 1.2 only");
    assert_eq!(reqwest_get(self_signed).await, unknown_issuer(), "reqwest, self-signed");
    assert_eq!(reqwest_get(tls12).await, protocol_version_alert(), "reqwest, TLS 1.2 only");
    assert_eq!(sdk_call(self_signed).await, unknown_issuer(), "SDK, self-signed");
    assert_eq!(sdk_call(tls12).await, unknown_issuer(), "SDK, TLS 1.2 only: negotiated, then the certificate refused");
    assert_eq!(messenger_gets(self_signed).await, [unknown_issuer(), unknown_issuer()], "the messenger, self-signed");
    assert_eq!(messenger_gets(tls12).await, [protocol_version_alert(), protocol_version_alert()], "the messenger, TLS 1.2 only");
}

#[tokio::test]
async fn the_ws_connector_refuses_self_signed_and_tls12_listeners() {
    let (ss, t12) = (Server::start("-tls1_3"), Server::start("-tls1_2"));
    assert_eq!(ws_dial(ss.port).await, unknown_issuer());
    assert_eq!(ws_dial(t12.port).await, protocol_version_alert());
}

#[tokio::test]
async fn the_messengers_clients_refuse_self_signed_and_tls12_listeners() {
    let (ss, t12) = (Server::start("-tls1_3"), Server::start("-tls1_2"));
    assert_eq!(messenger_gets(ss.port).await, [unknown_issuer(), unknown_issuer()]);
    assert_eq!(messenger_gets(t12.port).await, [protocol_version_alert(), protocol_version_alert()]);
}

#[tokio::test]
async fn the_reqwest_client_refuses_self_signed_and_tls12_listeners() {
    let (ss, t12) = (Server::start("-tls1_3"), Server::start("-tls1_2"));
    assert_eq!(reqwest_get(ss.port).await, unknown_issuer());
    assert_eq!(reqwest_get(t12.port).await, protocol_version_alert());
}

/// The SDK's client has no 1.3 floor (`tls.rs`, documented exception), but
/// the same four anchors: the self-signed listener is refused under either
/// version.
#[tokio::test]
async fn the_sdk_client_refuses_a_self_signed_listener() {
    let (ss, t12) = (Server::start("-tls1_3"), Server::start("-tls1_2"));
    assert_eq!(sdk_call(ss.port).await, unknown_issuer());
    assert_eq!(sdk_call(t12.port).await, unknown_issuer());
}

/// H2: each of the four roots is an anchor on every path. A leaf that names
/// the root as its issuer, signed by another key of the root's kind, is
/// refused for its signature: webpki looked the issuer up, found the root and
/// tried its key. A client without that root would say `UnknownIssuer`.
#[tokio::test]
async fn every_client_holds_each_of_the_four_roots() {
    for ((root, _), algorithm) in tls::AMAZON_ROOT_KEYS.into_iter().zip([RSA, RSA, P256, P384]) {
        let dir = tempfile::tempdir().unwrap();
        let (key, leaf, _) = ca_signed(dir.path(), "Amazon", root, algorithm);
        let server = Server::serve("-tls1_3", dir, &key, &leaf);
        assert_eq!(ws_dial(server.port).await, bad_signature(), "WebSocket, {root}");
        assert_eq!(reqwest_get(server.port).await, bad_signature(), "reqwest, {root}");
        assert_eq!(sdk_call(server.port).await, bad_signature(), "SDK, {root}");
    }
}

/// H2: and no other public root is one. Such a leaf of a root that Mozilla
/// lists, that macOS trusts too and that is not Amazon's comes from an unknown
/// issuer on every path. A client that held the whole list, or this machine's
/// trust store, would find that root and try its key, as the control does
/// (when it no longer does, webpki-roots dropped the root: take another).
#[tokio::test]
async fn no_client_holds_another_public_root() {
    let dir = tempfile::tempdir().unwrap();
    let (key, leaf, _) = ca_signed(dir.path(), "Internet Security Research Group", "ISRG Root X1", RSA);
    let server = Server::serve("-tls1_3", dir, &key, &leaf);
    assert_eq!(ws_dial(server.port).await, unknown_issuer(), "WebSocket");
    assert_eq!(reqwest_get(server.port).await, unknown_issuer(), "reqwest");
    assert_eq!(sdk_call(server.port).await, unknown_issuer(), "SDK");
    let whole_list = rustls::ClientConfig::builder_with_provider(tls::crypto_provider())
        .with_protocol_versions(tls::PROTOCOL_VERSIONS)
        .unwrap()
        .with_root_certificates(rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
        .with_no_client_auth();
    let control = tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(whole_list));
    assert_eq!(ws_dial_with(control, server.port).await, bad_signature(), "the control: a client of Mozilla's whole list");
}

/// H2: no client takes its roots from the environment. In a fresh process
/// whose `SSL_CERT_FILE` names a CA made now, the three clients refuse a leaf
/// of that CA (`UnknownIssuer`), while the SDK's own default client, which
/// loads its roots through rustls-native-certs (that file when it is named,
/// else the platform's store), gets the listener's page. For the SDK's path
/// this pins `TrustStore::empty()`: a default store holds those roots as well.
#[test]
fn ssl_cert_file_is_never_read() {
    let dir = tempfile::tempdir().unwrap();
    let (key, leaf, ca) = ca_signed(dir.path(), "tls policy", "tls policy test CA", P256);
    let server = Server::serve("-tls1_3", dir, &key, &leaf);
    let stdout = child(&format!("ssl-cert-file {}", server.port), &[("SSL_CERT_FILE", ca.to_str().unwrap())]);
    assert!(stdout.contains("tls_policy child: only the SDK's own client trusts the CA of SSL_CERT_FILE"), "{stdout}");
}

/// `doctor --tls`'s probe reads the group a server agreed to, from the handshake alone: a server of this test's that
/// takes one group, by turns a hybrid and classical ones, sees no byte of data. A server that closes, one that says nothing
/// and one under another CA are errors, the silent one in the time it was given.
#[test]
fn a_probe_reads_the_agreed_key_exchange_group() {
    use ai_env_cli::bridge::tlsprobe::agreed_group;
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let ca = ai_env_worker::certs::relay_ca(now).unwrap();
    let leaf = ai_env_worker::certs::relay_leaf(&ca, std::net::Ipv4Addr::LOCALHOST, now).unwrap();
    let client = |ca: &[u8]| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca.to_vec())).unwrap();
        Arc::new(rustls::ClientConfig::builder_with_provider(tls::crypto_provider()).with_protocol_versions(tls::PROTOCOL_VERSIONS).unwrap().with_root_certificates(roots).with_no_client_auth())
    };
    let probe = |ca: &[u8], port: u16, within: Duration| agreed_group(client(ca), "ai-env-relay", (std::net::Ipv4Addr::LOCALHOST, port).into(), Instant::now() + within);
    // One connection, served with `group` alone; what it read of the client's data.
    let serve = |group: &'static dyn rustls::crypto::SupportedKxGroup| {
        let provider = CryptoProvider { kx_groups: vec![group], ..default_provider() };
        let key = PrivateKeyDer::Pkcs8(leaf.key_pkcs8.to_vec().into());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(tls::PROTOCOL_VERSIONS).unwrap();
        let config = Arc::new(config.with_no_client_auth().with_single_cert(vec![CertificateDer::from(leaf.cert_der.clone())], key).unwrap());
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(LIMIT)).unwrap();
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            let mut data = Vec::new();
            let _ = rustls::Stream::new(&mut conn, &mut tcp).read_to_end(&mut data);
            data
        });
        (port, served)
    };
    for group in [kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1] {
        let (port, served) = serve(group);
        assert_eq!(probe(&ca.cert_der, port, LIMIT), Ok(group.name()));
        assert_eq!(served.join().unwrap(), b"", "no data");
    }
    let (port, served) = serve(kx_group::X25519MLKEM768);
    let stranger = ai_env_worker::certs::relay_ca(now).unwrap();
    assert!(probe(&stranger.cert_der, port, LIMIT).unwrap_err().starts_with("invalid peer certificate"));
    served.join().unwrap();
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let started = Instant::now();
    assert_eq!(probe(&ca.cert_der, port, Duration::from_millis(300)), Err("no answer in time".into()));
    assert!(started.elapsed() >= Duration::from_millis(250), "it waited");
    let closes = std::thread::spawn(move || {
        // The silent probe's connection is still first in the queue.
        drop(listener.accept().unwrap());
        let (mut tcp, _) = listener.accept().unwrap();
        let _ = tcp.read(&mut [0u8; 4096]);
    });
    assert!(probe(&ca.cert_der, port, LIMIT).is_err());
    closes.join().unwrap();
}

/// This binary again, running only [`child_mode`] with `mode`, the
/// environment cleared but for `env`: its stdout once it passed.
fn child(mode: &str, env: &[(&str, &str)]) -> String {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["child_mode", "--exact", "--ignored", "--nocapture", "--test-threads=1"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("AWS_CONFIG_FILE", "/dev/null")
        .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
        .env(CHILD, mode)
        .envs(env.iter().copied());
    let out = output_within(&mut cmd, 4 * LIMIT);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string());
    assert!(out.status.success() && stdout.contains("1 passed"), "child {mode:?} ({}):\n{stdout}\n{stderr}", out.status);
    stdout
}

/// `HTTPS_PROXY`, `ALL_PROXY` and both lowercase spellings at 127.0.0.1:9
/// (nothing listens; a client that honoured them would fail to connect, with
/// no TLS error), `NO_PROXY` unset: every client still reaches the listeners.
#[test]
fn the_proxy_environment_is_ignored() {
    let (ss, t12) = (Server::start("-tls1_3"), Server::start("-tls1_2"));
    let proxy = "http://127.0.0.1:9";
    let env = [("HTTPS_PROXY", proxy), ("ALL_PROXY", proxy), ("https_proxy", proxy), ("all_proxy", proxy)];
    let stdout = child(&format!("proxy {} {}", ss.port, t12.port), &env);
    assert!(stdout.contains("tls_policy child: proxy env set, every dial reached its listener"), "{stdout}");
}

/// In a fresh process: no default crypto provider before the clients are
/// built; after the WebSocket connector, the reqwest client and the SDK
/// client, the default is aws-lc-rs's (the crate has no other provider).
#[test]
fn one_crypto_provider_aws_lc_rs() {
    let stdout = child("provider", &[]);
    assert!(stdout.contains("tls_policy child: the default provider is aws-lc-rs"), "{stdout}");
}

/// The child process of the three tests above (`AI_ENV_TLS_POLICY_CHILD` names
/// the mode); run directly it does nothing.
#[tokio::test]
#[ignore = "child mode of ssl_cert_file_is_never_read, the_proxy_environment_is_ignored and one_crypto_provider_aws_lc_rs"]
async fn child_mode() {
    let Ok(mode) = std::env::var(CHILD) else { return };
    match mode.split_whitespace().collect::<Vec<_>>().as_slice() {
        ["proxy", ss, t12] => {
            for v in ["HTTPS_PROXY", "ALL_PROXY", "https_proxy", "all_proxy"] {
                assert_eq!(std::env::var(v).as_deref(), Ok("http://127.0.0.1:9"), "{v}");
            }
            assert!(std::env::var_os("NO_PROXY").is_none() && std::env::var_os("no_proxy").is_none());
            dial_all(ss.parse().unwrap(), t12.parse().unwrap()).await;
            println!("tls_policy child: proxy env set, every dial reached its listener");
        }
        ["provider"] => {
            assert!(CryptoProvider::get_default().is_none(), "a fresh process has no default provider yet");
            let _ = tls::ws_connector();
            let _ = tls::reqwest_client().unwrap();
            let _ = tls::sdk_http_client();
            let installed = CryptoProvider::get_default().expect("a default provider once the clients exist");
            let aws_lc = rustls::crypto::aws_lc_rs::default_provider();
            assert_eq!(format!("{:?}", installed.key_provider), "AwsLcRs", "{installed:?}");
            assert_eq!(format!("{installed:?}"), format!("{aws_lc:?}"), "aws-lc-rs's default provider, unchanged");
            println!("tls_policy child: the default provider is aws-lc-rs");
        }
        ["ssl-cert-file", port] => {
            use aws_smithy_http_client::tls::{rustls_provider::CryptoMode, Provider};
            let port = port.parse().unwrap();
            assert_eq!(ws_dial(port).await, unknown_issuer(), "WebSocket");
            assert_eq!(reqwest_get(port).await, unknown_issuer(), "reqwest");
            assert_eq!(sdk_call(port).await, unknown_issuer(), "SDK");
            let own = aws_smithy_http_client::Builder::new().tls_provider(Provider::Rustls(CryptoMode::AwsLc)).build_https();
            let e = sdk_error(own, port).await;
            assert_eq!(e.raw_response().map(|r| r.status().as_u16()), Some(200), "the SDK's own client: {e:?}");
            println!("tls_policy child: only the SDK's own client trusts the CA of SSL_CERT_FILE");
        }
        other => panic!("unknown child mode {other:?}"),
    }
}
