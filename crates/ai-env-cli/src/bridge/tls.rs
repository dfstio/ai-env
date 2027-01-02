//! One TLS client policy for everything the Mac dials (the MicroVM endpoint
//! over WebSocket and HTTPS, and the AWS SDK's own client): TLS 1.3 only,
//! Amazon Root CA 1–4 as the only trust anchors, aws-lc-rs as the only crypto
//! provider, and proxy environment variables ignored. Nothing else in the
//! crate may build a `ClientConfig` or touch `aws_smithy_http_client`
//! (`make lint` greps for both).
//!
//! No certificate is in the sources (H2). The four roots come from the
//! `webpki-roots` crate (Mozilla's list, at the version Cargo.lock holds):
//! the anchors whose public keys hash to [`AMAZON_ROOT_KEYS`]. Nothing else
//! of that list is trusted, and this machine's own trust store is never read.
//! A `webpki-roots` without one of the four fails the unit tests, so a root
//! leaves this policy by a reviewed change, never at a dial.
use aws_sdk_lambdamicrovms::config::SharedHttpClient;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, TrustAnchor};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Amazon's four roots, each with the SHA-256 of its public key (the whole
/// SubjectPublicKeyInfo) as https://www.amazontrust.com/repository/ publishes
/// it, in the column "SHA-256 hash of subject public key information". That
/// page advises against pinning, and whoever pins all the same to pin the
/// public key of the root.
pub const AMAZON_ROOT_KEYS: [(&str, &str); 4] = [
    ("Amazon Root CA 1", "fbe3018031f9586bcbf41727e417b7d1c45c2f47f93be372a17b96b50757d5a2"),
    ("Amazon Root CA 2", "7f4296fc5b6a4e3b35d3c369623e364ab1af381d8fa7121533c9d6c633ea2461"),
    ("Amazon Root CA 3", "36abc32656acfc645c61b71613c4bf21c787f5cabbee48348d58597803d7abc9"),
    ("Amazon Root CA 4", "f7ecded5c66047d28ed6466b543c40e0743abe81d109254dcf845d4c2c7853c5"),
];

/// TLS 1.3 floor — the endpoint negotiates it; 1.2 is never offered.
pub const PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const SEQUENCE: u8 = 0x30;
const EXPLICIT_0: u8 = 0xa0;

/// One DER element: `tag`, the length of `content` in as few octets as it takes, `content`.
#[doc(hidden)] // public for the stand-in of the messenger's relay in tests/infra
pub fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match u16::try_from(content.len()).expect("a trust anchor's parts are under 64 KiB").to_be_bytes() {
        [0, n] if n < 0x80 => out.push(n),
        [0, n] => out.extend([0x81, n]),
        [hi, lo] => out.extend([0x82, hi, lo]),
    }
    out.extend_from_slice(content);
    out
}

/// SHA-256 of `anchor`'s public key, as [`AMAZON_ROOT_KEYS`] writes it (an anchor holds the content of its
/// SubjectPublicKeyInfo, without the outer SEQUENCE).
fn key_sha256(anchor: &TrustAnchor<'_>) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(der(SEQUENCE, &anchor.subject_public_key_info)))
}

/// The trust anchors of [`AMAZON_ROOT_KEYS`], in its order.
#[must_use]
pub fn amazon_roots() -> Vec<TrustAnchor<'static>> {
    let find = |name: &str, key: &str| webpki_roots::TLS_SERVER_ROOTS.iter().find(|a| key_sha256(a) == key).unwrap_or_else(|| panic!("webpki-roots holds no {name}"));
    AMAZON_ROOT_KEYS.iter().map(|(name, key)| find(name, key).clone()).collect()
}

#[must_use]
pub fn root_store() -> RootCertStore {
    RootCertStore { roots: amazon_roots() }
}

/// `anchor` as a certificate, the one form the SDK's trust store takes: version 3, serial number 1, the anchor's
/// subject and public key, and every other field empty. Reading a trusted certificate back, webpki checks its form
/// (its two signature algorithms must be equal: here both are empty), keeps the subject and the key (and name
/// constraints, which none of the four has) and verifies neither its signature nor its dates: a root is trusted for
/// being in the store, not for what it says of itself.
fn anchor_pem(anchor: &TrustAnchor<'_>) -> String {
    let empty = der(SEQUENCE, &[]);
    let version = der(EXPLICIT_0, &der(INTEGER, &[2]));
    let serial = der(INTEGER, &[1]);
    let (subject, key) = (der(SEQUENCE, &anchor.subject), der(SEQUENCE, &anchor.subject_public_key_info));
    // The signature's algorithm, the issuer and the validity: empty.
    let tbs = der(SEQUENCE, &[&version, &serial, &empty, &empty, &empty, &subject, &key].map(Vec::as_slice).concat());
    let certificate = der(SEQUENCE, &[tbs, empty, der(BIT_STRING, &[0])].concat());
    ai_env_worker::certs::pem("CERTIFICATE", &certificate)
}

/// aws-lc-rs, installed once as the process default (shared with reqwest and
/// the SDK); there is deliberately no `ring` in the dependency graph.
#[must_use]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            // Ignore the error: another component may have installed the same provider first.
            let _ = CryptoProvider::install_default((*provider).clone());
            provider
        })
        .clone()
}

/// The one client configuration.
#[must_use]
pub fn client_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| Arc::new(config(crypto_provider(), root_store()))).clone()
}

/// TLS 1.3 with `provider`, trusting `roots` alone.
fn config(provider: Arc<CryptoProvider>, roots: RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)
        .expect("aws-lc-rs supports TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// The connector every WebSocket dial must pass (never the plain variant).
#[must_use]
pub fn ws_connector() -> tokio_tungstenite::Connector {
    tokio_tungstenite::Connector::Rustls(client_config())
}

/// HTTPS client for `/health` and similar side channels: same TLS policy,
/// proxy environment ignored, https only, and redirects never followed —
/// reqwest would otherwise follow up to ten and, across hosts, strip only the
/// standard credential headers, forwarding `x-aws-proxy-auth` to wherever a
/// `Location` points.
pub fn reqwest_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest_builder().https_only(true).build()
}

/// Everything of [`reqwest_client`] but `https_only`, so the redirect policy
/// is testable over loopback http.
fn reqwest_builder() -> reqwest::ClientBuilder {
    builder_with((*client_config()).clone())
}

/// `config`, no proxy, no redirect: what every HTTP client of this file has.
fn builder_with(config: ClientConfig) -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls(config).no_proxy().redirect(reqwest::redirect::Policy::none())
}

/// The messenger's client for its relay. It trusts `authority`, the relay's own, and nothing else, not even Amazon's roots;
/// takes the relay's hybrid key exchange only (`ai_env_worker::tls::relay_provider`); and finds
/// [`RELAY_DNS`](ai_env_worker::certs::RELAY_DNS), the name in the relay's certificate, at `address` without asking any name
/// service. The relay ends a connection that asked nothing for 5 s, so none is kept that long.
pub fn messenger_client(authority: CertificateDer<'static>, address: SocketAddr, connect: Duration) -> Result<reqwest::Client, String> {
    let mut roots = RootCertStore::empty();
    roots.add(authority).map_err(|e| format!("the relay's authority is no certificate to trust: {e}"))?;
    builder_with(config(Arc::new(ai_env_worker::tls::relay_provider()), roots))
        .https_only(true)
        .resolve(ai_env_worker::certs::RELAY_DNS, address)
        .connect_timeout(connect)
        .pool_idle_timeout(Duration::from_secs(4))
        .build()
        .map_err(|e| format!("cannot build the HTTPS client: {e}"))
}

/// [`reqwest_client`] with a limit for a connection: for the owner's commands of the messenger, which ask S3 and DynamoDB.
/// Its other time limits are its caller's, who knows how much there is to move.
pub fn aws_client(connect: Duration) -> Result<reqwest::Client, String> {
    aws_builder((*client_config()).clone(), connect).build().map_err(|e| format!("cannot build the HTTPS client: {e}"))
}

fn aws_builder(config: ClientConfig, connect: Duration) -> reqwest::ClientBuilder {
    builder_with(config).https_only(true).connect_timeout(connect)
}

/// [`aws_client`] for a stand-in: `authority` in the place of Amazon's roots, and `host` at `address`.
#[cfg(test)]
pub(crate) fn aws_client_at(authority: CertificateDer<'static>, host: &str, address: SocketAddr) -> reqwest::Client {
    let mut roots = RootCertStore::empty();
    roots.add(authority).unwrap();
    aws_builder(config(crypto_provider(), roots), Duration::from_secs(10)).resolve(host, address).build().unwrap()
}

/// [`aws_client`] itself, but for `host`, which it finds at `address`: to show that it trusts no stand-in.
#[cfg(test)]
pub(crate) fn aws_client_of_amazon_at(host: &str, address: SocketAddr) -> reqwest::Client {
    aws_builder((*client_config()).clone(), Duration::from_secs(10)).resolve(host, address).build().unwrap()
}

/// The data plane's client under the lab's agent address (S8 C4; debug
/// builds only, with the fake API, as `AI_ENV_BRIDGE_LAB_AGENT_ADDR` itself):
/// plain `http://` to `addr`, a loopback address only (a test's per-port
/// fake endpoint), the endpoint's `host` resolved to it so a request names
/// the endpoint's Host as through the real one; no proxy, no redirect, no
/// pooled connection (the fake endpoint takes one request per connection).
/// It carries the one TLS configuration although it never uses it: without
/// one, reqwest would look for a process-wide crypto provider and panic
/// where none was installed. Any other address is refused (exit 1).
#[cfg(debug_assertions)]
pub fn lab_http_client(addr: std::net::SocketAddr, host: &str) -> Result<reqwest::Client, crate::bridge::errors::BridgeError> {
    if !addr.ip().is_loopback() {
        return Err(crate::bridge::errors::BridgeError::Config(format!("the lab HTTP client dials a loopback address only, not {addr}")));
    }
    reqwest_builder()
        .resolve(host, addr)
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|e| crate::bridge::errors::BridgeError::Config(format!("cannot build the lab HTTP client: {e}")))
}

/// The AWS SDK's HTTP client under the same policy, for `api::sdk_config()`:
/// rustls on aws-lc-rs, a trust store that starts EMPTY (never the platform
/// store) and holds only the four Amazon roots, and the proxy
/// configuration pinned to disabled. The SDK's own default client
/// (`aws-smithy-runtime`'s `default-https-client`) would instead load the
/// native roots and honour `HTTPS_PROXY`/`NO_PROXY`.
///
/// Documented exception to the policy: the TLS 1.3-only floor of the
/// WebSocket/reqwest path is not reachable through this API — the crate
/// builds the rustls `ClientConfig` itself with its safe default versions
/// (1.2 + 1.3), so the control plane negotiates whatever the AWS endpoint
/// selects (1.3). `PROTOCOL_VERSIONS` does not apply here.
#[must_use]
pub fn sdk_http_client() -> SharedHttpClient {
    use aws_smithy_http_client::proxy::ProxyConfig;
    use aws_smithy_http_client::tls::rustls_provider::CryptoMode;
    use aws_smithy_http_client::tls::{Provider, TlsContext, TrustStore};
    use aws_smithy_http_client::{Builder, Connector};

    // Same aws-lc-rs process default as the WS/reqwest path (idempotent).
    let _ = crypto_provider();
    let mut trust = TrustStore::empty();
    for root in amazon_roots() {
        trust.add_pem_certificate(anchor_pem(&root));
    }
    let context = TlsContext::builder().with_trust_store(trust).build().expect("a TLS context from PEM bytes cannot fail to build");
    // `Builder::build_https` has no proxy setter and the SDK's default path installs
    // `ProxyConfig::from_env()`; the connector-fn form is the one that takes an explicit
    // `ProxyConfig` while still honouring the SDK's connect/read timeouts and sleep impl.
    Builder::new().build_with_connector_fn(move |settings, components| {
        let mut builder = Connector::builder().proxy_config(ProxyConfig::disabled());
        builder.set_connector_settings(settings.cloned());
        if let Some(components) = components {
            builder.set_sleep_impl(components.sleep_impl());
        }
        builder.tls_provider(Provider::Rustls(CryptoMode::AwsLc)).tls_context(context.clone()).build()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 302 is returned, never followed: the `x-aws-proxy-auth` header never
    /// reaches the `Location` target (reqwest would strip only its own list of
    /// credential headers on a cross-host hop).
    #[tokio::test]
    async fn redirects_are_never_followed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn answer(mut s: tokio::net::TcpStream, reply: String) {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(reply.as_bytes()).await;
        }
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let dialled = Arc::new(AtomicUsize::new(0));
        let seen = dialled.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = target.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                answer(s, "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into()).await;
            }
        });
        let redirector = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirector_addr = redirector.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = redirector.accept().await {
                answer(s, format!("HTTP/1.1 302 Found\r\nlocation: http://{target_addr}/elsewhere\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")).await;
            }
        });
        let r = reqwest_builder().build().unwrap().get(format!("http://{redirector_addr}/health")).header("x-aws-proxy-auth", "t".repeat(24)).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 302, "the redirect itself is the answer");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(dialled.load(Ordering::SeqCst), 0, "the Location target was dialled");
        let refused = reqwest_client().unwrap().get(format!("http://{redirector_addr}/health")).send().await;
        assert!(refused.is_err(), "https_only: plaintext is refused before any connection");
    }

    /// A stand-in's own authority is trusted by nothing but the test's client.
    #[tokio::test]
    async fn the_clients_for_aws_trust_amazons_roots_only() {
        use crate::bridge::messenger::stand_in::server::{of_host, Answer, Server};
        let host = "dynamodb.eu-central-1.amazonaws.com";
        let server = Server::start(of_host(host), rustls::crypto::aws_lc_rs::default_provider(), |_, _| Answer::Whole(200, Vec::new(), Vec::new())).await;
        let of = |client: reqwest::Client| client.get(format!("https://{host}/")).send();
        assert!(of(aws_client_at(CertificateDer::from(server.authority.clone()), host, server.address)).await.is_ok());
        let refused = format!("{:?}", of(aws_client_of_amazon_at(host, server.address)).await.unwrap_err());
        assert!(refused.contains("InvalidCertificate"), "{refused}");
        assert_eq!(server.asked().len(), 1);
    }

    /// Each published key hash is one anchor of webpki-roots and no other, the root of that name; the four, in their
    /// order, are the whole store. When this fails at an update of webpki-roots, Mozilla dropped or changed one of
    /// them: review [`AMAZON_ROOT_KEYS`] against Amazon's page before taking the update.
    #[test]
    fn the_four_roots_are_the_keys_amazon_publishes() {
        let roots = root_store().roots;
        assert_eq!(roots.len(), 4);
        for (root, (name, key)) in roots.iter().zip(AMAZON_ROOT_KEYS) {
            assert_eq!(key_sha256(root), key, "{name}");
            assert_eq!(webpki_roots::TLS_SERVER_ROOTS.iter().filter(|a| key_sha256(a) == key).count(), 1, "{name}");
            assert!(root.subject.ends_with(name.as_bytes()), "{name}: the subject's last attribute is its common name");
        }
    }

    /// The certificates the SDK's client is given, read back as it reads them (PEM, then a rustls root store), are
    /// the same four anchors: subject, public key and no name constraints.
    #[test]
    fn the_sdks_certificates_are_the_same_anchors() {
        use rustls_pki_types::pem::PemObject as _;
        let mut store = RootCertStore::empty();
        for root in amazon_roots() {
            for certificate in rustls_pki_types::CertificateDer::pem_slice_iter(anchor_pem(&root).as_bytes()) {
                store.add(certificate.unwrap()).unwrap();
            }
        }
        assert_eq!(store.roots, amazon_roots());
    }

    /// Each form of a DER length, at its bounds.
    #[test]
    fn der_lengths_are_minimal() {
        for (n, head) in [(0, &[0x30, 0][..]), (0x7f, &[0x30, 0x7f]), (0x80, &[0x30, 0x81, 0x80]), (0xff, &[0x30, 0x81, 0xff]), (0x100, &[0x30, 0x82, 1, 0]), (0xffff, &[0x30, 0x82, 0xff, 0xff])] {
            let element = der(SEQUENCE, &vec![0; n]);
            assert!(element.starts_with(head) && element.len() == head.len() + n, "{n}");
        }
    }

    #[test]
    fn tls_versions_are_tls13_only() {
        assert_eq!(PROTOCOL_VERSIONS.len(), 1);
        assert_eq!(PROTOCOL_VERSIONS[0].version, rustls::ProtocolVersion::TLSv1_3);
        let _ = client_config();
    }

    #[test]
    fn reqwest_client_builds() {
        assert!(reqwest_client().is_ok());
    }

    /// The lab client: never anything but a loopback address; there, plain
    /// http with the endpoint's Host, never following a redirect.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_lab_client_takes_loopback_only_and_names_the_endpoints_host() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let host = "abc.lambda-microvm.eu-central-1.on.aws";
        let e = lab_http_client("192.0.2.1:8080".parse().unwrap(), host).unwrap_err();
        assert!(matches!(e, crate::bridge::errors::BridgeError::Config(_)) && e.to_string().contains("loopback address only"), "{e}");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(b"HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let client = lab_http_client(addr, host).unwrap();
        let r = client.get(format!("http://{host}/seed?path=%2Fw")).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 302, "the redirect is the answer, never followed");
        let head = server.await.unwrap();
        assert!(head.starts_with("GET /seed?path=%2Fw HTTP/1.1\r\n") && head.to_ascii_lowercase().contains(&format!("host: {host}\r\n")), "{head}");
    }

    #[test]
    fn sdk_http_client_builds_and_is_accepted_by_the_sdk() {
        use aws_sdk_lambdamicrovms::config::{HttpClient, Region};
        let client = sdk_http_client();
        // The type does not expose the TLS provider; the metadata does say it is the
        // smithy hyper-1 client (the rustls provider is the only TLS feature we enable on it).
        let meta = client.connector_metadata().expect("hyper client reports metadata");
        assert_eq!(meta.name(), "hyper");
        assert_eq!(meta.version().as_deref(), Some("1.x"));
        // `Client::from_conf` validates the base config, which builds the connector once:
        // that is where the roots' PEMs are parsed into the rustls root store (a bad
        // PEM panics here). Offline: nothing is dialed.
        let conf = aws_sdk_lambdamicrovms::Config::builder()
            .behavior_version_latest()
            .region(Region::new(crate::bridge::config::REGION))
            .http_client(client)
            .build();
        let _sdk = aws_sdk_lambdamicrovms::Client::from_conf(conf);
    }
}
