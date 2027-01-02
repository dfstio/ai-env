//! The run loop around a house that can break. What it does with good and bad settings, keys, lists and switches, over
//! restarts and crashes, is in `tests/messenger.rs`.
use super::*;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use ai_env_messenger::wire::SourceCall;
use ai_env_worker::agent_jwt::VerifiedAgent;
use serde_json::json;
use tokio::net::TcpStream;

use super::face::Look;
use crate::lists::{AgentKey, AgentRevoked};
use crate::test_aws::{until, Cloud, Service, Trouble, BUCKET, REGION, TABLE};
use crate::test_keys::key_seed;

const NOW: u64 = 1_800_000_000;

/// A relay that has all that the port needs, until its program breaks.
#[derive(Default)]
struct TestHouse {
    broken: AtomicBool,
    /// The next one who asks the house for the time breaks.
    no_time: AtomicBool,
}

impl Clock for TestHouse {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(NOW)
    }
}

impl House for TestHouse {
    fn tls(&self) -> Option<Arc<rustls::ServerConfig>> {
        let ca = crate::test_certs::Ca::new("The house's root", key_seed(1));
        let leaf = ca.leaf(1, &["ai-env-relay"], &[], key_seed(2));
        Some(crate::tls::server_config(crate::test_certs::tls_pem(&leaf, &ca).as_bytes()).expect("its certificate").messenger)
    }
    fn keys(&self) -> Option<(Arc<AgentKey>, Arc<AgentRevoked>)> {
        assert!(!self.broken.load(Ordering::SeqCst), "the test breaks the program here");
        Some((Arc::new(AgentKey { entries: vec![], ring: vec![] }), Arc::new(AgentRevoked::default())))
    }
    fn relay_id(&self) -> &str {
        "relay-test"
    }
    fn now(&self) -> SystemTime {
        assert!(!self.no_time.swap(false, Ordering::SeqCst), "the test breaks the program here");
        Clock::now(self)
    }
    fn look(&self, _: VerifiedAgent, _: String, _: SourceCall) -> Look<'_> {
        unreachable!("tests/panel.rs has the calls")
    }
}

/// `config.rs` counts [`SHARE`] alone, so whatever is added here has to stay below it.
#[test]
fn the_messengers_share_holds_all_of_its_terms() {
    use super::service::transfer;
    assert_eq!((REQUESTS_ROOM, LINES_ROOM), (3 * 1_048_576, 2 * 1_048_576), "every text, body, answer and line");
    assert_eq!(face::MEMORY_MAX, 64 * 73_728, "64 connections with 72 KiB of buffers each");
    assert_eq!(face::CALLS_ROOM, 4 * (8_192 + 2 * 262_144), "four calls of the panel");
    assert_eq!(record::QUEUE_BYTES, 327_680, "128 entries that wait for S3");
    assert_eq!(service::MEMORY_MAX, 327_680 + 2 * 82_432 + 4 * 262_144, "that queue, two texts that are searched, four sends at work in the table");
    assert_eq!(log::MEMORY_MAX, 2 * 1_572_864 + 524_288 + 2 * 245_760, "two files in /run, the lines that wait and the one at work");
    assert_eq!(aws::CONNS_MAX * (aws::CONN_MEMORY + aws::dynamo::ANSWER_MAX), 2_883_584, "four connections to AWS with an answer each");
    assert_eq!(MEMORY_MAX, 20_677_632, "the texts and the calls");
    // Each: its connection to S3, four pieces, a search, the kernel's buffers for S3, and what it keeps itself.
    assert_eq!(transfer::MEMORY_MAX, 4 * (196_608 + 4 * 65_536 + 82_432 + 524_288 + 16_384), "four transfers");
    assert_eq!(face::SOCKETS_MAX, 4_194_304, "the kernel's buffers for the port");
    let all = MEMORY_MAX + transfer::MEMORY_MAX + face::SOCKETS_MAX;
    assert_eq!((all, SHARE), (29_199_360, 32 * 1_048_576));
    assert!(all < SHARE);
}

/// relay.log of one test.
#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        lock(&self.0).write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A started messenger in a folder of its own.
struct World {
    dir: tempfile::TempDir,
    cloud: Cloud,
    addr: SocketAddr,
    messenger: Arc<Messenger>,
    house: Arc<TestHouse>,
    stop: CancellationToken,
    running: Running,
}

impl World {
    async fn start(cloud: Cloud) -> World {
        cloud.set_now(NOW);
        cloud.put("CONTROL", "SWITCH", json!({"on": true, "at": NOW - 10}));
        let dir = tempfile::tempdir().expect("a folder");
        std::fs::write(dir.path().join("aws.json"), cloud.keys_file(3_600)).expect("the keys");
        let addr = std::net::TcpListener::bind("127.0.0.1:0").and_then(|free| free.local_addr()).expect("a free port");
        let file = |name: &str| dir.path().join(name);
        let callers = crate::net::Callers::read(|name| Some(if name.ends_with("BASTION") { "::1" } else { "127.0.0.0/8" }.into())).expect("both sides");
        let settings = Settings { addr, callers, region: REGION.into(), table: TABLE.into(), bucket: BUCKET.into(), aws_file: file("aws.json"), state_dir: file(""), log: file("messenger.log") };
        let (messenger, house, stop) = (Arc::new(Messenger::new(Wanted::Yes(settings))), Arc::new(TestHouse::default()), CancellationToken::new());
        messenger.trusts(cloud.roots(), cloud.port());
        let running = messenger.start(Arc::clone(&house) as Arc<dyn House>, Arc::clone(&house) as Arc<dyn Clock>, stop.child_token());
        World { dir, cloud, addr, messenger, house, stop, running }
    }

    fn runs(&self) -> bool {
        self.dir.path().join("running").exists()
    }

    async fn open(&self) {
        until(|| self.messenger.status().word == "on").await;
        assert!(TcpStream::connect(self.addr).await.is_ok() && self.runs());
    }

    /// It ends by itself because of `why`, and does not come back.
    async fn ended(&self, why: &str) {
        until(|| self.messenger.status().word == "off").await;
        assert_eq!(self.messenger.status().why, why);
        until(|| !self.runs()).await;
        assert!(TcpStream::connect(self.addr).await.is_err());
        let calls = self.cloud.calls().len();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(TcpStream::connect(self.addr).await.is_err());
        assert_eq!((self.messenger.status().word, self.cloud.calls().len()), ("off", calls), "it asks nothing of AWS any more");
        assert!(!self.stop.is_cancelled(), "nobody else hears of it");
    }
}

/// A fault in its program ends the messenger and nothing else: the port closes at once, relay.log says it once, no restart
/// of the process is needed for the data sources, and the end is no crash in the count.
#[tokio::test]
async fn a_panic_ends_the_messenger_alone_and_leaves_no_open_port() {
    let written = Written::default();
    let to = written.clone();
    let _guard = tracing::subscriber::set_default(crate::reqlog::log_subscriber(Some("info"), 1_000, move || to.clone()));
    tracing::callsite::rebuild_interest_cache();
    let world = World::start(Cloud::start().await).await;
    world.open().await;
    world.house.broken.store(true, Ordering::SeqCst);
    world.ended("a fault in its program").await;
    let began = Instant::now();
    world.running.end().await;
    assert!(began.elapsed() < Duration::from_millis(100));
    let log = String::from_utf8(lock(&written.0).clone()).expect("text");
    assert_eq!(log.matches("messenger: off until the relay starts again: a fault in its program").count(), 1, "{log}");
}

/// The record's queue is a task beside the loop. Without it every message would lack its record, so its end is all's end.
#[tokio::test]
async fn a_panic_in_the_records_queue_ends_the_messenger_too() {
    let cloud = Cloud::start().await;
    // The first entry, the owner's switch, is on its way for as long as it takes to break what comes after it.
    cloud.trouble(Service::S3, "PUT", Trouble::Late(Duration::from_secs(2)), 1);
    let world = World::start(cloud).await;
    world.open().await;
    until(|| world.cloud.calls().iter().any(|call| call.contains("PUT"))).await;
    world.house.no_time.store(true, Ordering::SeqCst);
    world.ended("the queue of its record ended").await;
}
